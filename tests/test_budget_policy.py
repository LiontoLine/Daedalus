"""Offline tests for complexity/step-aware budget sizing, phase buckets, decaying
progress-gated retries, and shared review headroom pool.
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from daedalus.application.budget_policy import (
    ComplexityBudget,
    attempt_cap_for,
    estimate_complexity_budget,
    should_allow_retry,
)
from daedalus.application.coding_worker import ModelWorker
from daedalus.application.orchestrator import RunOrchestrator
from daedalus.application.planner import DeterministicPlanner, PlanRequest, ResourceBounds
from daedalus.application.worker import WorkerResult
from daedalus.application.worker_factory import build_model_worker
from daedalus.domain.spec import AcceptanceCriterion, AssertionKind, RiskLevel
from daedalus.errors import ModelBudgetExceeded
from daedalus.infrastructure.git_sandbox import GitSandbox
from daedalus.infrastructure.store import EventStore
from daedalus.model.base import Completion, Message, TokenBudget, budgeted_completion
from tests.conftest import CORRECT_IMPLEMENTATION, TARGET, TEST_COMMAND
from tests.test_agentic_rag import Controller


def test_complexity_budget_tiers_s_m_l_and_clamps_to_operator_ceilings(tmp_path):
    small = tmp_path / "small.py"
    small.write_text("x = 1\n")
    large = tmp_path / "large.py"
    large.write_text("# line\n" * 4000)  # ~28 KB -> M tier
    huge = tmp_path / "huge.py"
    huge.write_text("# line\n" * 14000)  # ~98 KB -> L tier

    alloc_s = estimate_complexity_budget(target_paths=("small.py",), repo_path=tmp_path)
    alloc_m = estimate_complexity_budget(target_paths=("large.py",), repo_path=tmp_path)
    alloc_l = estimate_complexity_budget(
        target_paths=("huge.py",), repo_path=tmp_path, step_count=2,
    )
    alloc_high = estimate_complexity_budget(
        target_paths=("small.py",), repo_path=tmp_path, risk_level=RiskLevel.HIGH,
    )

    assert alloc_s.tier == "S" and alloc_s.step_tokens == 16_000 and alloc_s.max_attempts == 2
    assert alloc_m.tier == "M" and alloc_m.step_tokens == 30_000 and alloc_m.max_attempts == 2
    assert alloc_l.tier == "L" and alloc_l.step_tokens == 36_000 and alloc_l.max_attempts == 3
    assert alloc_l.run_tokens > alloc_m.run_tokens > alloc_s.run_tokens
    assert alloc_high.tier == "L" and alloc_high.step_tokens == 40_000

    # Decaying caps: Attempt 1 > Attempt 2 (> Attempt 3)
    assert alloc_l.cap_for_attempt(1) > alloc_l.cap_for_attempt(2) > alloc_l.cap_for_attempt(3)
    assert sum(alloc_m.phase_caps.values()) == alloc_m.step_tokens
    assert alloc_m.phase_caps["initial_retrieval"] <= int(alloc_m.step_tokens * 0.15)

    # Operator ceilings are strictly respected; never inflated.
    clamped = estimate_complexity_budget(
        target_paths=("huge.py",),
        repo_path=tmp_path,
        step_count=3,
        max_tokens_per_step_ceiling=12_000,
        max_tokens_per_run_ceiling=20_000,
    )
    assert clamped.step_tokens <= 12_000
    assert clamped.run_tokens <= 20_000
    assert ComplexityBudget.from_dict(clamped.to_dict()) == clamped

    # High review_headroom_tokens (e.g. 8192) keeps Attempt 2 decaying (< Attempt 1)
    # while leaving enough budget for one inspect + one edit + review headroom.
    alloc_m_hr = estimate_complexity_budget(
        target_paths=("large.py",), repo_path=tmp_path, review_headroom_tokens=8192,
    )
    assert alloc_m_hr.cap_for_attempt(1) == 30_000
    assert 24_000 <= alloc_m_hr.cap_for_attempt(2) < alloc_m_hr.cap_for_attempt(1)


def test_complexity_budget_ignores_escaping_or_symlink_paths(tmp_path):
    outside = tmp_path.parent / "outside_huge_file.py"
    outside.write_text("# huge\n" * 20000)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "link.py").symlink_to(outside)
    try:
        alloc = estimate_complexity_budget(
            target_paths=("../outside_huge_file.py", "link.py"),
            repo_path=repo,
        )
        assert alloc.signals["target_source_bytes"] == 0
    finally:
        outside.unlink(missing_ok=True)


def test_shared_review_reserve_pool_eliminates_double_lock_without_weakening_peak():
    budget = TokenBudget(max_tokens_per_step=40_000, max_tokens_per_run=60_000, run_used=36_308)

    # Without pool sharing, 36308 + 6426 + 9168 + 8192 = 60094 > 60000 would reject.
    with budget.reservation(0, headroom=6_426, pool="review"):
        assert budget.describe()["run_reserved"] == 6_426
        assert budget.additional_headroom(8_192, pool="review") == 8_192 - 6_426
        budget.check(estimated=9_168, headroom=8_192, pool="review")

        with budget.reservation(9_168, headroom=8_192, pool="review"):
            # Peak reserve is additive estimated (9168) + shared review peak max(6426, 8192) = 17360.
            assert budget.describe()["run_reserved"] == 9_168 + 8_192
            # Actual over-budget call is STILL strictly refused!
            with pytest.raises(ModelBudgetExceeded):
                budget.check(estimated=7_000)

        # Exiting inner reservation restores outer review reserve intact.
        assert budget.describe()["run_reserved"] == 6_426

    assert budget.describe()["run_reserved"] == 0


def test_budgeted_completion_uses_shared_headroom_pool():
    budget = TokenBudget(max_tokens_per_step=30_000, max_tokens_per_run=30_000, run_used=15_000)
    client = Controller([{"ok": True}])
    with budget.reservation(0, headroom=6_000, pool="review"):
        completion = budgeted_completion(
            client,
            [Message(role="user", content="fix")],
            budget=budget,
            estimated=7_000,
            headroom=8_000,
            headroom_pool="review",
        )
        assert completion.total_tokens == 100
        # Outer review reserve stays intact after completion settles.
        assert budget.describe()["run_reserved"] == 6_000
    assert budget.describe()["run_reserved"] == 0


def test_token_budget_attempt_step_cap_tightens_but_never_inflates():
    budget = TokenBudget(max_tokens_per_step=20_000, max_tokens_per_run=60_000)
    with budget.step_scope("step-1", 2, max_tokens=12_000):
        assert budget.describe()["max_tokens_per_step"] == 12_000
        budget.check(estimated=12_000)
        with pytest.raises(ModelBudgetExceeded):
            budget.check(estimated=12_001)
    # Attempt 1 keeps full step cap; attempting to raise cap above max_tokens_per_step clamps.
    with budget.step_scope("step-1", 1, max_tokens=50_000):
        assert budget.describe()["max_tokens_per_step"] == 20_000


def test_should_allow_retry_blocks_no_progress_and_unlocks_on_verifiable_progress():
    # Step 3b regression: Attempt 2 returns invalid_edit_plan -> must NOT burn Attempt 3!
    allowed, reason = should_allow_retry(
        attempt=2,
        max_attempts=3,
        error_code="invalid_edit_plan",
        prior_failures=[{"candidate_tree": "tree-a", "passed_criteria": ["c1"], "failed_criteria": ["c2"]}],
        current_failure={"candidate_tree": "tree-base", "passed_criteria": [], "failed_criteria": []},
        progress_gated=True,
    )
    assert not allowed and reason == "no_progress_retry_blocked:invalid_edit_plan"

    # Attempt 2 produces a new tree with the SAME failing criteria (zero progress) -> blocked!
    allowed, reason = should_allow_retry(
        attempt=2,
        max_attempts=3,
        error_code="executed_acceptance_failure",
        prior_failures=[{"candidate_tree": "tree-a", "passed_criteria": ["c1"], "failed_criteria": ["c2", "c3"]}],
        current_failure={"candidate_tree": "tree-b", "passed_criteria": ["c1"], "failed_criteria": ["c2", "c3"]},
        progress_gated=True,
    )
    assert not allowed and reason == "no_verifiable_progress_for_retry"

    # Attempt 2 produces a new tree with MORE passed criteria -> Attempt 3 unlocked!
    allowed, reason = should_allow_retry(
        attempt=2,
        max_attempts=3,
        error_code="executed_acceptance_failure",
        prior_failures=[{"candidate_tree": "tree-a", "passed_criteria": ["c1"], "failed_criteria": ["c2", "c3"]}],
        current_failure={"candidate_tree": "tree-b", "passed_criteria": ["c1", "c2"], "failed_criteria": ["c3"]},
        progress_gated=True,
    )
    assert allowed and reason == "progress_verified:more_criteria_passed"


def test_orchestrator_progress_gated_retry_blocks_attempt3_after_invalid_edit_plan(git_repo, tmp_path):
    bundle = DeterministicPlanner().plan(
        PlanRequest(
            request_id="req-pg",
            goal_id="pg-goal",
            objective="Fix word counting",
            target_paths=(TARGET,),
            test_command=TEST_COMMAND,
            max_tokens_per_step=20_000,
            progress_gated_retry=True,
        )
    )
    attempts_seen: list[tuple[int, int]] = []

    class FlakyWorker:
        name = "flaky-worker"

        def implement(self, sandbox, context):
            cap = owner.budget.describe()["max_tokens_per_step"]
            attempts_seen.append((context.attempt, cap))
            if context.attempt == 1:
                sandbox.write_file(TARGET, CORRECT_IMPLEMENTATION.replace('"words": len(tokens)', '"words": 0'))
                return WorkerResult(ok=True, changed_files=(TARGET,))
            # Attempt 2 returns invalid_edit_plan (like Step 3b Call 4!)
            return WorkerResult(ok=False, error="invalid_edit_plan", summary="malformed JSON")

    with EventStore(tmp_path / "pg.db") as store:
        owner = RunOrchestrator(
            store=store,
            repo_path=git_repo,
            run_root=tmp_path / "runs",
            bundle=bundle,
            worker=FlakyWorker(),
            retry_backoff_sec=0,
            park_on_escalation=False,
        )
        owner.register_spec()
        result = owner.run()
        assert result.status == "FAILED" and not result.promoted_commit
        # Attempt 3 must NEVER run; Attempt 2 must run with decaying 60% cap (12,000)!
        assert attempts_seen == [(1, 20_000), (2, 12_000)]
        failed_events = [
            e.payload for e in store.events_for_execution(owner.execution_id)
            if e.event_type == "StepExecutionFailed"
        ]
        assert failed_events[-1].get("retry_block_reason") == "no_progress_retry_blocked:invalid_edit_plan"


def test_planner_auto_budget_attaches_tier_and_phase_buckets(git_repo):
    planner = DeterministicPlanner(bounds=ResourceBounds(max_tokens_per_step=50_000))
    bundle = planner.plan(
        PlanRequest(
            request_id="req-auto",
            goal_id="auto-goal",
            objective="Fix word counting",
            target_paths=(TARGET,),
            test_command=TEST_COMMAND,
            auto_budget=True,
            repo_path=str(git_repo),
        )
    )
    node = bundle.plan.nodes[0]
    policy = node.extra["budget_policy"]
    assert policy["tier"] == "S"
    assert bundle.boundary.max_tokens_per_step == 16_000
    assert node.retry_policy.max_attempts == 2
    assert attempt_cap_for(policy, 1, 16_000) == 16_000
    assert attempt_cap_for(policy, 2, 16_000) == 9_600


def test_initial_retrieval_phase_bucket_stops_retrieval_without_killing_coding(git_repo, tmp_path):
    bundle = DeterministicPlanner().plan(
        PlanRequest(
            request_id="req-bucket",
            goal_id="bucket-goal",
            objective="Fix word counting",
            target_paths=(TARGET,),
            test_command=TEST_COMMAND,
            auto_budget=True,
            repo_path=str(git_repo),
        )
    )
    # Give initial_retrieval bucket a tight cap that triggers ModelBudgetExceeded inside RAG.
    node = bundle.plan.nodes[0]
    policy = {**node.extra["budget_policy"], "phase_caps": {"initial_retrieval": 100, "primary_coding": 12_000, "evidence_repair": 3_900}}
    node = replace(node, extra={**node.extra, "budget_policy": policy})
    bundle = replace(bundle, plan=replace(bundle.plan, nodes=(node,)))

    class GreedyRAG:
        def context(self, repo, query, *, phase, mode, client, budget, target_paths, output_tokens):
            # Requesting more than the 100-token initial retrieval bucket must raise on retrieval_budget.
            budget.check(estimated=500)
            return "should not happen"

    box = GitSandbox.create(repo_path=git_repo, run_root=tmp_path / "wt", name="bucket")
    try:
        from daedalus.application.worker import WorkerContext

        model = Controller([{"operations": [{"op": "write", "path": TARGET, "content": CORRECT_IMPLEMENTATION}]}])
        budget = TokenBudget(max_tokens_per_step=16_000, max_tokens_per_run=24_000)
        worker = build_model_worker(model, budget=budget, repo_path=git_repo, rag=GreedyRAG())
        context = WorkerContext("step", "exec", node, bundle, box.base_commit, 1)
        result = worker.implement(box, context)
        # Coding still succeeded cleanly even though greedy initial retrieval exceeded its 100-token phase bucket!
        assert result.ok and box.read_file(TARGET) == CORRECT_IMPLEMENTATION
        assert len(model.calls) == 1
    finally:
        box.remove()


def test_planner_auto_budget_respects_progress_gated_retry_false(git_repo):
    bundle = DeterministicPlanner().plan(
        PlanRequest(
            request_id="req-flag",
            goal_id="flag-goal",
            objective="Fix word counting",
            target_paths=(TARGET,),
            test_command=TEST_COMMAND,
            auto_budget=True,
            progress_gated_retry=False,
            repo_path=str(git_repo),
        )
    )
    policy = bundle.plan.nodes[0].extra["budget_policy"]
    assert policy["progress_gated_retry"] is False
