"""Regression tests for safety, efficiency, and usability enhancements.

Covers:
- P0-1: `auto-strict` isolation policy, hardened command boundary patterns, Tier-1 blast-radius guard.
- P0-2: zero-ceremony `daedalus do` CLI with auto-detection & staging branch, opt-in control-plane
  intake fallback.
- P1-1: disjoint-path AST rebase analysis & fast re-gate, Prompt Caching static-prefix layout.
- P1-2: FastAPI SSE live run event stream (`GET /api/runs/{run_id}/stream`).
- P2-1: hypothesis-first `change_condition` / `preserve_condition` fields with outbound secret scanning.
"""

from __future__ import annotations

import json
import shutil
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from daedalus.application.coding_worker import FileOp, ModelWorker, ScriptedWorker
from daedalus.application.gatekeeper.decision import GateDecision
from daedalus.application.gatekeeper.tier1 import Tier1Gate
from daedalus.application.gatekeeper.tier2 import Tier2Gate
from daedalus.application.intake import (
    IntakeModelUnavailable,
    IntakeService,
    reconcile_test_command_paths,
)
from daedalus.application.orchestrator import RunOrchestrator, is_disjoint_rebase
from daedalus.application.planner import DeterministicPlanner, PlanRequest, ResourceBounds
from daedalus.application.scheduler import Quota
from daedalus.application.worker import WorkerContext, WorkerResult
from daedalus.cli import main as cli_main
from daedalus.config import load_settings
from daedalus.domain.artifacts import Artifact
from daedalus.domain.spec import (
    AcceptanceCriterion,
    AssertionKind,
    BoundarySpec,
    GoalSpec,
    MetaSpec,
    NetworkPolicy,
    PlanNode,
    PlanSpec,
    RetryPolicy,
    RiskLevel,
    SpecBundle,
)
from daedalus.errors import DaedalusError
from daedalus.infrastructure.git_sandbox import GitSandbox, _git, init_repo, initial_commit
from daedalus.infrastructure.sandbox import (
    DriverRegistry,
    HostProcessDriver,
    IsolationUnavailable,
)
from daedalus.infrastructure.sandbox.base import (
    Capability,
    CommandOutcome,
    IsolationReport,
    SandboxDriver,
)
from daedalus.infrastructure.store import EventStore
from daedalus.model.base import Completion, Message, TokenBudget
from daedalus.security.boundary import BoundaryGuard
from daedalus.service.app import create_app
from tests.conftest import CORRECT_IMPLEMENTATION, DEMO_PROJECT, TARGET, TEST_COMMAND


class _StubModelClient:
    name = "stub-model"
    model = "fake"

    def __init__(self, responses: list[Completion] | None = None) -> None:
        self._responses = list(responses or [])

    def complete(
        self,
        messages: list[Message],
        *,
        temperature: float = 0.0,
        max_tokens: int = 4096,
        response_format_json: bool = False,
    ) -> Completion:
        if not self._responses:
            return Completion(text="{}", model=self.model, prompt_tokens=10, completion_tokens=10)
        return self._responses.pop(0)


def _demo_repo(tmp_path: Path, name: str = "repo") -> Path:
    repo = init_repo(tmp_path / name)
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache", ".DS_Store")
    shutil.copytree(DEMO_PROJECT / "src", repo / "src", ignore=ignore)
    shutil.copytree(DEMO_PROJECT / "tests", repo / "tests", ignore=ignore)
    shutil.copy2(DEMO_PROJECT / "pyproject.toml", repo / "pyproject.toml")
    shutil.copy2(DEMO_PROJECT / ".gitignore", repo / ".gitignore")
    initial_commit(repo, "chore: import demo project")
    return repo


def _boundary(**overrides: Any) -> BoundarySpec:
    base: dict[str, Any] = dict(
        boundary_id="B-SAFE",
        goal_id="G-SAFE",
        fs_whitelist=("src/**",),
        network_policy=NetworkPolicy.DENY,
        process_limit=256,
        memory_mb=2048,
        cpu_limit=2.0,
        max_runtime_sec=300,
    )
    base.update(overrides)
    return BoundarySpec(**base)


# ---------------------------------------------------------------------------
# P0-1: auto-strict isolation, command boundary hardening, blast radius guard
# ---------------------------------------------------------------------------


class _FakeEnforcedDriver(SandboxDriver):
    name = "seatbelt"

    def probe(self) -> IsolationReport:
        return IsolationReport(
            driver=self.name,
            available=True,
            code_isolation=Capability("code_isolation", True, "worktree"),
            process_isolation=Capability("process_isolation", True, "enforced"),
            filesystem=Capability("filesystem", True, "enforced"),
            network=Capability("network", True, "enforced"),
            resource_limits=Capability("resource_limits", True, "enforced"),
            identity=Capability("identity", False, "host user"),
        )

    def run(self, argv, *, cwd, boundary, env=None, timeout_sec=None) -> CommandOutcome:  # pragma: no cover
        raise NotImplementedError


def test_auto_strict_refuses_host_process_fallback() -> None:
    boundary = _boundary(isolation="auto-strict")
    boundary.validate()

    only_host = DriverRegistry(drivers={"host-process": HostProcessDriver()})
    with pytest.raises(IsolationUnavailable) as exc_info:
        only_host.select(boundary, requested="auto-strict")
    assert "requires kernel/container isolation" in exc_info.value.message
    assert exc_info.value.context.get("requested") == "auto-strict"

    with_enforced = DriverRegistry(
        drivers={"seatbelt": _FakeEnforcedDriver(), "host-process": HostProcessDriver()}
    )
    choice = with_enforced.select(boundary, requested="auto-strict")
    assert choice.report.driver == "seatbelt"
    assert "enforced process isolation" in choice.reason


def test_hardened_command_boundary_blocks_bypass_vectors() -> None:
    guard = BoundaryGuard(boundary=_boundary(network_policy=NetworkPolicy.DENY), meta=MetaSpec.default())

    blocked_commands = [
        ("python3 -m pip install requests", "python_pip_install"),
        ("python -m pip install --upgrade foo", "python_pip_install"),
        ("uv pip install httpx", "uv_pip_install"),
        ("/usr/bin/curl https://example.com", "abs_network_cli"),
        ("/opt/homebrew/bin/wget https://example.com", "abs_network_cli"),
        ("python3 -c 'import urllib.request; print(1)'", "inline python command references network module"),
        ("python -c 'import socket; socket.create_connection((\"1.1.1.1\", 80))'", "inline python command references network module"),
    ]
    for command, expected_fragment in blocked_commands:
        decision = guard.check_command(command)
        assert not decision.allowed, f"expected blocked: {command}"
        assert any(expected_fragment in v for v in decision.violations), (command, decision.violations)

    # Normal offline test commands remain allowed.
    ok = guard.check_command("python3 -m pytest -q")
    assert ok.allowed, ok.violations


def test_blast_radius_guard_enforces_limits_and_preserves_default_digest(tmp_path: Path) -> None:
    default_b = _boundary()
    d = default_b.to_dict()
    assert "max_files_changed" not in d
    assert "max_lines_deleted" not in d
    assert "max_diff_lines" not in d

    clamped, _notes = ResourceBounds().clamp(
        _boundary(max_files_changed=3, max_lines_deleted=50, max_diff_lines=120)
    )
    assert clamped.max_files_changed == 3
    assert clamped.max_lines_deleted == 50
    assert clamped.max_diff_lines == 120

    repo = _demo_repo(tmp_path, "repo-blast")
    sandbox = GitSandbox.create(repo_path=repo, run_root=tmp_path / "wt-blast", name="step-blast")
    try:
        # Modify two files and delete lines to breach max_files_changed=1 and max_lines_deleted=1.
        sandbox.write_file(TARGET, CORRECT_IMPLEMENTATION)
        sandbox.write_file("src/example_project/extra_blast.py", "X = 1\n")
        diff = sandbox.diff()

        artifact = Artifact(
            step_id="step-blast",
            execution_id="exec-blast",
            parent_commit=sandbox.base_commit,
            changed_files=tuple(sorted(diff.files)),
            patch_digest="a" * 64,
            artifact_digest="b" * 64,
            spec_digest="c" * 64,
            node_spec_digest="d" * 64,
            dependency_digest="e" * 64,
            toolchain_digest="f" * 64,
            code_base_digest="1" * 64,
            input_artifact_digest="2" * 64,
            execution_log_ref="audit://run/step/step-blast",
            status="CANDIDATE",
            worker_id="w-test",
            sandbox_image="host-process",
            model="test",
            created_at="2026-01-01T00:00:00Z",
        )
        goal = GoalSpec(
            goal_id="G-SAFE",
            objective="edit",
            invariants=("keep minimal",),
            acceptance_criteria=(
                AcceptanceCriterion(
                    criterion_id="AC-1", kind=AssertionKind.EXIT_CODE, command="true"
                ),
            ),
        )
        node = PlanNode(
            node_id="n1",
            objective="edit",
            expected_artifacts=(TARGET,),
        )
        # With default (0) ceilings, 02b_blast_radius is omitted.
        gate_default = Tier1Gate(
            goal=goal,
            plan_node=node,
            boundary=default_b,
            meta=MetaSpec.default(),
            run_tests=False,
        )
        rep_default = gate_default.run(
            step_id="step-blast",
            execution_id="exec-blast",
            sandbox=sandbox,
            artifact=artifact,
            subject_digest="c" * 64,
        )
        assert not any(c.name == "02b_blast_radius" for c in rep_default.checks)

        # With strict ceilings, 02b_blast_radius fails with actionable reasons.
        strict_b = _boundary(max_files_changed=1, max_lines_deleted=1)
        gate_strict = Tier1Gate(
            goal=goal,
            plan_node=node,
            boundary=strict_b,
            meta=MetaSpec.default(),
            run_tests=False,
        )
        rep_strict = gate_strict.run(
            step_id="step-blast",
            execution_id="exec-blast",
            sandbox=sandbox,
            artifact=artifact,
            subject_digest="c" * 64,
        )
        blast = next(c for c in rep_strict.checks if c.name == "02b_blast_radius")
        assert not blast.passed
        assert "max_files_changed (1)" in blast.detail
        assert rep_strict.decision is GateDecision.REVISE

        # With generous ceilings, 02b_blast_radius passes.
        generous_b = _boundary(max_files_changed=5, max_lines_deleted=200, max_diff_lines=500)
        gate_ok = Tier1Gate(
            goal=goal,
            plan_node=node,
            boundary=generous_b,
            meta=MetaSpec.default(),
            run_tests=False,
        )
        rep_ok = gate_ok.run(
            step_id="step-blast",
            execution_id="exec-blast",
            sandbox=sandbox,
            artifact=artifact,
            subject_digest="c" * 64,
        )
        blast_ok = next(c for c in rep_ok.checks if c.name == "02b_blast_radius")
        assert blast_ok.passed
    finally:
        sandbox.remove()


# ---------------------------------------------------------------------------
# P0-2: daedalus do CLI and opt-in IntakeService control-plane fallback
# ---------------------------------------------------------------------------


def test_cli_do_auto_detects_scope_tests_and_creates_staging_branch(tmp_path: Path, capsys) -> None:
    repo = _demo_repo(tmp_path, "repo-do")
    ws = tmp_path / "ws-do"
    code = cli_main(
        [
            "do",
            "fix summarize word count in textstats.py",
            "--repo",
            str(repo),
            "--workspace",
            str(ws),
            "--plan-only",
            "--staging-branch",
            "daedalus/staging-check",
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "[daedalus do]" in out
    assert TARGET in out
    assert "blast-radius guard: max_files=5, max_lines_deleted=200" in out
    assert "daedalus/staging-check" in out
    # Verify the staging branch was created on the repo.
    ref = _git(repo, ["rev-parse", "--verify", "refs/heads/daedalus/staging-check"], check=False)
    assert ref.ok


def test_intake_control_plane_fallback_is_strictly_opt_in(tmp_path: Path) -> None:
    repo = _demo_repo(tmp_path, "repo-intake")

    def _no_model() -> Any:
        raise DaedalusError("no model provider configured for role 'planner'")

    with EventStore(tmp_path / "intake.db") as store:
        service = IntakeService(
            store=store,
            questioner_factory=_no_model,
            planner_factory=_no_model,
        )

        # Default behavior remains fail-closed when no model client is configured.
        with pytest.raises(IntakeModelUnavailable):
            service.start(repo_path=str(repo), objective="fix summarize word counting")

        # Explicit opt-in yields transparently labelled deterministic questions.
        outcome = service.start(
            repo_path=str(repo),
            objective="fix summarize word counting",
            allow_control_plane_fallback=True,
        )
        assert outcome.session.model == "control-plane-fallback"
        assert outcome.session.questions
        fields = {q.field for q in outcome.session.questions}
        assert "risk_level" in fields
        assert any("控制面离线表单模式" in note for note in outcome.session.rejections)


# ---------------------------------------------------------------------------
# P1-1: Disjoint-path AST rebase analysis, fast re-gate & prompt caching prefix
# ---------------------------------------------------------------------------


def test_is_disjoint_rebase_detects_overlap_imports_and_non_python(tmp_path: Path) -> None:
    repo = init_repo(tmp_path / "repo-disjoint")
    (repo / "src").mkdir()
    (repo / "src" / "alpha.py").write_text("def a() -> int:\n    return 1\n", encoding="utf-8")
    (repo / "src" / "beta.py").write_text("def b() -> int:\n    return 2\n", encoding="utf-8")
    (repo / "src" / "gamma.py").write_text("from alpha import a\n\ndef c() -> int:\n    return a()\n", encoding="utf-8")
    (repo / "config.toml").write_text("k = 1\n", encoding="utf-8")
    base = initial_commit(repo, "init")

    # Sibling commit modifies src/alpha.py
    (repo / "src" / "alpha.py").write_text("def a() -> int:\n    return 10\n", encoding="utf-8")
    _git(repo, ["add", "src/alpha.py"], check=True)
    _git(repo, ["commit", "-m", "sibling alpha", "--no-verify"], check=True)
    upstream_alpha = _git(repo, ["rev-parse", "HEAD"], check=True).stdout.strip()

    sandbox = GitSandbox.create_from(
        repo_path=repo, run_root=tmp_path / "wt-disjoint", name="s1", base_commit=upstream_alpha
    )
    try:
        # Disjoint Python module: beta.py does not import alpha.py, alpha.py does not import beta.py.
        assert is_disjoint_rebase(repo, base, upstream_alpha, ("src/beta.py",), sandbox) is True
        # File overlap: alpha.py touched by both.
        assert is_disjoint_rebase(repo, base, upstream_alpha, ("src/alpha.py",), sandbox) is False
        # Import dependency: gamma.py imports alpha.
        assert is_disjoint_rebase(repo, base, upstream_alpha, ("src/gamma.py",), sandbox) is False
        # Non-Python file: config.toml stays conservative.
        assert is_disjoint_rebase(repo, base, upstream_alpha, ("config.toml",), sandbox) is False
    finally:
        sandbox.remove()


class _CountingApproveReviewer:
    """Offline Tier-2 SemanticReviewer stub counting step reviews vs. whole-goal audits."""

    def __init__(self, criterion_ids: tuple[str, ...] = ()) -> None:
        self.step_calls: list[str] = []
        self.goal_calls: list[str] = []
        self.criterion_ids = criterion_ids
        self._lock = threading.Lock()

    def complete(self, prompt: str, *, subject_digest: str) -> str:
        is_goal_audit = "FINAL GOAL audit" in prompt
        with self._lock:
            if is_goal_audit:
                self.goal_calls.append(subject_digest)
            else:
                self.step_calls.append(subject_digest)
        payload: dict[str, Any] = {
            "reasons": ["contract satisfied"],
            "violations": [],
            "subject_digest": subject_digest,
            "confidence": 0.95,
            "decision": "APPROVE",
        }
        if is_goal_audit:
            payload["criterion_results"] = [
                {"criterion_id": cid, "status": "MET", "evidence": "verified by executed tests"}
                for cid in self.criterion_ids
            ]
        return json.dumps(payload)


def test_fast_disjoint_rebase_skips_redundant_tier2_while_running_tier1(tmp_path: Path) -> None:
    repo = _demo_repo(tmp_path, "repo-fast-rebase")
    extra = "src/example_project/extra.py"
    (repo / extra).write_text("def is_blank(text: str) -> bool:\n    return True\n", encoding="utf-8")
    (repo / "tests" / "test_extra.py").write_text(
        "from example_project.extra import is_blank\n\n"
        "def test_is_blank() -> None:\n"
        '    assert is_blank("  ") is True\n'
        '    assert is_blank("x") is False\n',
        encoding="utf-8",
    )
    initial_commit(repo, "add extra module")

    ac_summary = AcceptanceCriterion(
        criterion_id="AC-summary",
        kind=AssertionKind.EXIT_CODE,
        command="python3 -m pytest -q -k 'not test_is_blank'",
    )
    ac_extra = AcceptanceCriterion(
        criterion_id="AC-extra",
        kind=AssertionKind.EXIT_CODE,
        command="python3 -m pytest tests/test_extra.py -q",
    )
    nodes = (
        PlanNode(
            node_id="fix-summary",
            objective="fix summarize",
            expected_artifacts=(TARGET,),
            retry_policy=RetryPolicy(max_attempts=2),
            extra={"acceptance_criteria": [ac_summary.to_dict()]},
        ),
        PlanNode(
            node_id="fix-extra",
            objective="fix is_blank",
            expected_artifacts=(extra,),
            retry_policy=RetryPolicy(max_attempts=2),
            extra={"acceptance_criteria": [ac_extra.to_dict()]},
        ),
    )
    bundle = SpecBundle(
        goal=GoalSpec(
            goal_id="GOAL-FAST-REBASE",
            objective="fix both independent modules",
            invariants=("only whitelisted files change",),
            acceptance_criteria=(ac_summary, ac_extra),
            risk_level=RiskLevel.NORMAL,
        ),
        plan=PlanSpec(plan_id="PLAN-FAST", goal_id="GOAL-FAST-REBASE", nodes=nodes),
        boundary=_boundary(goal_id="GOAL-FAST-REBASE", fs_whitelist=(TARGET, extra)),
        meta=MetaSpec.default(),
    )

    # Synchronize both parallel workers so both start from the same base commit, guaranteeing a rebase.
    barrier = threading.Barrier(2, timeout=15.0)
    extra_fixed = "def is_blank(text: str) -> bool:\n    return not text.strip()\n"

    class _ParallelWorker:
        name = "parallel-disjoint-worker"

        def implement(self, sandbox: GitSandbox, context: WorkerContext) -> WorkerResult:
            barrier.wait()
            if context.node.node_id == "fix-summary":
                sandbox.write_file(TARGET, CORRECT_IMPLEMENTATION)
                return WorkerResult(ok=True, changed_files=(TARGET,), summary="fixed summary")
            sandbox.write_file(extra, extra_fixed)
            return WorkerResult(ok=True, changed_files=(extra,), summary="fixed extra")

    reviewer = _CountingApproveReviewer(criterion_ids=("AC-summary", "AC-extra"))
    tier2 = Tier2Gate(reviewer=reviewer)
    with EventStore(tmp_path / "fast_rebase.db") as store:
        orch = RunOrchestrator(
            store=store,
            repo_path=repo,
            run_root=tmp_path / "runs",
            bundle=bundle,
            worker=_ParallelWorker(),
            tier2=tier2,
            quota=Quota(max_parallel_steps=2),
            goal_audit_enabled=True,
            fast_disjoint_rebase_review=True,
        )
        orch.register_spec()
        result = orch.run()
        assert result.status == "COMPLETED", (
            f"status={result.status} notes={result.notes} goal_audit={result.goal_audit} "
            f"steps={[(s.node_id, s.state, s.decision, s.rebased, s.feedback) for s in result.steps]}"
        )
        assert sum(s.rebased for s in result.steps) == 1
        # Initial Tier-2 ran once per step (2 calls total); the disjoint rebase skipped redundant Tier-2,
        # while the whole-delivery Goal Audit still ran once at the end!
        assert len(reviewer.step_calls) == 2
        assert len(reviewer.goal_calls) == 1
        metrics = store.connection.execute(
            "SELECT name, labels FROM metrics WHERE run_id = ?", (result.run_id,)
        ).fetchall()
        metric_names = [str(row["name"]) for row in metrics]
        assert "regate_after_rebase" in metric_names
        assert "regate_tier2_skipped_disjoint" in metric_names


def test_model_worker_render_preserves_static_prefix_for_prompt_caching(tmp_path: Path) -> None:
    repo = _demo_repo(tmp_path, "repo-cache")
    bundle = DeterministicPlanner().plan(
        PlanRequest(
            request_id="req-cache",
            objective="fix summarize word count",
            goal_id="GOAL-CACHE",
            target_paths=(TARGET,),
            test_command=TEST_COMMAND,
        )
    )
    node = bundle.plan.nodes[0]
    worker = ModelWorker(client=_StubModelClient(), budget=TokenBudget(max_tokens_per_run=50_000))
    sandbox = GitSandbox.create(repo_path=repo, run_root=tmp_path / "wt-cache", name="step-cache")
    context = WorkerContext(
        step_id="step-cache",
        execution_id="exec-cache",
        node=node,
        bundle=bundle,
        base_commit=sandbox.base_commit,
        attempt=1,
    )
    try:
        prompt_turn_1 = worker._render(sandbox, context)
        sandbox.write_file(TARGET, CORRECT_IMPLEMENTATION)
        prompt_turn_2 = worker._render(sandbox, context)
    finally:
        sandbox.remove()

    marker = "\nCURRENT CONTENT:\n"
    assert marker in prompt_turn_1
    assert marker in prompt_turn_2
    prefix_1, body_1 = prompt_turn_1.split(marker, 1)
    prefix_2, body_2 = prompt_turn_2.split(marker, 1)
    # Static prefix (objective, rules, criteria, tool & JSON schemas) is 100% byte-identical!
    assert prefix_1 == prefix_2
    assert "DIAGNOSIS RULES:" in prefix_1
    assert "Engineering loop:" in prefix_1
    assert body_1 != body_2


# ---------------------------------------------------------------------------
# P1-2: FastAPI SSE live event stream
# ---------------------------------------------------------------------------


def test_sse_run_stream_emits_sanitized_events_and_supports_cursor(tmp_path: Path) -> None:
    repo = _demo_repo(tmp_path, "repo-sse")
    settings = load_settings(None, workspace_root=str(tmp_path / "ws-sse"))
    app = create_app(settings)
    with TestClient(app) as client:
        state = app.state.daedalus
        state.build_worker = lambda *, use_model, enable_review, budget=None, repo_path="": (  # type: ignore[assignment]
            ScriptedWorker(
                ops=(FileOp(op="write", path=TARGET, content=CORRECT_IMPLEMENTATION),),
                worker_id="w-sse",
            ),
            None,
        )
        assert client.get("/api/runs/no-such-run/stream").status_code == 404

        resp = client.post(
            "/api/runs",
            json={
                "repo_path": str(repo),
                "objective": "fix summarize",
                "goal_id": "GOAL-SSE",
                "target_paths": [TARGET],
                "test_command": TEST_COMMAND,
            },
        )
        assert resp.status_code == 202
        run_id = resp.json()["run_id"]

        # Wait until completion before reading the stream so it terminates deterministically.
        for _ in range(100):
            detail = client.get(f"/api/runs/{run_id}").json()
            if detail["run"]["status"] == "COMPLETED" and not detail.get("active"):
                break
            time.sleep(0.1)
        assert detail["run"]["status"] == "COMPLETED"

        stream = client.get(f"/api/runs/{run_id}/stream?max_wait_sec=2")
        assert stream.status_code == 200
        assert stream.headers["content-type"].startswith("text/event-stream")
        assert stream.headers.get("cache-control") == "no-cache"

        frames = [block for block in stream.text.strip().split("\n\n") if block.strip()]
        assert len(frames) >= 3
        event_ids: list[str] = []
        event_names: list[str] = []
        for frame in frames:
            lines = frame.splitlines()
            ev_name = next((ln.split(": ", 1)[1] for ln in lines if ln.startswith("event: ")), "")
            ev_id = next((ln.split(": ", 1)[1] for ln in lines if ln.startswith("id: ")), "")
            event_names.append(ev_name)
            if ev_id:
                event_ids.append(ev_id)
        assert "RunStarted" in event_names
        assert "StepCommitted" in event_names
        assert event_names[-1] == "status"
        status_data = json.loads(
            next(ln.split("data: ", 1)[1] for ln in frames[-1].splitlines() if ln.startswith("data: "))
        )
        assert status_data["terminal"] is True
        assert status_data["status"] == "COMPLETED"

        # Cursor resume skips all events up to and including after_event_id.
        mid_cursor = event_ids[len(event_ids) // 2]
        resumed = client.get(f"/api/runs/{run_id}/stream?after_event_id={mid_cursor}&max_wait_sec=2")
        assert resumed.status_code == 200
        resumed_ids = [
            ln.split(": ", 1)[1]
            for ln in resumed.text.splitlines()
            if ln.startswith("id: ")
        ]
        assert mid_cursor not in resumed_ids
        assert len(resumed_ids) < len(event_ids)


# ---------------------------------------------------------------------------
# P2-1: Hypothesis-First causal distinction fields in ModelWorker
# ---------------------------------------------------------------------------


def test_model_worker_records_and_validates_causal_hypothesis(tmp_path: Path) -> None:
    repo = _demo_repo(tmp_path, "repo-hyp")
    bundle = DeterministicPlanner().plan(
        PlanRequest(
            request_id="req-hyp",
            objective="fix summarize word count",
            goal_id="GOAL-HYP",
            target_paths=(TARGET,),
            test_command=TEST_COMMAND,
        )
    )
    node = bundle.plan.nodes[0]
    valid_payload = json.dumps(
        {
            "summary": "count non-empty words",
            "change_condition": "split text on whitespace so word count reflects actual tokens",
            "preserve_condition": "empty or whitespace-only input still returns zero counts",
            "operations": [{"op": "write", "path": TARGET, "content": CORRECT_IMPLEMENTATION}],
        }
    )
    sandbox = GitSandbox.create(repo_path=repo, run_root=tmp_path / "wt-hyp-1", name="step-hyp-1")
    context = WorkerContext(
        step_id="step-hyp",
        execution_id="exec-hyp",
        node=node,
        bundle=bundle,
        base_commit=sandbox.base_commit,
        attempt=2,
        revision_feedback="test_summary failed: word count was 0",
    )
    try:
        worker = ModelWorker(
            client=_StubModelClient(
                responses=[Completion(text=valid_payload, prompt_tokens=50, completion_tokens=50, model="fake")]
            ),
            budget=TokenBudget(max_tokens_per_run=50_000),
            enable_continuations=False,
        )
        result = worker.implement(sandbox, context)
        assert result.ok
        hyp = result.extra["generation"]["causal_hypothesis"]
        assert "whitespace" in hyp["change_condition"]
        assert "zero counts" in hyp["preserve_condition"]
    finally:
        sandbox.remove()

    # Secret inside change_condition must be refused fail-closed.
    secret_payload = json.dumps(
        {
            "summary": "leaked secret",
            "change_condition": "use key sk-abcdefghijklmnopqrstuvwxyz0123456789",
            "operations": [{"op": "write", "path": TARGET, "content": CORRECT_IMPLEMENTATION}],
        }
    )
    sandbox2 = GitSandbox.create(repo_path=repo, run_root=tmp_path / "wt-hyp-2", name="step-hyp-2")
    try:
        worker2 = ModelWorker(
            client=_StubModelClient(
                responses=[Completion(text=secret_payload, prompt_tokens=50, completion_tokens=50, model="fake")]
            ),
            budget=TokenBudget(max_tokens_per_run=50_000),
            enable_continuations=False,
        )
        res2 = worker2.implement(sandbox2, context)
        assert not res2.ok
        assert res2.error == "secret_in_payload"
    finally:
        sandbox2.remove()

    # Overlong preserve_condition (>240 chars) is rejected.
    overlong_payload = json.dumps(
        {
            "summary": "too long",
            "preserve_condition": "x" * 241,
            "operations": [{"op": "write", "path": TARGET, "content": CORRECT_IMPLEMENTATION}],
        }
    )
    sandbox3 = GitSandbox.create(repo_path=repo, run_root=tmp_path / "wt-hyp-3", name="step-hyp-3")
    try:
        worker3 = ModelWorker(
            client=_StubModelClient(
                responses=[Completion(text=overlong_payload, prompt_tokens=50, completion_tokens=50, model="fake")]
            ),
            budget=TokenBudget(max_tokens_per_run=50_000),
            enable_continuations=False,
        )
        res3 = worker3.implement(sandbox3, context)
        assert not res3.ok
        assert res3.error == "invalid_edit_plan"
    finally:
        sandbox3.remove()


# ---------------------------------------------------------------------------
# Root-cause fixes: intake path reconciliation & macOS Seatbelt python3 shim
# ---------------------------------------------------------------------------


def test_intake_reconciles_test_command_path_with_selected_target_paths(tmp_path: Path) -> None:
    repo = init_repo(tmp_path / "repo-reconcile")
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    initial_commit(repo, "init")

    stale_cmd = (
        "python3 -c \"import pathlib,sys; p=pathlib.Path('snake.html'); "
        "sys.exit(0 if p.exists() else 1)\""
    )
    fixed_cmd, notes = reconcile_test_command_paths(
        stale_cmd,
        ["game/snake.html"],
        repo_path=repo,
        candidate_path_options=["snake.html", "docs/snake.html", "game/snake.html"],
    )
    assert "Path('game/snake.html')" in fixed_cmd
    assert len(notes) == 1
    assert "snake.html -> game/snake.html" in notes[0]

    # Already aligned path is untouched.
    already_ok, ok_notes = reconcile_test_command_paths(
        fixed_cmd,
        ["game/snake.html"],
        repo_path=repo,
        candidate_path_options=["snake.html", "docs/snake.html", "game/snake.html"],
    )
    assert already_ok == fixed_cmd
    assert ok_notes == []

    # Normal pytest targeting a separate test file is never rewritten.
    pytest_cmd = "python3 -m pytest tests/test_snake.py -q"
    untouched, untouched_notes = reconcile_test_command_paths(
        pytest_cmd,
        ["game/snake.py"],
        repo_path=repo,
    )
    assert untouched == pytest_cmd
    assert untouched_notes == []

    # If the root file genuinely already exists in the repo, do not rewrite it.
    (repo / "snake.html").write_text("<html></html>", encoding="utf-8")
    existing_cmd, existing_notes = reconcile_test_command_paths(
        stale_cmd,
        ["game/snake.html"],
        repo_path=repo,
        candidate_path_options=["snake.html", "game/snake.html"],
    )
    assert existing_cmd == stale_cmd
    assert existing_notes == []


def test_seatbelt_prefers_real_python_over_macos_xcrun_shim(tmp_path: Path) -> None:
    import os
    import sys
    from daedalus.infrastructure.sandbox.seatbelt import SeatbeltDriver, _preferred_python_path

    merged = _preferred_python_path("/usr/bin:/bin")
    parts = merged.split(os.pathsep)
    assert parts[0] == str(Path(sys.executable).parent)
    if str(Path(sys.executable).parent) != "/usr/bin":
        assert parts.index(str(Path(sys.executable).parent)) < parts.index("/usr/bin")

    driver = SeatbeltDriver()
    if not driver.probe().available:
        pytest.skip("seatbelt unavailable on this host")

    worktree = tmp_path / "wt-seatbelt-py"
    worktree.mkdir()
    outcome = driver.run(
        worktree=worktree,
        command=["/bin/sh", "-c", "python3 -c 'import pathlib; print(42)'"],
        timeout_sec=30,
        boundary=_boundary(),
        environment={"PATH": _preferred_python_path("/usr/bin:/bin")},
    )
    assert outcome.exit_code == 0, outcome.stderr
    assert outcome.stdout.strip() == "42"
    assert "xcrun_db" not in outcome.stderr


def test_chat_run_delete_and_open_output_endpoints(tmp_path: Path) -> None:
    repo = _demo_repo(tmp_path, "repo-chat-ops")
    settings = load_settings(None, workspace_root=str(tmp_path / "ws-chat-ops"))
    app = create_app(settings)
    with TestClient(app) as client:
        state = app.state.daedalus
        state.build_worker = lambda *, use_model, enable_review, budget=None, repo_path="": (  # type: ignore[assignment]
            ScriptedWorker(
                ops=(FileOp(op="write", path=TARGET, content=CORRECT_IMPLEMENTATION),),
                worker_id="w-chat-ops",
            ),
            None,
        )
        opened: list[tuple[str, str]] = []
        state.reveal_output = lambda folder, file_path="": opened.append((folder, file_path))  # type: ignore[attr-defined]

        resp = client.post(
            "/api/runs",
            json={
                "repo_path": str(repo),
                "objective": "fix summarize for chat ops test",
                "goal_id": "GOAL-CHAT-OPS",
                "target_paths": [TARGET],
                "test_command": TEST_COMMAND,
            },
        )
        assert resp.status_code == 202
        run_id = resp.json()["run_id"]
        for _ in range(100):
            detail = client.get(f"/api/runs/{run_id}").json()
            if detail["run"]["status"] == "COMPLETED" and not detail.get("active"):
                break
            time.sleep(0.1)
        assert detail["run"]["status"] == "COMPLETED"
        assert detail["repo_path"] == str(repo)
        assert detail["output_location"]["folder"].endswith("src/example_project")
        assert detail["output_location"]["file"].endswith(TARGET)

        # Open output folder calls the local reveal hook with the resolved artifact path.
        open_resp = client.post(f"/api/runs/{run_id}/open-output")
        assert open_resp.status_code == 200
        body = open_resp.json()
        assert body["opened"] is True
        assert body["file"].endswith(TARGET)
        assert opened == [(body["folder"], body["file"])]

        # Delete conversation hides it from GET /api/runs while preserving immutable audit trail.
        del_resp = client.delete(f"/api/runs/{run_id}")
        assert del_resp.status_code == 200
        assert del_resp.json() == {"deleted": True, "run_id": run_id, "audit_preserved": True}
        visible_ids = [r["run_id"] for r in client.get("/api/runs").json()["runs"]]
        assert run_id not in visible_ids
        all_ids = [r["run_id"] for r in client.get("/api/runs?include_hidden=true").json()["runs"]]
        assert run_id in all_ids
        assert client.get(f"/api/runs/{run_id}/audit").status_code == 200


