"""Adversarial offline black-box verification for Step 2: falsifiable repair hypotheses.

Domain: a fresh shipping-policy pricing calculator (`shipping_policy`) in an isolated
`tmp_path` Git repository — completely distinct from Django or `textstats`.

Uses ONLY public Daedalus interfaces (`SpecBundle`, `requirement_evidence`,
`build_model_worker`, `DeclaredCheckRunner`, `Tier2Gate`, `RunOrchestrator`, `GitSandbox`).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from daedalus.application.gatekeeper.tier2 import Tier2Gate
from daedalus.application.orchestrator import RunOrchestrator
from daedalus.application.requirement_evidence import bind_bundle, qualify, seal
from daedalus.application.worker import WorkerContext, WorkerResult
from daedalus.application.worker_checks import CheckObservation, CheckRequest, DeclaredCheckRunner
from daedalus.application.worker_factory import build_model_worker
from daedalus.domain.spec import (
    AcceptanceCriterion,
    AssertionKind,
    BoundarySpec,
    GoalSpec,
    MetaSpec,
    PlanNode,
    PlanSpec,
    RetryPolicy,
    RiskLevel,
    SpecBundle,
)
from daedalus.infrastructure.git_sandbox import GitSandbox, init_repo, initial_commit
from daedalus.infrastructure.sandbox import (
    DriverRegistry,
    HostProcessDriver,
    IsolationUnavailable,
)
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import Completion, Message, TokenBudget

TARGET_FILE = "src/shipping_policy/calculator.py"
RATES_FILE = "src/shipping_policy/rates.py"

OBJECTIVE = (
    "Apply the FREESHIP coupon to waive standard shipping for orders with "
    "subtotal_cents >= 5000 while preserving the express surcharge and regular weight pricing."
)

RATES_SOURCE = '''"""Read-only shipping rate schedule constants."""

from __future__ import annotations

BASE_STANDARD_CENTS = 500
PER_KG_CENTS = 100
EXPRESS_SURCHARGE_CENTS = 1200
FREESHIP_MIN_SUBTOTAL_CENTS = 5000
FREESHIP_COUPON = "FREESHIP"
'''

BASELINE_CALCULATOR = '''"""Shipping policy pricing calculator."""

from __future__ import annotations

from shipping_policy.rates import (
    BASE_STANDARD_CENTS,
    EXPRESS_SURCHARGE_CENTS,
    PER_KG_CENTS,
)


def calculate_shipping_cents(
    subtotal_cents: int,
    *,
    weight_kg: float,
    vip_member: bool = False,
    express: bool = False,
    coupon_code: str = "",
) -> int:
    """Return total shipping cost in cents for an order."""
    standard_fee = 0 if vip_member else BASE_STANDARD_CENTS + int(round(weight_kg * PER_KG_CENTS))
    if express:
        return standard_fee + EXPRESS_SURCHARGE_CENTS
    return standard_fee
'''

# Wrong candidate #1: threshold too high (10000 instead of 5000) -> change path still UNMET.
WRONG_THRESHOLD_10000 = '''"""Shipping policy pricing calculator."""

from __future__ import annotations

from shipping_policy.rates import (
    BASE_STANDARD_CENTS,
    EXPRESS_SURCHARGE_CENTS,
    PER_KG_CENTS,
)


def calculate_shipping_cents(
    subtotal_cents: int,
    *,
    weight_kg: float,
    vip_member: bool = False,
    express: bool = False,
    coupon_code: str = "",
) -> int:
    """Return total shipping cost in cents for an order."""
    waive_standard = vip_member or (coupon_code == "FREESHIP" and subtotal_cents >= 10000)
    standard_fee = 0 if waive_standard else BASE_STANDARD_CENTS + int(round(weight_kg * PER_KG_CENTS))
    if express:
        return standard_fee + EXPRESS_SURCHARGE_CENTS
    return standard_fee
'''

# Wrong candidate #2: threshold still too high (8000 instead of 5000) -> distinct tree, same failure.
WRONG_THRESHOLD_8000 = '''"""Shipping policy pricing calculator."""

from __future__ import annotations

from shipping_policy.rates import (
    BASE_STANDARD_CENTS,
    EXPRESS_SURCHARGE_CENTS,
    PER_KG_CENTS,
)


def calculate_shipping_cents(
    subtotal_cents: int,
    *,
    weight_kg: float,
    vip_member: bool = False,
    express: bool = False,
    coupon_code: str = "",
) -> int:
    """Return total shipping cost in cents for an order."""
    waive_standard = vip_member or (coupon_code == "FREESHIP" and subtotal_cents >= 8000)
    standard_fee = 0 if waive_standard else BASE_STANDARD_CENTS + int(round(weight_kg * PER_KG_CENTS))
    if express:
        return standard_fee + EXPRESS_SURCHARGE_CENTS
    return standard_fee
'''

# Change-only regression ("只修好新路径"): short-circuits to 0 before checking express!
CHANGE_ONLY_REGRESSION = '''"""Shipping policy pricing calculator."""

from __future__ import annotations

from shipping_policy.rates import (
    BASE_STANDARD_CENTS,
    EXPRESS_SURCHARGE_CENTS,
    PER_KG_CENTS,
)


def calculate_shipping_cents(
    subtotal_cents: int,
    *,
    weight_kg: float,
    vip_member: bool = False,
    express: bool = False,
    coupon_code: str = "",
) -> int:
    """Return total shipping cost in cents for an order."""
    if coupon_code == "FREESHIP" and subtotal_cents >= 5000:
        return 0
    standard_fee = 0 if vip_member else BASE_STANDARD_CENTS + int(round(weight_kg * PER_KG_CENTS))
    if express:
        return standard_fee + EXPRESS_SURCHARGE_CENTS
    return standard_fee
'''

# Slightly different change-only regression (distinct tree digest, same bug).
CHANGE_ONLY_REGRESSION_ALT = '''"""Shipping policy pricing calculator."""

from __future__ import annotations

from shipping_policy.rates import (
    BASE_STANDARD_CENTS,
    EXPRESS_SURCHARGE_CENTS,
    PER_KG_CENTS,
)


def calculate_shipping_cents(
    subtotal_cents: int,
    *,
    weight_kg: float,
    vip_member: bool = False,
    express: bool = False,
    coupon_code: str = "",
) -> int:
    """Return total shipping cost in cents for an order."""
    if coupon_code.strip() == "FREESHIP" and subtotal_cents >= 5000:
        return 0
    standard_fee = 0 if vip_member else BASE_STANDARD_CENTS + int(round(weight_kg * PER_KG_CENTS))
    if express:
        return standard_fee + EXPRESS_SURCHARGE_CENTS
    return standard_fee
'''

# Complete fix ("同时保住旧路径"): waives standard fee only, keeps express surcharge and regular pricing.
COMPLETE_FIX = '''"""Shipping policy pricing calculator."""

from __future__ import annotations

from shipping_policy.rates import (
    BASE_STANDARD_CENTS,
    EXPRESS_SURCHARGE_CENTS,
    FREESHIP_COUPON,
    FREESHIP_MIN_SUBTOTAL_CENTS,
    PER_KG_CENTS,
)


def calculate_shipping_cents(
    subtotal_cents: int,
    *,
    weight_kg: float,
    vip_member: bool = False,
    express: bool = False,
    coupon_code: str = "",
) -> int:
    """Return total shipping cost in cents for an order."""
    waive_standard = vip_member or (
        coupon_code == FREESHIP_COUPON and subtotal_cents >= FREESHIP_MIN_SUBTOTAL_CENTS
    )
    standard_fee = 0 if waive_standard else BASE_STANDARD_CENTS + int(round(weight_kg * PER_KG_CENTS))
    if express:
        return standard_fee + EXPRESS_SURCHARGE_CENTS
    return standard_fee
'''

PRIVATE_CANARY_METHODS = (
    "test_secret_coupon_oracle_canary_7319",
    "test_secret_express_oracle_canary_8421",
    "test_secret_regular_oracle_canary_9533",
)

PRIVATE_CANARY_ASSERTIONS = (
    "PRIVATE_ASSERTION_CANARY_COUPON_XQ9",
    "PRIVATE_ASSERTION_CANARY_EXPRESS_ZK4",
    "PRIVATE_ASSERTION_CANARY_REGULAR_WM7",
)


# ---------------------------------------------------------------------------
# Helpers: repository, contracts, bundles, scripted clients & reviewers
# ---------------------------------------------------------------------------


def _make_shipping_repo(tmp_path: Path, name: str = "shipping_repo") -> tuple[Path, str]:
    repo = init_repo(tmp_path / name)
    (repo / "src" / "shipping_policy").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "shipping_policy" / "__init__.py").write_text(
        '"""Shipping policy package."""\n', encoding="utf-8"
    )
    (repo / RATES_FILE).write_text(RATES_SOURCE, encoding="utf-8")
    (repo / TARGET_FILE).write_text(BASELINE_CALCULATOR, encoding="utf-8")
    initial_commit(repo, "chore: initialize shipping policy calculator")
    return repo, GitSandbox.main_commit(repo)


def _v2_behavior_contract() -> dict[str, Any]:
    return seal(
        {
            "version": 2,
            "objective": OBJECTIVE,
            "repair_path": TARGET_FILE,
            "requirements": [
                {
                    "id": "req_coupon_standard",
                    "statement": "FREESHIP coupon waives standard shipping when subtotal_cents >= 5000.",
                },
                {
                    "id": "req_express_surcharge",
                    "statement": "Express surcharge (1200 cents) stays charged even when standard shipping is waived.",
                },
                {
                    "id": "req_regular_weight",
                    "statement": "Orders below the coupon threshold still pay base plus weight shipping.",
                },
            ],
            "behavior_paths": [
                {
                    "id": "path_coupon_free_standard",
                    "requirement_id": "req_coupon_standard",
                    "role": "change",
                    "entry": "calculate_shipping_cents(subtotal_cents>=5000, weight_kg=3.0, coupon_code='FREESHIP')",
                    "steps": [
                        "Evaluate FREESHIP coupon eligibility against minimum subtotal",
                        "Waive standard shipping fee for non-express order",
                    ],
                    "outcome": "Returns 0 cents for standard shipping",
                },
                {
                    "id": "path_express_surcharge_preserved",
                    "requirement_id": "req_express_surcharge",
                    "role": "invariant",
                    "entry": "calculate_shipping_cents(subtotal_cents>=5000, weight_kg=2.0, vip_member=True, express=True, coupon_code='FREESHIP')",
                    "steps": [
                        "Waive standard shipping fee",
                        "Preserve express surcharge addition",
                    ],
                    "outcome": "Returns 1200 cents express surcharge",
                },
                {
                    "id": "path_regular_weight_fee_preserved",
                    "requirement_id": "req_regular_weight",
                    "role": "invariant",
                    "entry": "calculate_shipping_cents(subtotal_cents<5000, weight_kg=2.0, coupon_code='FREESHIP')",
                    "steps": [
                        "Reject FREESHIP coupon below minimum subtotal",
                        "Compute base plus per-kg standard shipping",
                    ],
                    "outcome": "Returns 700 cents",
                },
            ],
            "checks": [
                {
                    "test_name": PRIVATE_CANARY_METHODS[0],
                    "requirement_id": "req_coupon_standard",
                    "role": "change",
                    "path_id": "path_coupon_free_standard",
                },
                {
                    "test_name": PRIVATE_CANARY_METHODS[1],
                    "requirement_id": "req_express_surcharge",
                    "role": "invariant",
                    "path_id": "path_express_surcharge_preserved",
                },
                {
                    "test_name": PRIVATE_CANARY_METHODS[2],
                    "requirement_id": "req_regular_weight",
                    "role": "invariant",
                    "path_id": "path_regular_weight_fee_preserved",
                },
            ],
            "open_questions": [],
            "source": (
                "import os\n"
                "import sys\n"
                "import unittest\n"
                "sys.path.insert(0, os.path.abspath('src'))\n"
                "from shipping_policy.calculator import calculate_shipping_cents\n\n"
                "class RequirementTests(unittest.TestCase):\n"
                f"    def {PRIVATE_CANARY_METHODS[0]}(self):\n"
                "        self.assertEqual(\n"
                "            calculate_shipping_cents(6000, weight_kg=3.0, coupon_code='FREESHIP'),\n"
                f"            0, '{PRIVATE_CANARY_ASSERTIONS[0]}'\n"
                "        )\n"
                "        self.assertEqual(\n"
                "            calculate_shipping_cents(5000, weight_kg=1.0, coupon_code='FREESHIP'),\n"
                f"            0, '{PRIVATE_CANARY_ASSERTIONS[0]}'\n"
                "        )\n\n"
                f"    def {PRIVATE_CANARY_METHODS[1]}(self):\n"
                "        self.assertEqual(\n"
                "            calculate_shipping_cents(6000, weight_kg=2.0, vip_member=True, express=True, coupon_code='FREESHIP'),\n"
                f"            1200, '{PRIVATE_CANARY_ASSERTIONS[1]}'\n"
                "        )\n\n"
                f"    def {PRIVATE_CANARY_METHODS[2]}(self):\n"
                "        self.assertEqual(\n"
                "            calculate_shipping_cents(3000, weight_kg=2.0, coupon_code='FREESHIP'),\n"
                f"            700, '{PRIVATE_CANARY_ASSERTIONS[2]}'\n"
                "        )\n"
            ),
        }
    )


def _qualified_v2_bundle(
    repo: Path,
    tmp_path: Path,
    *,
    max_attempts: int = 1,
) -> tuple[SpecBundle, str]:
    contract = _v2_behavior_contract()
    boundary = BoundarySpec(
        boundary_id="requirement_shipping_v2",
        goal_id="goal_shipping_v2",
        fs_whitelist=(TARGET_FILE,),
        isolation="host-process",
    )
    proof = qualify(
        repo,
        contract,
        [TARGET_FILE],
        boundary,
        tmp_path / "qualify_v2",
        driver=HostProcessDriver(),
    )
    assert proof["decision"] == "READY", f"qualification failed: {proof}"
    smoke = AcceptanceCriterion(
        criterion_id="crit_import_smoke",
        kind=AssertionKind.SCRIPT,
        statement="shipping_policy.calculator imports cleanly",
        command=(
            f"{sys.executable} -c "
            "\"import sys; sys.path.insert(0, 'src'); "
            "from shipping_policy.calculator import calculate_shipping_cents; "
            "assert callable(calculate_shipping_cents)\""
        ),
    )
    goal = GoalSpec(
        goal_id="goal_shipping_v2",
        objective=OBJECTIVE,
        invariants=("Preserve express surcharge and sub-threshold weight shipping",),
        acceptance_criteria=(smoke,),
        risk_level=RiskLevel.NORMAL,
    )
    node = PlanNode(
        node_id="node_pricing",
        objective=OBJECTIVE,
        expected_artifacts=(TARGET_FILE,),
        retry_policy=RetryPolicy(max_attempts=max_attempts, backoff_sec=0.0),
    )
    plan = PlanSpec(plan_id="plan_shipping_v2", goal_id=goal.goal_id, nodes=(node,))
    bundle = bind_bundle(
        SpecBundle(goal=goal, plan=plan, boundary=boundary, meta=MetaSpec.default()),
        contract,
        proof,
    )
    behavior_ids = [
        c.criterion_id for c in bundle.goal.acceptance_criteria if c.criterion_id.startswith("behavior-")
    ]
    assert len(behavior_ids) == 1
    return bundle, behavior_ids[0]


def _paired_criteria_bundle(*, max_attempts: int = 1) -> SpecBundle:
    c_change = AcceptanceCriterion(
        criterion_id="crit_coupon_free_standard",
        kind=AssertionKind.SCRIPT,
        statement="FREESHIP coupon waives standard shipping when subtotal_cents >= 5000",
        command=(
            f"{sys.executable} -c "
            "\"import sys; sys.path.insert(0, 'src'); "
            "from shipping_policy.calculator import calculate_shipping_cents; "
            "assert calculate_shipping_cents(6000, weight_kg=3.0, coupon_code='FREESHIP') == 0; "
            "assert calculate_shipping_cents(5000, weight_kg=1.0, coupon_code='FREESHIP') == 0\""
        ),
    )
    c_invariant = AcceptanceCriterion(
        criterion_id="crit_express_surcharge_preserved",
        kind=AssertionKind.SCRIPT,
        statement="Express surcharge (1200 cents) stays preserved even with FREESHIP coupon",
        command=(
            f"{sys.executable} -c "
            "\"import sys; sys.path.insert(0, 'src'); "
            "from shipping_policy.calculator import calculate_shipping_cents; "
            "assert calculate_shipping_cents(6000, weight_kg=2.0, vip_member=True, express=True, coupon_code='FREESHIP') == 1200\""
        ),
    )
    goal = GoalSpec(
        goal_id="goal_shipping_paired",
        objective=OBJECTIVE,
        invariants=("Preserve express surcharge",),
        acceptance_criteria=(c_change, c_invariant),
        risk_level=RiskLevel.NORMAL,
    )
    node = PlanNode(
        node_id="node_pricing_paired",
        objective=OBJECTIVE,
        expected_artifacts=(TARGET_FILE,),
        retry_policy=RetryPolicy(max_attempts=max_attempts, backoff_sec=0.0),
    )
    plan = PlanSpec(plan_id="plan_shipping_paired", goal_id=goal.goal_id, nodes=(node,))
    boundary = BoundarySpec(
        boundary_id="boundary_shipping_paired",
        goal_id=goal.goal_id,
        fs_whitelist=(TARGET_FILE,),
        isolation="host-process",
    )
    return SpecBundle(goal=goal, plan=plan, boundary=boundary, meta=MetaSpec.default())


class ScriptedModelClient:
    """Deterministic offline ModelClient that records every prompt and replays JSON payloads."""

    name = "scripted-offline"
    model = "scripted-offline-v1"

    def __init__(self, payloads: list[dict[str, Any]]) -> None:
        self._payloads = list(payloads)
        self.calls = 0
        self.recorded_messages: list[list[tuple[str, str]]] = []

    def complete(
        self,
        messages: list[Message],
        *,
        temperature: float = 0.0,
        max_tokens: int = 4096,
        response_format_json: bool = False,
    ) -> Completion:
        self.recorded_messages.append([(m.role, m.content) for m in messages])
        if self.calls >= len(self._payloads):
            payload = {"action": "finish", "summary": "exhausted scripted actions"}
        else:
            payload = self._payloads[self.calls]
        self.calls += 1
        return Completion(
            text=json.dumps(payload, ensure_ascii=False),
            model=self.model,
            prompt_tokens=64,
            completion_tokens=32,
        )


class RecordingApprovingReviewer:
    """Authoritative Tier-2 reviewer stub that records invocations and approves valid subjects."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def complete(self, prompt: str, *, subject_digest: str) -> str:
        self.calls.append(subject_digest)
        return json.dumps(
            {
                "reasons": ["Diff matches frozen shipping pricing objective and preserves express fee."],
                "violations": [],
                "subject_digest": subject_digest,
                "confidence": 0.96,
                "decision": "APPROVE",
            }
        )


def _write_op(content: str) -> list[dict[str, str]]:
    return [{"op": "write", "path": TARGET_FILE, "content": content}]


def _inspect_rates_action() -> dict[str, Any]:
    return {
        "action": "inspect",
        "tool": "read",
        "path": RATES_FILE,
        "line": 1,
        "gap": "Read shipping rate constants before forming revised hypothesis",
    }


def _run_direct_worker(
    repo: Path,
    tmp_path: Path,
    bundle: SpecBundle,
    worker,
    *,
    attempt: int = 1,
    revision_feedback: str = "",
    repair_memory: tuple[dict[str, Any], ...] = (),
    name: str = "direct_box",
) -> tuple[WorkerResult, str]:
    base = GitSandbox.main_commit(repo)
    sandbox = GitSandbox.create_from(
        repo_path=repo,
        run_root=tmp_path / f"work_{name}",
        name=name,
        base_commit=base,
    )
    try:
        ctx = WorkerContext(
            step_id=f"step_{name}",
            execution_id=f"exec_{name}",
            node=bundle.plan.nodes[0],
            bundle=bundle,
            base_commit=base,
            attempt=attempt,
            revision_feedback=revision_feedback,
            repair_memory=repair_memory,
        )
        result = worker.implement(sandbox, ctx)
        final_content = (sandbox.worktree_path / TARGET_FILE).read_text(encoding="utf-8")
        return result, final_content
    finally:
        sandbox.remove()


def _paired_repair_memory() -> tuple[dict[str, Any], ...]:
    """Same-tree Tier-1 failure memory establishing (change, preserve) paired criteria."""
    return (
        {
            "attempt": "1",
            "error_code": "executed_acceptance_failure",
            "candidate_tree": "1" * 40,
            "failed_criteria": ["crit_coupon_free_standard"],
            "historical_passed_criteria": ["crit_express_surcharge_preserved"],
            "evidence_kind": "executed_check_failure",
            "observation": "Tier-1 deterministic gate failed: crit_coupon_free_standard failed while crit_express_surcharge_preserved passed.",
        },
    )


def _run_orchestrator(
    repo: Path,
    tmp_path: Path,
    bundle: SpecBundle,
    worker,
    *,
    name: str = "orch",
) -> tuple[Any, RecordingApprovingReviewer]:
    store = EventStore(tmp_path / f"{name}.sqlite3")
    reviewer = RecordingApprovingReviewer()
    try:
        orchestrator = RunOrchestrator(
            store=store,
            repo_path=repo,
            run_root=tmp_path / f"run_root_{name}",
            bundle=bundle,
            worker=worker,
            tier2=Tier2Gate(reviewer=reviewer),
            target_branch="main",
            require_spec_approval=False,
        )
        result = orchestrator.run()
        return result, reviewer
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 1. Normal single-step success path adds ZERO extra model calls or checks
# ---------------------------------------------------------------------------


def test_normal_single_step_success_adds_zero_model_calls_and_checks(tmp_path: Path) -> None:
    repo, initial_head = _make_shipping_repo(tmp_path, "repo_single_step")
    bundle, _beh_id = _qualified_v2_bundle(repo, tmp_path, max_attempts=1)

    # Direct worker verification: exactly 1 model call, 0 inner checks, no hypothesis check.
    direct_client = ScriptedModelClient(
        [{"summary": "Apply FREESHIP coupon waiver to standard shipping only", "operations": _write_op(COMPLETE_FIX)}]
    )
    direct_worker = build_model_worker(direct_client, enable_inspection=True, enable_checks=True)
    worker_res, _ = _run_direct_worker(repo, tmp_path, bundle, direct_worker, name="single_step")

    assert worker_res.ok is True
    assert direct_client.calls == 1
    assert worker_res.extra.get("check_receipts", []) == []
    assert not worker_res.extra.get("hypothesis_verification")
    assert not worker_res.extra.get("hypothesis_verifications")

    # End-to-end RunOrchestrator verification: promotes cleanly with 1 worker call and 1 Tier-2 call.
    orch_client = ScriptedModelClient(
        [{"summary": "Apply FREESHIP coupon waiver to standard shipping only", "operations": _write_op(COMPLETE_FIX)}]
    )
    orch_worker = build_model_worker(orch_client, enable_inspection=True, enable_checks=True)
    run_res, reviewer = _run_orchestrator(repo, tmp_path, bundle, orch_worker, name="single_step_orch")

    assert run_res.status == "COMPLETED"
    assert run_res.promoted_commit
    assert GitSandbox.main_commit(repo, "main") == run_res.promoted_commit
    assert GitSandbox.main_commit(repo, "main") != initial_head
    assert orch_client.calls == 1
    assert len(reviewer.calls) == 1


# ---------------------------------------------------------------------------
# 2. Outcome 1 ("只修好新路径"): falsified_change_only refuses finish & promotion
# ---------------------------------------------------------------------------


def test_v2_change_only_falsified_refuses_finish_and_blocks_promotion(tmp_path: Path) -> None:
    repo, initial_head = _make_shipping_repo(tmp_path, "repo_falsified")
    bundle, beh_id = _qualified_v2_bundle(repo, tmp_path, max_attempts=1)

    payloads = [
        {"action": "edit", "operations": _write_op(WRONG_THRESHOLD_10000)},
        {"action": "check", "criterion_id": beh_id, "gap": "Verify coupon shipping threshold"},
        {
            "action": "edit",
            "rationale": "Return 0 when FREESHIP coupon meets subtotal threshold",
            "change_condition": "path_coupon_free_standard",
            "preserve_condition": "path_express_surcharge_preserved",
            "operations": _write_op(CHANGE_ONLY_REGRESSION),
        },
        # Candidate attempts to finish despite falsified_change_only.
        {"action": "finish", "summary": "Attempt to finish with change-only fix"},
        {"action": "finish", "summary": "Second finish attempt"},
    ]

    # Direct worker check
    direct_client = ScriptedModelClient(payloads)
    direct_worker = build_model_worker(direct_client, enable_inspection=True, enable_checks=True)
    res, _ = _run_direct_worker(repo, tmp_path, bundle, direct_worker, name="falsified_direct")

    assert res.ok is False
    assert res.error == "worker_validation_failed"
    hyp = res.extra.get("hypothesis_verification")
    hyps = res.extra.get("hypothesis_verifications")
    assert isinstance(hyp, dict)
    assert isinstance(hyps, list) and len(hyps) >= 1 and hyps[-1] == hyp
    assert hyp["status"] == "falsified_change_only"
    assert hyp["change_met"] is True
    assert hyp["preserve_met"] is False
    assert hyp["approval"] is False
    assert all(item["approval"] is False for item in hyps)

    # End-to-end RunOrchestrator: refuses promotion and leaves main HEAD untouched!
    orch_client = ScriptedModelClient(payloads)
    orch_worker = build_model_worker(orch_client, enable_inspection=True, enable_checks=True)
    run_res, reviewer = _run_orchestrator(repo, tmp_path, bundle, orch_worker, name="falsified_orch")

    assert run_res.status != "COMPLETED"
    assert run_res.promoted_commit == ""
    assert GitSandbox.main_commit(repo, "main") == initial_head
    assert reviewer.calls == []


def test_v2_repeating_exact_same_falsified_hypothesis_refused_as_no_progress(tmp_path: Path) -> None:
    repo, _ = _make_shipping_repo(tmp_path, "repo_repeat_hyp")
    bundle, beh_id = _qualified_v2_bundle(repo, tmp_path, max_attempts=1)

    same_change = "path_coupon_free_standard"
    same_preserve = "path_express_surcharge_preserved"
    payloads = [
        {"action": "edit", "operations": _write_op(WRONG_THRESHOLD_10000)},
        {"action": "check", "criterion_id": beh_id, "gap": "Check initial coupon edit"},
        {
            "action": "edit",
            "rationale": "Short-circuit coupon to 0 before express check",
            "change_condition": same_change,
            "preserve_condition": same_preserve,
            "operations": _write_op(CHANGE_ONLY_REGRESSION),
        },
        # Fresh source inspection so repeated-failure source gating does not mask hypothesis dedup
        _inspect_rates_action(),
        # Repeat the EXACT same falsified hypothesis on a slightly different edit
        {
            "action": "edit",
            "rationale": "Strip coupon whitespace before short-circuiting",
            "change_condition": same_change,
            "preserve_condition": same_preserve,
            "operations": _write_op(CHANGE_ONLY_REGRESSION_ALT),
        },
    ]

    client = ScriptedModelClient(payloads)
    worker = build_model_worker(client, enable_inspection=True, enable_checks=True)
    res, final_content = _run_direct_worker(repo, tmp_path, bundle, worker, name="repeat_hyp")

    assert res.ok is False
    assert res.error == "worker_no_progress"
    # The refused edit must NOT have been applied.
    assert final_content == CHANGE_ONLY_REGRESSION
    hyp = res.extra.get("hypothesis_verification")
    assert isinstance(hyp, dict)
    assert hyp["status"] == "falsified_change_only"
    assert hyp["approval"] is False


# ---------------------------------------------------------------------------
# 3. Outcome 2 ("同时保住旧路径"): confirmed enters outer gates & promotes cleanly
# ---------------------------------------------------------------------------


def test_v2_confirmed_hypothesis_enters_outer_gates_and_promotes(tmp_path: Path) -> None:
    repo, initial_head = _make_shipping_repo(tmp_path, "repo_confirmed")
    bundle, beh_id = _qualified_v2_bundle(repo, tmp_path, max_attempts=1)

    payloads = [
        {"action": "edit", "operations": _write_op(WRONG_THRESHOLD_10000)},
        {"action": "check", "criterion_id": beh_id, "gap": "Check first threshold attempt"},
        # First repair hypothesis is falsified (change-only regression)
        {
            "action": "edit",
            "rationale": "Return 0 for FREESHIP >= 5000",
            "change_condition": "path_coupon_free_standard",
            "preserve_condition": "path_express_surcharge_preserved",
            "operations": _write_op(CHANGE_ONLY_REGRESSION),
        },
        # Inspect fresh source after falsification
        _inspect_rates_action(),
        # Revised hypothesis distinguishes standard waiver from express surcharge -> confirmed!
        {
            "action": "edit",
            "rationale": "Waive only standard_fee using rate constants so express surcharge stays added",
            "change_condition": "path_coupon_free_standard: waive standard_fee for FREESHIP >= 5000",
            "preserve_condition": "path_express_surcharge_preserved: always add EXPRESS_SURCHARGE_CENTS for express",
            "operations": _write_op(COMPLETE_FIX),
        },
        {"action": "finish", "summary": "Waive standard shipping for FREESHIP while preserving express surcharge"},
    ]

    # Direct worker verification of metadata
    direct_client = ScriptedModelClient(payloads)
    direct_worker = build_model_worker(direct_client, enable_inspection=True, enable_checks=True)
    res, _ = _run_direct_worker(repo, tmp_path, bundle, direct_worker, name="confirmed_direct")

    assert res.ok is True
    hyp = res.extra.get("hypothesis_verification")
    hyps = res.extra.get("hypothesis_verifications")
    assert isinstance(hyp, dict)
    assert isinstance(hyps, list) and len(hyps) == 2
    assert hyps[0]["status"] == "falsified_change_only"
    assert hyps[0]["change_met"] is True
    assert hyps[0]["preserve_met"] is False
    assert hyps[0]["approval"] is False
    assert hyps[1] == hyp
    assert hyp["status"] == "confirmed"
    assert hyp["change_met"] is True
    assert hyp["preserve_met"] is True
    assert hyp["approval"] is False

    # End-to-end RunOrchestrator verification: enters Tier-1/Tier-2 and promotes main HEAD
    orch_client = ScriptedModelClient(payloads)
    orch_worker = build_model_worker(orch_client, enable_inspection=True, enable_checks=True)
    run_res, reviewer = _run_orchestrator(repo, tmp_path, bundle, orch_worker, name="confirmed_orch")

    assert run_res.status == "COMPLETED"
    assert run_res.promoted_commit
    assert GitSandbox.main_commit(repo, "main") == run_res.promoted_commit
    assert GitSandbox.main_commit(repo, "main") != initial_head
    assert len(reviewer.calls) == 1

    # Verify the actually promoted code on `main` satisfies both change and invariant paths.
    check_proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; sys.path.insert(0, 'src'); "
                "from shipping_policy.calculator import calculate_shipping_cents; "
                "assert calculate_shipping_cents(6000, weight_kg=3.0, coupon_code='FREESHIP') == 0; "
                "assert calculate_shipping_cents(6000, weight_kg=2.0, vip_member=True, express=True, coupon_code='FREESHIP') == 1200; "
                "assert calculate_shipping_cents(3000, weight_kg=2.0, coupon_code='FREESHIP') == 700"
            ),
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert check_proc.returncode == 0, check_proc.stderr


# ---------------------------------------------------------------------------
# 4. Outcome 3 ("验收未执行"): interrupted RuntimeError or unavailable driver -> unknown
# ---------------------------------------------------------------------------


def test_v2_verification_not_executed_interrupted_runtime_error_is_unknown(tmp_path: Path) -> None:
    repo, initial_head = _make_shipping_repo(tmp_path, "repo_unknown_runtime")
    bundle, beh_id = _qualified_v2_bundle(repo, tmp_path, max_attempts=1)

    payloads = [
        {"action": "edit", "operations": _write_op(WRONG_THRESHOLD_10000)},
        {"action": "check", "criterion_id": beh_id, "gap": "Initial behavior check"},
        {
            "action": "edit",
            "rationale": "Apply complete shipping fix",
            "change_condition": "path_coupon_free_standard",
            "preserve_condition": "path_express_surcharge_preserved",
            "operations": _write_op(COMPLETE_FIX),
        },
        {"action": "finish", "summary": "Should not promote without executed verification"},
    ]

    def _make_interrupting_runner():
        real_runner = DeclaredCheckRunner()
        calls = {"n": 0}

        def _runner(sandbox, context, request: CheckRequest) -> CheckObservation:
            calls["n"] += 1
            if calls["n"] >= 2:
                raise RuntimeError("behavior verifier interrupted by host signal")
            return real_runner(sandbox, context, request)

        return _runner

    # Direct worker verification
    direct_client = ScriptedModelClient(payloads)
    direct_worker = build_model_worker(direct_client, enable_inspection=True, enable_checks=True)
    direct_worker.check_context = _make_interrupting_runner()
    res, _ = _run_direct_worker(repo, tmp_path, bundle, direct_worker, name="unknown_rt_direct")

    assert res.ok is False
    hyp = res.extra.get("hypothesis_verification")
    hyps = res.extra.get("hypothesis_verifications")
    assert isinstance(hyp, dict)
    assert isinstance(hyps, list) and len(hyps) >= 1 and hyps[-1] == hyp
    assert hyp["status"] == "unknown"
    assert hyp["approval"] is False
    assert not hyp["status"].startswith("falsified")
    assert hyp["status"] != "confirmed"

    # End-to-end RunOrchestrator verification: refuses promotion, main untouched
    orch_client = ScriptedModelClient(payloads)
    orch_worker = build_model_worker(orch_client, enable_inspection=True, enable_checks=True)
    orch_worker.check_context = _make_interrupting_runner()
    run_res, reviewer = _run_orchestrator(repo, tmp_path, bundle, orch_worker, name="unknown_rt_orch")

    assert run_res.status != "COMPLETED"
    assert run_res.promoted_commit == ""
    assert GitSandbox.main_commit(repo, "main") == initial_head
    assert reviewer.calls == []


def test_v2_verification_not_executed_driver_unavailable_is_unknown(tmp_path: Path) -> None:
    repo, initial_head = _make_shipping_repo(tmp_path, "repo_unknown_driver")
    bundle, beh_id = _qualified_v2_bundle(repo, tmp_path, max_attempts=1)

    payloads = [
        {"action": "edit", "operations": _write_op(WRONG_THRESHOLD_10000)},
        {"action": "check", "criterion_id": beh_id, "gap": "Initial behavior check"},
        {
            "action": "edit",
            "rationale": "Apply complete shipping fix",
            "change_condition": "path_coupon_free_standard",
            "preserve_condition": "path_express_surcharge_preserved",
            "operations": _write_op(COMPLETE_FIX),
        },
        {"action": "finish", "summary": "Should not promote when driver is unavailable"},
    ]

    class FlakyDriverRegistry:
        """Allows the first check to execute, then refuses subsequent driver selection."""

        def __init__(self) -> None:
            self._base = DriverRegistry.default()
            self._calls = 0

        def select(self, boundary, *, requested="auto"):
            self._calls += 1
            if self._calls >= 2:
                raise IsolationUnavailable("container isolation daemon unavailable")
            return self._base.select(boundary, requested=requested)

    # Direct worker verification
    direct_client = ScriptedModelClient(payloads)
    direct_worker = build_model_worker(direct_client, enable_inspection=True, enable_checks=True)
    direct_worker.check_context = DeclaredCheckRunner(registry=FlakyDriverRegistry())
    res, _ = _run_direct_worker(repo, tmp_path, bundle, direct_worker, name="unknown_drv_direct")

    assert res.ok is False
    hyp = res.extra.get("hypothesis_verification")
    hyps = res.extra.get("hypothesis_verifications")
    assert isinstance(hyp, dict)
    assert isinstance(hyps, list) and len(hyps) >= 1 and hyps[-1] == hyp
    assert hyp["status"] == "unknown"
    assert hyp["approval"] is False
    assert hyp.get("change_met") is None
    assert hyp.get("preserve_met") is None
    assert not hyp["status"].startswith("falsified")
    assert hyp["status"] != "confirmed"

    # End-to-end RunOrchestrator verification: refuses promotion, main untouched
    orch_client = ScriptedModelClient(payloads)
    orch_worker = build_model_worker(orch_client, enable_inspection=True, enable_checks=True)
    orch_worker.check_context = DeclaredCheckRunner(registry=FlakyDriverRegistry())
    run_res, reviewer = _run_orchestrator(repo, tmp_path, bundle, orch_worker, name="unknown_drv_orch")

    assert run_res.status != "COMPLETED"
    assert run_res.promoted_commit == ""
    assert GitSandbox.main_commit(repo, "main") == initial_head
    assert reviewer.calls == []


# ---------------------------------------------------------------------------
# 5. Repeated failure decision gating (omitted / invalid / swapped / ambiguous)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case_name", "edit_extras"),
    [
        ("omitted_both", {}),
        ("omitted_preserve", {"change_condition": "path_coupon_free_standard"}),
        ("omitted_change", {"preserve_condition": "path_express_surcharge_preserved"}),
        (
            "invalid_unknown_path",
            {
                "change_condition": "path_does_not_exist",
                "preserve_condition": "path_express_surcharge_preserved",
            },
        ),
        (
            "swapped_roles",
            {
                "change_condition": "path_express_surcharge_preserved",
                "preserve_condition": "path_coupon_free_standard",
            },
        ),
        (
            "ambiguous_two_invariants",
            {
                "change_condition": "path_coupon_free_standard",
                "preserve_condition": (
                    "path_express_surcharge_preserved and path_regular_weight_fee_preserved"
                ),
            },
        ),
    ],
)
def test_v2_repeated_failure_gating_refuses_missing_invalid_or_ambiguous_hypothesis(
    tmp_path: Path,
    case_name: str,
    edit_extras: dict[str, str],
) -> None:
    repo, _ = _make_shipping_repo(tmp_path, f"repo_gate_{case_name}")
    bundle, beh_id = _qualified_v2_bundle(repo, tmp_path, max_attempts=1)

    payloads = [
        # Tree 1 fails behavior criterion
        {"action": "edit", "operations": _write_op(WRONG_THRESHOLD_10000)},
        {"action": "check", "criterion_id": beh_id, "gap": "Check tree 1"},
        # Tree 2 (distinct tree) auto-rechecked -> fails same behavior criterion (repeated failure!)
        {"action": "edit", "operations": _write_op(WRONG_THRESHOLD_8000)},
        # Satisfy fresh_source inspection requirement explicitly so ONLY hypothesis gating is tested
        _inspect_rates_action(),
        # Attempt edit with valid rationale, but missing/invalid/ambiguous conditions
        {
            "action": "edit",
            "rationale": "Use FREESHIP_MIN_SUBTOTAL_CENTS=5000 from rates.py for waiver",
            **edit_extras,
            "operations": _write_op(COMPLETE_FIX),
        },
    ]

    client = ScriptedModelClient(payloads)
    worker = build_model_worker(client, enable_inspection=True, enable_checks=True)
    res, final_content = _run_direct_worker(repo, tmp_path, bundle, worker, name=f"gate_{case_name}")

    assert res.ok is False
    assert res.error == "worker_no_progress"
    # No new candidate applied: file stays at Tree 2 (WRONG_THRESHOLD_8000), never overwritten with COMPLETE_FIX!
    assert final_content == WRONG_THRESHOLD_8000


# ---------------------------------------------------------------------------
# 6. Paired executable criteria IDs (non-behavior-contract mode)
# ---------------------------------------------------------------------------


def test_paired_criteria_falsified_change_only_refuses_promotion(tmp_path: Path) -> None:
    repo, initial_head = _make_shipping_repo(tmp_path, "repo_paired_falsified")
    bundle = _paired_criteria_bundle(max_attempts=2)

    # Direct worker on attempt 2 with same-tree Tier-1 repair_memory establishing the pair
    direct_payloads = [
        {
            "action": "edit",
            "rationale": "Short-circuit coupon to 0 before express surcharge",
            "change_condition": "crit_coupon_free_standard",
            "preserve_condition": "crit_express_surcharge_preserved",
            "operations": _write_op(CHANGE_ONLY_REGRESSION),
        },
        {"action": "finish", "summary": "Try to finish after breaking invariant criterion"},
    ]
    direct_client = ScriptedModelClient(direct_payloads)
    direct_worker = build_model_worker(direct_client, enable_inspection=True, enable_checks=True)
    res, _ = _run_direct_worker(
        repo,
        tmp_path,
        bundle,
        direct_worker,
        attempt=2,
        revision_feedback="Attempt 1 failed crit_coupon_free_standard while passing crit_express_surcharge_preserved.",
        repair_memory=_paired_repair_memory(),
        name="paired_falsified_direct",
    )

    assert res.ok is False
    assert res.error == "worker_validation_failed"
    hyp = res.extra.get("hypothesis_verification")
    hyps = res.extra.get("hypothesis_verifications")
    assert isinstance(hyp, dict)
    assert isinstance(hyps, list) and len(hyps) >= 1 and hyps[-1] == hyp
    assert hyp["kind"] == "paired_criteria"
    assert hyp["status"] == "falsified_change_only"
    assert hyp["change_met"] is True
    assert hyp["preserve_met"] is False
    assert hyp["approval"] is False

    # End-to-end 2-attempt RunOrchestrator:
    # Attempt 1 fails Tier-1 on crit_coupon_free_standard while passing crit_express_surcharge_preserved.
    # Attempt 2 receives real Tier-1 repair_memory, submits change-only regression -> refused, main untouched!
    orch_payloads = [
        # Attempt 1 terminal edit -> Tier-1 records failed=[crit_coupon_free_standard], passed=[crit_express_surcharge_preserved]
        {"summary": "Initial wrong threshold edit", "operations": _write_op(WRONG_THRESHOLD_10000)},
        # Attempt 2 repair edit with change-only regression
        {
            "action": "edit",
            "rationale": "Short-circuit coupon to 0 before express surcharge",
            "change_condition": "crit_coupon_free_standard",
            "preserve_condition": "crit_express_surcharge_preserved",
            "operations": _write_op(CHANGE_ONLY_REGRESSION),
        },
        {"action": "finish", "summary": "Attempt to finish falsified paired candidate"},
    ]
    orch_client = ScriptedModelClient(orch_payloads)
    orch_worker = build_model_worker(orch_client, enable_inspection=True, enable_checks=True)
    run_res, reviewer = _run_orchestrator(repo, tmp_path, bundle, orch_worker, name="paired_falsified_orch")

    assert run_res.status != "COMPLETED"
    assert run_res.promoted_commit == ""
    assert GitSandbox.main_commit(repo, "main") == initial_head
    assert reviewer.calls == []


def test_paired_criteria_confirmed_promotes_cleanly(tmp_path: Path) -> None:
    repo, initial_head = _make_shipping_repo(tmp_path, "repo_paired_confirmed")
    bundle = _paired_criteria_bundle(max_attempts=2)

    direct_payloads = [
        {
            "action": "edit",
            "rationale": "Waive standard fee only so express surcharge stays intact",
            "change_condition": "crit_coupon_free_standard",
            "preserve_condition": "crit_express_surcharge_preserved",
            "operations": _write_op(COMPLETE_FIX),
        },
        {"action": "finish", "summary": "Complete fix for both paired criteria"},
    ]
    direct_client = ScriptedModelClient(direct_payloads)
    direct_worker = build_model_worker(direct_client, enable_inspection=True, enable_checks=True)
    res, _ = _run_direct_worker(
        repo,
        tmp_path,
        bundle,
        direct_worker,
        attempt=2,
        revision_feedback="Attempt 1 failed crit_coupon_free_standard while passing crit_express_surcharge_preserved.",
        repair_memory=_paired_repair_memory(),
        name="paired_confirmed_direct",
    )

    assert res.ok is True
    hyp = res.extra.get("hypothesis_verification")
    assert isinstance(hyp, dict)
    assert hyp["kind"] == "paired_criteria"
    assert hyp["status"] == "confirmed"
    assert hyp["change_met"] is True
    assert hyp["preserve_met"] is True
    assert hyp["approval"] is False

    # End-to-end 2-attempt RunOrchestrator: Attempt 1 establishes pair via Tier-1, Attempt 2 confirms & promotes!
    orch_payloads = [
        {"summary": "Initial wrong threshold edit", "operations": _write_op(WRONG_THRESHOLD_10000)},
        {
            "action": "edit",
            "rationale": "Waive standard fee only so express surcharge stays intact",
            "change_condition": "crit_coupon_free_standard",
            "preserve_condition": "crit_express_surcharge_preserved",
            "operations": _write_op(COMPLETE_FIX),
        },
        {"action": "finish", "summary": "Complete fix for both paired criteria"},
    ]
    orch_client = ScriptedModelClient(orch_payloads)
    orch_worker = build_model_worker(orch_client, enable_inspection=True, enable_checks=True)
    run_res, reviewer = _run_orchestrator(repo, tmp_path, bundle, orch_worker, name="paired_confirmed_orch")

    assert run_res.status == "COMPLETED"
    assert run_res.promoted_commit
    assert GitSandbox.main_commit(repo, "main") == run_res.promoted_commit
    assert GitSandbox.main_commit(repo, "main") != initial_head
    assert len(reviewer.calls) == 1


def test_paired_criteria_unknown_when_preserve_check_unavailable(tmp_path: Path) -> None:
    repo, initial_head = _make_shipping_repo(tmp_path, "repo_paired_unknown")
    bundle = _paired_criteria_bundle(max_attempts=2)

    direct_payloads = [
        {
            "action": "edit",
            "rationale": "Waive standard fee only",
            "change_condition": "crit_coupon_free_standard",
            "preserve_condition": "crit_express_surcharge_preserved",
            "operations": _write_op(COMPLETE_FIX),
        },
        {"action": "finish", "summary": "Should not promote when preserve check could not execute"},
    ]

    class FailOnPreserveRegistry:
        """Allows the coupon check to execute, then blocks the preserve criterion check."""

        def __init__(self) -> None:
            self._base = DriverRegistry.default()
            self._calls = 0

        def select(self, boundary, *, requested="auto"):
            self._calls += 1
            # Call 1 = post-edit coupon check, Call 2 = post-edit preserve check
            if self._calls >= 2:
                raise IsolationUnavailable("sandbox driver lost before invariant verification")
            return self._base.select(boundary, requested=requested)

    direct_client = ScriptedModelClient(direct_payloads)
    direct_worker = build_model_worker(direct_client, enable_inspection=True, enable_checks=True)
    direct_worker.check_context = DeclaredCheckRunner(registry=FailOnPreserveRegistry())
    res, _ = _run_direct_worker(
        repo,
        tmp_path,
        bundle,
        direct_worker,
        attempt=2,
        revision_feedback="Attempt 1 failed crit_coupon_free_standard while passing crit_express_surcharge_preserved.",
        repair_memory=_paired_repair_memory(),
        name="paired_unknown_direct",
    )

    assert res.ok is False
    hyp = res.extra.get("hypothesis_verification")
    assert isinstance(hyp, dict)
    assert hyp["kind"] == "paired_criteria"
    assert hyp["status"] == "unknown"
    assert hyp["approval"] is False
    assert hyp["status"] != "confirmed"
    assert not hyp["status"].startswith("falsified")

    # End-to-end RunOrchestrator: Attempt 1 establishes pair via Tier-1, Attempt 2 preserve check unavailable -> refused!
    orch_payloads = [
        {"summary": "Initial wrong threshold edit", "operations": _write_op(WRONG_THRESHOLD_10000)},
        *direct_payloads,
    ]
    orch_client = ScriptedModelClient(orch_payloads)
    orch_worker = build_model_worker(orch_client, enable_inspection=True, enable_checks=True)
    orch_worker.check_context = DeclaredCheckRunner(registry=FailOnPreserveRegistry())
    run_res, reviewer = _run_orchestrator(repo, tmp_path, bundle, orch_worker, name="paired_unknown_orch")

    assert run_res.status != "COMPLETED"
    assert run_res.promoted_commit == ""
    assert GitSandbox.main_commit(repo, "main") == initial_head
    assert reviewer.calls == []


def test_paired_criteria_in_attempt_same_tree_check_budget_exhausted_is_unknown(
    tmp_path: Path,
) -> None:
    """When same-tree in-attempt checks leave only 1 check, unexecuted preserve check is unknown (never confirmed)."""
    repo, initial_head = _make_shipping_repo(tmp_path, "repo_paired_budget_unknown")
    bundle = _paired_criteria_bundle(max_attempts=1)

    payloads = [
        # Establish same-tree contrast on base tree (uses 2 of 3 checks)
        {"action": "check", "criterion_id": "crit_express_surcharge_preserved", "gap": "Confirm express invariant on base"},
        {"action": "check", "criterion_id": "crit_coupon_free_standard", "gap": "Confirm coupon fails on base"},
        # Edit with change-only regression: only 1 check remains, so coupon passes and express cannot execute!
        {
            "action": "edit",
            "rationale": "Short-circuit coupon to 0",
            "change_condition": "crit_coupon_free_standard",
            "preserve_condition": "crit_express_surcharge_preserved",
            "operations": _write_op(CHANGE_ONLY_REGRESSION),
        },
        {"action": "finish", "summary": "Should not promote when preserve check could not run"},
    ]

    direct_client = ScriptedModelClient(payloads)
    direct_worker = build_model_worker(direct_client, enable_inspection=True, enable_checks=True)
    res, _ = _run_direct_worker(repo, tmp_path, bundle, direct_worker, name="paired_budget_direct")

    assert res.ok is False
    hyp = res.extra.get("hypothesis_verification")
    assert isinstance(hyp, dict)
    assert hyp["status"] == "unknown"
    assert hyp["change_met"] is True
    assert hyp["preserve_met"] is None
    assert hyp["approval"] is False

    orch_client = ScriptedModelClient(payloads)
    orch_worker = build_model_worker(orch_client, enable_inspection=True, enable_checks=True)
    run_res, reviewer = _run_orchestrator(repo, tmp_path, bundle, orch_worker, name="paired_budget_orch")

    assert run_res.status != "COMPLETED"
    assert run_res.promoted_commit == ""
    assert GitSandbox.main_commit(repo, "main") == initial_head
    assert reviewer.calls == []


def test_paired_criteria_repeated_failure_gating_refuses_omitted_and_invalid_conditions(
    tmp_path: Path,
) -> None:
    for case_name, edit_extras in (
        ("omitted", {}),
        (
            "same_criterion_for_both",
            {
                "change_condition": "crit_coupon_free_standard",
                "preserve_condition": "crit_coupon_free_standard",
            },
        ),
        (
            "unknown_criterion",
            {
                "change_condition": "crit_coupon_free_standard",
                "preserve_condition": "crit_nonexistent",
            },
        ),
    ):
        repo, _ = _make_shipping_repo(tmp_path, f"repo_paired_gate_{case_name}")
        bundle = _paired_criteria_bundle(max_attempts=2)
        payloads = [
            # Edit 1 auto-rechecked against crit_coupon_free_standard (tree 1 fails)
            {"action": "edit", "operations": _write_op(WRONG_THRESHOLD_10000)},
            # Edit 2 auto-rechecked against crit_coupon_free_standard (tree 2 fails -> repeated failure!)
            {"action": "edit", "operations": _write_op(WRONG_THRESHOLD_8000)},
            # Fresh source inspection so only hypothesis gating is tested
            _inspect_rates_action(),
            {
                "action": "edit",
                "rationale": "Use FREESHIP_MIN_SUBTOTAL_CENTS=5000",
                **edit_extras,
                "operations": _write_op(COMPLETE_FIX),
            },
        ]
        client = ScriptedModelClient(payloads)
        worker = build_model_worker(client, enable_inspection=True, enable_checks=True)
        res, final_content = _run_direct_worker(
            repo,
            tmp_path,
            bundle,
            worker,
            attempt=2,
            revision_feedback="Attempt 1 failed crit_coupon_free_standard while passing crit_express_surcharge_preserved.",
            repair_memory=_paired_repair_memory(),
            name=f"paired_gate_{case_name}",
        )
        assert res.ok is False, f"{case_name} should be refused"
        assert res.error == "worker_no_progress", f"{case_name} got {res.error!r}"
        assert final_content == WRONG_THRESHOLD_8000, f"{case_name} applied refused edit"


def test_v2_hypothesis_falsified_no_change_refuses_finish(tmp_path: Path) -> None:
    """When change path stays UNMET while invariant stays MET, status is falsified (never confirmed/unknown)."""
    repo, initial_head = _make_shipping_repo(tmp_path, "repo_no_change")
    bundle, beh_id = _qualified_v2_bundle(repo, tmp_path, max_attempts=1)

    payloads = [
        {"action": "edit", "operations": _write_op(WRONG_THRESHOLD_10000)},
        {"action": "check", "criterion_id": beh_id, "gap": "Check threshold 10000"},
        {
            "action": "edit",
            "rationale": "Lower coupon threshold to 8000",
            "change_condition": "path_coupon_free_standard",
            "preserve_condition": "path_express_surcharge_preserved",
            "operations": _write_op(WRONG_THRESHOLD_8000),
        },
        {"action": "finish", "summary": "Attempt to finish when change path is still UNMET"},
    ]

    direct_client = ScriptedModelClient(payloads)
    direct_worker = build_model_worker(direct_client, enable_inspection=True, enable_checks=True)
    res, _ = _run_direct_worker(repo, tmp_path, bundle, direct_worker, name="no_change_direct")

    assert res.ok is False
    hyp = res.extra.get("hypothesis_verification")
    assert isinstance(hyp, dict)
    assert hyp["change_met"] is False
    assert hyp["preserve_met"] is True
    assert hyp["status"].startswith("falsified")
    assert hyp["status"] != "falsified_change_only"
    assert hyp["approval"] is False

    orch_client = ScriptedModelClient(payloads)
    orch_worker = build_model_worker(orch_client, enable_inspection=True, enable_checks=True)
    run_res, reviewer = _run_orchestrator(repo, tmp_path, bundle, orch_worker, name="no_change_orch")

    assert run_res.status != "COMPLETED"
    assert run_res.promoted_commit == ""
    assert GitSandbox.main_commit(repo, "main") == initial_head
    assert reviewer.calls == []


# ---------------------------------------------------------------------------
# 7. Repair turn (attempt >= 2 with revision_feedback) with declared conditions
# ---------------------------------------------------------------------------


def test_repair_turn_revision_feedback_falsified_vs_confirmed(tmp_path: Path) -> None:
    repo, _ = _make_shipping_repo(tmp_path, "repo_repair_turn")
    bundle, beh_id = _qualified_v2_bundle(repo, tmp_path, max_attempts=2)
    feedback = f"Previous attempt failed {beh_id}: path_coupon_free_standard was UNMET."

    # Subcase A: repair turn supplies change-only fix with conditions -> falsified_change_only & refused
    bad_client = ScriptedModelClient(
        [
            {
                "summary": "Short-circuit FREESHIP coupon to 0",
                "change_condition": "path_coupon_free_standard",
                "preserve_condition": "path_express_surcharge_preserved",
                "operations": _write_op(CHANGE_ONLY_REGRESSION),
            },
            {"action": "finish", "summary": "Try to finish falsified repair turn"},
        ]
    )
    bad_worker = build_model_worker(bad_client, enable_inspection=True, enable_checks=True)
    bad_res, _ = _run_direct_worker(
        repo,
        tmp_path,
        bundle,
        bad_worker,
        attempt=2,
        revision_feedback=feedback,
        name="repair_turn_bad",
    )
    assert bad_res.ok is False
    bad_hyp = bad_res.extra.get("hypothesis_verification")
    assert isinstance(bad_hyp, dict)
    assert bad_hyp["status"] == "falsified_change_only"
    assert bad_hyp["change_met"] is True
    assert bad_hyp["preserve_met"] is False
    assert bad_hyp["approval"] is False

    # Subcase B: repair turn supplies complete fix with conditions -> confirmed & accepted for outer gates
    good_client = ScriptedModelClient(
        [
            {
                "summary": "Waive standard shipping only for FREESHIP >= 5000",
                "change_condition": "path_coupon_free_standard",
                "preserve_condition": "path_express_surcharge_preserved",
                "operations": _write_op(COMPLETE_FIX),
            },
        ]
    )
    good_worker = build_model_worker(good_client, enable_inspection=True, enable_checks=True)
    good_res, _ = _run_direct_worker(
        repo,
        tmp_path,
        bundle,
        good_worker,
        attempt=2,
        revision_feedback=feedback,
        name="repair_turn_good",
    )
    assert good_res.ok is True
    good_hyp = good_res.extra.get("hypothesis_verification")
    assert isinstance(good_hyp, dict)
    assert good_hyp["status"] == "confirmed"
    assert good_hyp["change_met"] is True
    assert good_hyp["preserve_met"] is True
    assert good_hyp["approval"] is False


# ---------------------------------------------------------------------------
# 8. Zero private test leakage across all prompts and hypothesis metadata
# ---------------------------------------------------------------------------


def test_zero_private_test_leakage_in_prompts_and_hypothesis_metadata(tmp_path: Path) -> None:
    repo, _ = _make_shipping_repo(tmp_path, "repo_no_leak")
    bundle, beh_id = _qualified_v2_bundle(repo, tmp_path, max_attempts=1)

    payloads = [
        {"action": "edit", "operations": _write_op(WRONG_THRESHOLD_10000)},
        {"action": "check", "criterion_id": beh_id, "gap": "Check coupon behavior"},
        {
            "action": "edit",
            "rationale": "Return 0 for FREESHIP coupon",
            "change_condition": "path_coupon_free_standard",
            "preserve_condition": "path_express_surcharge_preserved",
            "operations": _write_op(CHANGE_ONLY_REGRESSION),
        },
        _inspect_rates_action(),
        {
            "action": "edit",
            "rationale": "Waive standard fee only so express surcharge stays intact",
            "change_condition": "path_coupon_free_standard: standard fee waived",
            "preserve_condition": "path_express_surcharge_preserved: express surcharge preserved",
            "operations": _write_op(COMPLETE_FIX),
        },
        {"action": "finish", "summary": "Completed shipping coupon fix"},
    ]

    client = ScriptedModelClient(payloads)
    worker = build_model_worker(client, enable_inspection=True, enable_checks=True)
    res, _ = _run_direct_worker(repo, tmp_path, bundle, worker, name="no_leak")

    assert res.ok is True
    assert res.extra.get("hypothesis_verification", {}).get("status") == "confirmed"
    assert len(res.extra.get("hypothesis_verifications", [])) == 2

    all_prompt_text = "\n".join(
        content for call_msgs in client.recorded_messages for _role, content in call_msgs
    )
    all_result_text = json.dumps(
        {
            "summary": res.summary,
            "error": res.error,
            "execution_log": res.execution_log,
            "extra": res.extra,
        },
        ensure_ascii=False,
    )

    forbidden_secrets = (*PRIVATE_CANARY_METHODS, *PRIVATE_CANARY_ASSERTIONS, "RequirementTests")
    for secret in forbidden_secrets:
        assert secret not in all_prompt_text, f"Private test detail {secret!r} leaked into model prompt!"
        assert secret not in all_result_text, f"Private test detail {secret!r} leaked into WorkerResult metadata!"


# ---------------------------------------------------------------------------
# 9. Adversarial edge cases: prefix path IDs, Tier-2 authority, terminal unknown
# ---------------------------------------------------------------------------


def test_v2_path_id_prefix_substring_boundaries_no_false_match_or_ambiguity(tmp_path: Path) -> None:
    """Path ID matching must respect identifier boundaries, not raw substring containment."""
    repo, _ = _make_shipping_repo(tmp_path, "repo_prefix_paths")
    contract = seal(
        {
            "version": 2,
            "objective": OBJECTIVE,
            "repair_path": TARGET_FILE,
            "requirements": [
                {"id": "req_c", "statement": "FREESHIP waives standard shipping."},
                {"id": "req_e", "statement": "Express surcharge stays 1200."},
                {"id": "req_ev", "statement": "VIP express surcharge stays 1200."},
            ],
            "behavior_paths": [
                {
                    "id": "path_coupon",
                    "requirement_id": "req_c",
                    "role": "change",
                    "entry": "calculate_shipping_cents(6000, weight_kg=3.0, coupon_code='FREESHIP')",
                    "steps": ["Apply FREESHIP waiver"],
                    "outcome": "Returns 0",
                },
                {
                    "id": "path_express",
                    "requirement_id": "req_e",
                    "role": "invariant",
                    "entry": "calculate_shipping_cents(3000, weight_kg=2.0, express=True)",
                    "steps": ["Add express surcharge"],
                    "outcome": "Returns 1900",
                },
                {
                    "id": "path_express_vip",
                    "requirement_id": "req_ev",
                    "role": "invariant",
                    "entry": "calculate_shipping_cents(6000, weight_kg=2.0, vip_member=True, express=True, coupon_code='FREESHIP')",
                    "steps": ["Preserve VIP express surcharge"],
                    "outcome": "Returns 1200",
                },
            ],
            "checks": [
                {"test_name": "test_c_prefix", "requirement_id": "req_c", "role": "change", "path_id": "path_coupon"},
                {"test_name": "test_e_prefix", "requirement_id": "req_e", "role": "invariant", "path_id": "path_express"},
                {"test_name": "test_ev_prefix", "requirement_id": "req_ev", "role": "invariant", "path_id": "path_express_vip"},
            ],
            "open_questions": [],
            "source": (
                "import os, sys, unittest\n"
                "sys.path.insert(0, os.path.abspath('src'))\n"
                "from shipping_policy.calculator import calculate_shipping_cents\n"
                "class RequirementTests(unittest.TestCase):\n"
                "    def test_c_prefix(self):\n"
                "        self.assertEqual(calculate_shipping_cents(6000, weight_kg=3.0, coupon_code='FREESHIP'), 0)\n"
                "    def test_e_prefix(self):\n"
                "        self.assertEqual(calculate_shipping_cents(3000, weight_kg=2.0, express=True), 1900)\n"
                "    def test_ev_prefix(self):\n"
                "        self.assertEqual(calculate_shipping_cents(6000, weight_kg=2.0, vip_member=True, express=True, coupon_code='FREESHIP'), 1200)\n"
            ),
        }
    )
    boundary = BoundarySpec("requirement_prefix", "goal_prefix", fs_whitelist=(TARGET_FILE,), isolation="host-process")
    proof = qualify(repo, contract, [TARGET_FILE], boundary, tmp_path / "qual_prefix", driver=HostProcessDriver())
    assert proof["decision"] == "READY"
    smoke = AcceptanceCriterion(
        "crit_smoke_prefix", AssertionKind.SCRIPT, "smoke", command=f"{sys.executable} -c 'assert True'"
    )
    node = PlanNode("node_prefix", OBJECTIVE, expected_artifacts=(TARGET_FILE,))
    bundle = bind_bundle(
        SpecBundle(GoalSpec("goal_prefix", OBJECTIVE, acceptance_criteria=(smoke,)), PlanSpec("plan_prefix", "goal_prefix", nodes=(node,)), boundary, MetaSpec.default()),
        contract,
        proof,
    )
    beh_id = [c.criterion_id for c in bundle.goal.acceptance_criteria if c.criterion_id.startswith("behavior-")][0]

    # Subcase A: naming `path_express_vip` must NOT collide with prefix `path_express`
    ok_payloads = [
        {"action": "edit", "operations": _write_op(WRONG_THRESHOLD_10000)},
        {"action": "check", "criterion_id": beh_id, "gap": "Check tree 1"},
        {"action": "edit", "operations": _write_op(WRONG_THRESHOLD_8000)},
        _inspect_rates_action(),
        {
            "action": "edit",
            "rationale": "Waive standard fee only using rate constants",
            "change_condition": "path_coupon",
            "preserve_condition": "path_express_vip",
            "operations": _write_op(COMPLETE_FIX),
        },
        {"action": "finish", "summary": "Complete fix"},
    ]
    res_ok, _ = _run_direct_worker(
        repo,
        tmp_path,
        bundle,
        build_model_worker(ScriptedModelClient(ok_payloads), enable_inspection=True, enable_checks=True),
        name="prefix_ok",
    )
    assert res_ok.ok is True
    hyp = res_ok.extra.get("hypothesis_verification")
    assert isinstance(hyp, dict)
    assert hyp["status"] == "confirmed"
    assert hyp["preserve_path"] == "path_express_vip"
    assert hyp["approval"] is False

    # Subcase B: naming fake identifier `path_express_bogus` must NOT falsely match prefix `path_express`
    bad_payloads = [
        {"action": "edit", "operations": _write_op(WRONG_THRESHOLD_10000)},
        {"action": "check", "criterion_id": beh_id, "gap": "Check tree 1"},
        {"action": "edit", "operations": _write_op(WRONG_THRESHOLD_8000)},
        _inspect_rates_action(),
        {
            "action": "edit",
            "rationale": "Waive standard fee only",
            "change_condition": "path_coupon",
            "preserve_condition": "path_express_bogus",
            "operations": _write_op(COMPLETE_FIX),
        },
    ]
    res_bad, final_bad = _run_direct_worker(
        repo,
        tmp_path,
        bundle,
        build_model_worker(ScriptedModelClient(bad_payloads), enable_inspection=True, enable_checks=True),
        name="prefix_bad",
    )
    assert res_bad.ok is False
    assert res_bad.error == "worker_no_progress"
    assert final_bad == WRONG_THRESHOLD_8000


def test_confirmed_hypothesis_never_overrides_authoritative_tier2_revise(tmp_path: Path) -> None:
    """Even with status='confirmed', approval=False means outer Tier-2 REVISE still blocks promotion."""
    repo, initial_head = _make_shipping_repo(tmp_path, "repo_tier2_authority")
    bundle, beh_id = _qualified_v2_bundle(repo, tmp_path, max_attempts=1)

    class RevisingReviewer:
        def __init__(self) -> None:
            self.calls: list[str] = []

        def complete(self, prompt: str, *, subject_digest: str) -> str:
            self.calls.append(subject_digest)
            return json.dumps(
                {
                    "reasons": ["Authoritative Tier-2 requires an additional edge-case guard."],
                    "violations": ["Reject negative weight_kg values explicitly before computing shipping."],
                    "subject_digest": subject_digest,
                    "confidence": 0.9,
                    "decision": "REVISE",
                }
            )

    payloads = [
        {"action": "edit", "operations": _write_op(WRONG_THRESHOLD_10000)},
        {"action": "check", "criterion_id": beh_id, "gap": "Check threshold 10000"},
        {
            "action": "edit",
            "rationale": "Waive standard fee only so express surcharge stays intact",
            "change_condition": "path_coupon_free_standard",
            "preserve_condition": "path_express_surcharge_preserved",
            "operations": _write_op(COMPLETE_FIX),
        },
        {"action": "finish", "summary": "Confirmed hypothesis candidate"},
    ]
    worker = build_model_worker(ScriptedModelClient(payloads), enable_inspection=True, enable_checks=True)
    store = EventStore(tmp_path / "tier2_authority.sqlite3")
    reviewer = RevisingReviewer()
    try:
        orchestrator = RunOrchestrator(
            store=store,
            repo_path=repo,
            run_root=tmp_path / "run_root_tier2_authority",
            bundle=bundle,
            worker=worker,
            tier2=Tier2Gate(reviewer=reviewer),
            target_branch="main",
            require_spec_approval=False,
        )
        run_res = orchestrator.run()
    finally:
        store.close()

    assert len(reviewer.calls) == 1
    assert run_res.status != "COMPLETED"
    assert run_res.promoted_commit == ""
    assert GitSandbox.main_commit(repo, "main") == initial_head


def test_repair_turn_terminal_edit_with_interrupted_check_records_unknown(tmp_path: Path) -> None:
    """A terminal repair edit whose check raises RuntimeError records unknown and refuses promotion."""
    repo, _ = _make_shipping_repo(tmp_path, "repo_terminal_unknown")
    bundle, beh_id = _qualified_v2_bundle(repo, tmp_path, max_attempts=2)
    feedback = f"Attempt 1 failed {beh_id}: path_coupon_free_standard was UNMET."

    def _always_interrupt(_sandbox, _context, _request: CheckRequest) -> CheckObservation:
        raise RuntimeError("check runner interrupted on terminal repair verification")

    client = ScriptedModelClient(
        [
            {
                "summary": "Waive standard fee only for FREESHIP >= 5000",
                "change_condition": "path_coupon_free_standard",
                "preserve_condition": "path_express_surcharge_preserved",
                "operations": _write_op(COMPLETE_FIX),
            }
        ]
    )
    worker = build_model_worker(client, enable_inspection=True, enable_checks=True)
    worker.check_context = _always_interrupt
    res, _ = _run_direct_worker(
        repo,
        tmp_path,
        bundle,
        worker,
        attempt=2,
        revision_feedback=feedback,
        name="terminal_unknown",
    )

    assert res.ok is False
    hyp = res.extra.get("hypothesis_verification")
    assert isinstance(hyp, dict)
    assert hyp["status"] == "unknown"
    assert hyp["approval"] is False
    assert hyp["status"] != "confirmed"
    assert not hyp["status"].startswith("falsified")
