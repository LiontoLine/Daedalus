"""Run orchestration: the loop that turns a frozen spec into committed work.

This is the only place the pieces meet. The order of operations inside one step is the
whole design in miniature:

    lease -> worktree -> run worker -> artifact -> Tier-1 -> Tier-2 -> commit
          -> integrate into the run branch (rebase + re-gate if it moved) -> promote

Concurrency model (Spec §6.4). The control plane is **single-threaded**; only the
untrusted worker runs concurrently. Leases, gates, managed refs, commits, integration
and workflow projections remain on this thread. Workers may edit their isolated files
and stage private indexes to capture immutable observation trees, never advance refs
or decide acceptance.

Integration model (Spec §11.2). Steps integrate into a **run branch**, not into the
authoritative branch. Independent steps therefore all branch from the same integration
point and can run at the same time, while a partial failure still leaves the target
branch untouched. When a step's commit is not a fast-forward of the run branch, the
sequence is exactly the one the spec prescribes:

    REBASE_REQUIRED -> rebase -> Tier-1 -> Tier-2 -> commit -> integrate

A rebase that conflicts, or a re-gate that fails, returns the step to REVISE instead of
landing work whose evidence no longer describes the tree it would land on.
"""

from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from itertools import chain
from pathlib import Path
from typing import Any

from daedalus.application.approvals import ApprovalService, execution_authorization_required
from daedalus.application.artifact_cache import ArtifactCache, ReuseKey, reuse_key_for
from daedalus.application.budget_policy import attempt_cap_for, should_allow_retry
from daedalus.application.execution_log import execution_log_ref
from daedalus.application.coding_worker import (
    safe_engineering_diagnosis,
    safe_engineering_observations,
)
from daedalus.application.inspection import safe_receipts
from daedalus.application.source_context import failure_excerpt
from daedalus.application.fsm_service import StateMachineService
from daedalus.application.identity import (
    IdentityRequired,
    OwnerRegistry,
    decision_needs_signature,
)
from daedalus.application.observability import get_logger, log_context
from daedalus.application.gatekeeper.decision import GateDecision
from daedalus.application.gatekeeper.pipeline import (
    GateOutcome,
    Gatekeeper,
    gate_result_digest,
)
from daedalus.application.gatekeeper.tier1 import Tier1Gate
from daedalus.application.gatekeeper.tier2 import Tier2Gate
from daedalus.application.repair_evidence import settled_acceptance
from daedalus.application.requirement_evidence import model_behavior_evidence, verify_seal
from daedalus.application.scheduler import Quota, Scheduler
from daedalus.application.worker import CodingWorker, WorkerContext, WorkerResult
from daedalus.application.worker_checks import observed_behavior_paths, safe_check_receipts
from daedalus.application.worktree_pool import WorktreePool
from daedalus.domain.artifacts import Artifact
from daedalus.domain.canonical import digest_of, sha256_hex
from daedalus.domain.approval import ApprovalDecision, Approval, approval_required
from daedalus.domain.events import Event
from daedalus.domain.fsm import RunState, StepState, execution_counters
from daedalus.domain.ids import new_id, utc_now
from daedalus.domain.spec import PlanNode, SpecBundle, node_subject_digest
from daedalus.errors import (
    BoundaryViolation,
    CommitConflict,
    DaedalusError,
    SpecApprovalRequired,
    SpecDigestMismatch,
)
from daedalus.infrastructure.git_sandbox import GitSandbox, fast_forward_branch
from daedalus.infrastructure.redact import redact_text
from daedalus.infrastructure.sandbox import DriverChoice, DriverRegistry, IsolationUnavailable
from daedalus.infrastructure.store.event_store import EventStore, idempotency_key
from daedalus.model.base import TokenBudget
from daedalus.security.outbound import SecretInPayload

#: Failure classes that must never be auto-retried (Spec §17). Retrying these spends
#: budget on a question whose answer cannot change, and in the boundary case would
#: mean repeatedly asking a model to do something it is not permitted to do.
logger = get_logger("orchestrator")

#: How much of a diff is kept for the console. Large enough for a real review, small enough
#: that a pathological patch cannot bloat the event store.
PATCH_PREVIEW_BYTES = 262_144

#: Module-level so the test suite can replace it once instead of threading a no-op sleeper
#: through every orchestrator construction. Production keeps a real sleep.
_DEFAULT_SLEEPER: Any = time.sleep


NON_RETRYABLE_ERRORS = frozenset(
    {
        "boundary_violation",
        "meta_spec_violation",
        "spec_digest_mismatch",
        "illegal_transition",
        "commit_conflict",
        "model_budget_exceeded",
        "model_call_failed",
        "model_usage_unknown",
        "worker_no_progress",
        "worker_action_limit",
        "worker_deadline_exceeded",
        "isolation_unavailable",
        "model_tls_configuration_error",
        "model_tls_verification_failed",
        "execution_environment_unavailable",
        # A credential in a file does not disappear by trying again.
        "secret_in_payload",
        # An approval that is absent, unauthorised or unverifiable is a decision about a
        # principal, not a transient fault. Retrying asks the same question and gets the same
        # answer, while implying the operator only needs to wait.
        "signature_required",
        "signature_mismatch",
        "identity_required",
        "owner_not_registered",
        "owner_revoked",
        "insufficient_authority",
        "signing_key_unavailable",
    }
)


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class StepOutcome:
    step_id: str
    node_id: str
    state: str
    attempt: int
    decision: str = ""
    commit: str = ""
    artifact_digest: str = ""
    feedback: str = ""
    tokens_used: int = 0
    duration_ms: int = 0
    reasons: tuple[str, ...] = ()
    rebased: int = 0

    @property
    def committed(self) -> bool:
        return self.state == StepState.COMMITTED.value

    def to_row(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "node_id": self.node_id,
            "state": self.state,
            "attempt": self.attempt,
            "gate": self.decision,
            "commit": self.commit[:12],
            "artifact": self.artifact_digest[:12],
            "tokens": self.tokens_used,
            "duration_ms": self.duration_ms,
            "rebased": self.rebased,
            "feedback": self.feedback[:160],
        }


@dataclass
class RunResult:
    run_id: str
    execution_id: str
    spec_digest: str
    status: str
    steps: list[StepOutcome] = field(default_factory=list)
    commits: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    worktree_path: str = ""
    tokens_used: int = 0
    run_branch: str = ""
    promoted_commit: str = ""
    rebase_count: int = 0
    escalated_steps: tuple[str, ...] = ()
    goal_audit: dict[str, Any] = field(default_factory=dict)

    @property
    def committed_count(self) -> int:
        return len([s for s in self.steps if s.committed])

    @property
    def all_committed(self) -> bool:
        return bool(self.steps) and all(s.committed for s in self.steps)

    def describe(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "execution_id": self.execution_id,
            "spec_digest": self.spec_digest,
            "status": self.status,
            "steps": [s.to_row() for s in self.steps],
            "commits": [c[:12] for c in self.commits],
            "committed": self.committed_count,
            "tokens_used": self.tokens_used,
            "worktree_path": self.worktree_path,
            "run_branch": self.run_branch,
            "promoted_commit": self.promoted_commit[:12],
            "rebase_count": self.rebase_count,
            "escalated_steps": list(self.escalated_steps),
            "goal_audit": self.goal_audit,
            "notes": self.notes,
        }


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


@dataclass
class RunOrchestrator:
    """Owns one DAG run against one frozen spec digest."""

    store: EventStore
    repo_path: Path
    run_root: Path
    bundle: SpecBundle
    worker: CodingWorker = field(default_factory=lambda: _default_worker())
    tier2: Tier2Gate | None = None
    quota: Quota = field(default_factory=Quota)
    target_branch: str = "main"
    actor: str = "orchestrator"
    run_id: str = ""
    execution_id: str = ""
    parent_execution_id: str = ""
    replay_from_commit: str = ""
    correlation_id: str = ""
    max_steps_per_run: int = 64
    #: Spec §13.2 artifact reuse. Off by default so an ordinary run never silently skips
    #: work; a replay turns it on deliberately.
    reuse_artifacts: bool = False
    # None is an ordinary same-spec replay; an explicit empty list forces every node to run.
    replay_reusable_nodes: tuple[str, ...] | None = None
    #: Only an explicit authority decision may park execution; ordinary failures close
    #: FAILED/PARTIAL_FAILURE. Final delivery review is configured independently.
    park_on_escalation: bool = True
    #: Noncritical manual review is deferred to full-delivery validation. CRITICAL
    #: execution authorization remains mandatory before its candidate may commit.
    manual_review_levels: tuple[str, ...] = ("critical",)
    #: Resume mode: continue a run that was parked, applying recorded owner decisions.
    resume: bool = False
    #: Spec §3.2 / §10: a HIGH or CRITICAL spec must carry an owner approval before any work
    #: starts. Enforced rather than documented, because "we meant to get sign-off" is how an
    #: unreviewed high-risk change ships.
    require_spec_approval: bool = True
    #: Explicit container image; empty uses the deployment's registry default.
    sandbox_image: str = ""
    #: Spec §11.1 commit precondition. 0 disables.
    execution_ttl_sec: int = 86_400
    #: Spec §17 exponential backoff between infrastructure retries.
    retry_backoff_sec: float = 1.0
    retry_backoff_factor: float = 2.0
    retry_backoff_cap_sec: float = 30.0
    #: Injected so tests can observe the delay instead of waiting for it.
    sleeper: Any = None
    #: Spec §3.2 owner identity + approval authority. Injected rather than constructed here,
    #: because whether verification is enforced is a property of the deployment, not of a run.
    identity: OwnerRegistry | None = None

    # New service/CLI tasks opt in; historical callers retain their frozen execution contract.
    goal_audit_enabled: bool = False
    #: When True (with goal_audit_enabled on LOW/NORMAL risk), rebasing onto sibling commits
    #: that are strictly disjoint in both file paths and Python AST imports re-runs full Tier-1
    #: on the rebased tree while deferring redundant per-step Tier-2 review to final Goal Audit.
    fast_disjoint_rebase_review: bool = False
    #: When True (or enabled via node.extra["budget_policy"]["progress_gated_retry"]),
    #: Attempt >= 2 retries require verifiable positive progress and decaying attempt caps.
    progress_gated_retry: bool = False
    independent_validation_levels: tuple[str, ...] = ()
    _independent_approved_commit: str = field(default="", init=False, repr=False)
    _independent_validation_id: str = field(default="", init=False, repr=False)
    goal_stage_parent: str = ""
    goal_stage_number: int = 1
    stage_feedback: str = ""
    _goal_approved_commit: str = field(default="", init=False, repr=False)
    _replay_history: tuple[Event, ...] | None = field(default=None, init=False, repr=False)

    fsm: StateMachineService = field(init=False)
    pool: WorktreePool | None = field(default=None, init=False)
    budget: TokenBudget = field(init=False)
    #: Set by `_rebase_and_integrate` when a rebase or re-gate fails, so the caller can
    #: return the already-constructed StepOutcome. A rebase is a nested failure path, and
    #: threading an outcome through the success return type would hide that.
    _rebase_failure: StepOutcome | None = field(default=None, init=False, repr=False)
    _rebase_gate: GateOutcome | None = field(default=None, init=False, repr=False)
    #: The step whose worker is currently spending tokens, for the metric recorder.
    _current_step_id: str = field(default="", init=False, repr=False)
    cache: ArtifactCache = field(init=False)
    #: The isolation actually in force, decided once per run and recorded with it.
    isolation: DriverChoice | None = field(default=None, init=False)

    def __post_init__(self) -> None:
        self.bundle.validate()
        self.goal_audit_enabled = (
            self.goal_audit_enabled or self.bundle.plan.integrated_acceptance
            or self._requires_delivery_review()
        )
        self.fsm = StateMachineService(self.store)
        # Spec §3.2, fail-closed. Every construction site that forgot `identity=` silently
        # disabled owner verification, because the policy read
        # `self.identity is not None and self.identity.enforced`. Three separate bypasses
        # (`daedalus run`, `daedalus replay`, and `resume_run`) were exactly that omission —
        # and no test failed, because the default was fail-open.
        #
        # Deriving the registry from the workspace instead means the control's state comes
        # from the enrolment that actually exists, not from whether a caller remembered a
        # keyword argument. A workspace with no owners behaves exactly as before; a workspace
        # with an owner is verified no matter which entry point reaches it. The parameter
        # stays injectable so tests and callers can supply a specific environment.
        if self.identity is None:
            self.identity = OwnerRegistry.for_store(self.store)
        self.cache = ArtifactCache(store=self.store, enabled=self.reuse_artifacts)
        self.run_id = self.run_id or new_id("run")
        self.execution_id = self.execution_id or new_id("exec")
        self.correlation_id = self.correlation_id or new_id("corr")
        self.budget = TokenBudget(
            max_tokens_per_step=self.bundle.boundary.max_tokens_per_step,
            max_tokens_per_run=self.quota.max_tokens_per_run,
            on_record=self._record_model_usage,
        )
        self._select_isolation()

    def _select_isolation(self) -> None:
        """Decide the process-isolation mechanism before any work starts.

        Done in `__post_init__` so an unavailable level is refused before a spec is registered
        or a run row exists. Selecting it lazily would mean a deployment could believe it was
        running containers until the first escalated step told it otherwise.
        """
        registry = DriverRegistry.default(
            **({"image": self.sandbox_image} if self.sandbox_image else {})
        )
        self.isolation = registry.select(
            self.bundle.boundary, requested=self.bundle.boundary.isolation
        )
        report = self.isolation.report
        logger.info(
            "isolation: %s (%s)", report.driver, self.isolation.reason
        )
        if not report.network.enforced:
            logger.warning(
                "network_policy=%s is enforced at gate time only under %s; commands can still "
                "reach the network at runtime",
                self.bundle.boundary.network_policy.value,
                report.driver,
            )

    def _record_queue_and_parallelism(self, step_id: str) -> None:
        """Spec §15's `queue_latency` and the aggregate behind `resource_usage`.

        Queue latency is measured once per run: the delay between the run being created and its
        first step starting. Measuring it per step would average in the time each attempt spent
        running, which is not queueing.
        """
        existing = self.store.connection.execute(
            "SELECT COUNT(*) AS n FROM metrics WHERE name = 'queue_latency_ms' AND run_id = ?",
            (self.run_id,),
        ).fetchone()
        if existing is not None and int(existing["n"]) == 0:
            run = self.store.get_run(self.run_id)
            if run is not None:
                from datetime import UTC, datetime

                try:
                    created = datetime.fromisoformat(
                        str(run["created_at"]).replace("Z", "+00:00")
                    )
                    waited_ms = max(
                        0.0, (datetime.now(UTC) - created).total_seconds() * 1000
                    )
                except ValueError:
                    waited_ms = 0.0
                self.store.record_metric(
                    name="queue_latency_ms",
                    value=waited_ms,
                    unit="ms",
                    run_id=self.run_id,
                    step_id=step_id,
                )
        _cpu, _memory, in_flight = self.scheduler().in_flight_resources()
        self.store.record_metric(
            name="peak_parallel_steps",
            value=float(in_flight),
            unit="count",
            run_id=self.run_id,
            step_id=step_id,
        )

    def _sleep_before_retry(self, attempt: int) -> None:
        """Wait before retrying, with exponential backoff (Spec §17)."""
        base = self.retry_backoff_sec
        if base <= 0:
            return
        delay = min(base * (self.retry_backoff_factor ** max(0, attempt - 1)), self.retry_backoff_cap_sec)
        sleep = self.sleeper or _DEFAULT_SLEEPER
        logger.info("backing off %.1fs before retrying (attempt %d)", delay, attempt)
        self.store.record_metric(
            name="retry_backoff_ms",
            value=delay * 1000,
            unit="ms",
            run_id=self.run_id,
            labels={"attempt": attempt},
        )
        sleep(delay)

    def _execution_expired(self) -> bool:
        """Spec §11.1: a commit requires the execution to still be current."""
        if self.execution_ttl_sec <= 0:
            return False
        run = self.store.get_run(self.run_id)
        if run is None:
            return False
        from datetime import UTC, datetime

        try:
            created = datetime.fromisoformat(str(run["created_at"]).replace("Z", "+00:00"))
        except ValueError:
            return False
        age = (datetime.now(UTC) - created).total_seconds()
        return age > self.execution_ttl_sec

    def _record_model_usage(self, completion: Any) -> None:
        """Persist Spec §15's model metrics for every call the run makes.

        The budget's thread-local attempt identity follows the actual model caller rather
        than whichever step happened to be prepared last on the control-plane thread.
        """
        step_id = completion.raw.get("budget_step_id", self._current_step_id)
        attempt = completion.raw.get("budget_attempt", 0)
        self.store.record_metric(
            name="llm_tokens",
            value=float(completion.total_tokens),
            unit="tokens",
            run_id=self.run_id,
            step_id=step_id,
            labels={"model": completion.model or "unknown", "phase": completion.raw.get("phase", "execution"),
                    "failed_response": bool(completion.raw.get("failed_response")), "attempt": attempt},
        )
        self.store.record_metric(
            name="llm_calls",
            value=1.0,
            unit="count",
            run_id=self.run_id,
            step_id=step_id,
            labels={"model": completion.model or "unknown", "attempt": attempt},
        )
        self.store.record_metric(
            name="llm_latency_ms",
            value=float(getattr(completion, "latency_ms", 0) or 0),
            unit="ms",
            run_id=self.run_id,
            step_id=step_id,
            labels={"model": completion.model or "unknown", "attempt": attempt},
        )

    def _restore_model_budget(self) -> None:
        """Rebuild reported spend, including the current attempt's later re-gates."""
        steps = {str(s["step_id"]): int(s["attempt"]) for s in self.store.list_steps(self.run_id)}
        usage: dict[tuple[str, int], int] = {}
        total = 0
        for row in self.store.connection.execute(
            "SELECT step_id,value,labels FROM metrics WHERE name='llm_tokens' AND run_id=?",
            (self.run_id,),
        ):
            tokens = int(row["value"])
            if tokens < 0 or tokens != row["value"]:
                raise DaedalusError("model usage has an invalid token count")
            total += tokens
            step_id = str(row["step_id"] or "")
            if not step_id:
                continue  # completed planning/goal reviews do not consume a pending step
            labels = json.loads(row["labels"] or "{}")
            attempt = labels.get("attempt", steps.get(step_id, 0))
            if type(attempt) is not int or attempt < 0:
                raise DaedalusError("model usage has an invalid attempt identity")
            key = (step_id, attempt)
            usage[key] = usage.get(key, 0) + tokens
        self.budget.run_used = total
        for (step_id, attempt), tokens in usage.items():
            with self.budget.step_scope(step_id, attempt):
                self.budget.step_used = tokens

    # ------------------------------------------------------------------- spec
    @property
    def spec_digest(self) -> str:
        return self.bundle.digest()

    def register_spec(self) -> bool:
        """Freeze the spec in the registry. Returns False if already registered."""
        inserted = self.store.register_spec(
            spec_digest=self.spec_digest,
            goal_id=self.bundle.goal.goal_id,
            spec_version=self.bundle.spec_version,
            document=self.bundle.to_dict(),
            risk_level=self.bundle.goal.risk_level.value,
            owner_id=self.bundle.owner_id,
            parent_spec_digest=self.bundle.parent_spec_digest,
        )
        if inserted:
            self.store.append(
                aggregate_id=f"spec:{self.bundle.goal.goal_id}",
                execution_id=self.execution_id,
                event_type="SpecRegistered",
                actor=self.actor,
                payload={
                    "goal_id": self.bundle.goal.goal_id,
                    "spec_digest": self.spec_digest,
                    "spec_version": self.bundle.spec_version,
                    "risk_level": self.bundle.goal.risk_level.value,
                    "parent_spec_digest": self.bundle.parent_spec_digest,
                },
                correlation_id=self.correlation_id,
            )
        return inserted

    # --------------------------------------------------------------------- setup
    def create_run(self, *, base_ref: str = "HEAD") -> WorktreePool:
        """Create the run branch and the worktree pool that integrates into it."""
        base_commit = self.replay_from_commit or GitSandbox.main_commit(self.repo_path, base_ref)
        pool = WorktreePool(
            repo_path=self.repo_path,
            run_root=self.run_root,
            run_id=self.run_id,
            base_commit=base_commit,
            target_branch=self.target_branch,
            max_size=max(1, self.quota.max_parallel_steps),
        )
        self.pool = pool
        self.store.project_run(
            {
                "run_id": self.run_id,
                "goal_id": self.bundle.goal.goal_id,
                "execution_id": self.execution_id,
                "spec_digest": self.spec_digest,
                "parent_execution_id": self.parent_execution_id,
                "replay_from_commit": self.replay_from_commit,
                "status": "PENDING",
                "base_commit": base_commit,
                "worktree_path": str(self.run_root),
                "branch": pool.run_branch,
                "correlation_id": self.correlation_id,
                "created_at": utc_now(),
                "updated_at": utc_now(),
            }
        )
        # Spec §19: an execution is an entity, not just a column scattered across other
        # tables. Recording it here is what makes "what was this execution, and what did it
        # produce?" a single query rather than a join the operator has to invent.
        #
        # NOTE: this projection is written *before* the authoritative `RunStarted` event and
        # outside its transaction, which contradicts the four-step order used everywhere else.
        # It is deliberate — the receipt must be durable the moment the run is accepted, so a
        # caller that is handed a run id can always look it up — and the consequence is that a
        # projection row can exist with no event. `recovery` reconciles exactly that case.
        self.store.upsert_execution(
            {
                "execution_id": self.execution_id,
                "run_id": self.run_id,
                "parent_execution_id": self.parent_execution_id,
                "replay_from_commit": self.replay_from_commit,
                "kind": "replay" if self.parent_execution_id else "run",
                "status": "RUNNING",
                "spec_digest": self.spec_digest,
                "started_at": utc_now(),
            }
        )
        self._touch_worker(status="IDLE")
        self.fsm.transition_run(
            run_id=self.run_id,
            execution_id=self.execution_id,
            event_type="RunStarted",
            actor=self.actor,
            payload={
                "goal_id": self.bundle.goal.goal_id,
                "spec_digest": self.spec_digest,
                "parent_execution_id": self.parent_execution_id,
                "replay_from_commit": self.replay_from_commit,
                "base_commit": base_commit,
                "run_branch": pool.run_branch,
                "max_parallel_steps": self.quota.max_parallel_steps,
                "quota": self.quota.describe(),
                "execution_ttl_sec": self.execution_ttl_sec,
                "manual_review_levels": list(self.manual_review_levels),
                "repo_path": str(self.repo_path),
                "reuse_artifacts": self.reuse_artifacts,
                "replay_reusable_nodes": (
                    list(self.replay_reusable_nodes) if self.replay_reusable_nodes is not None else None
                ),
                "target_branch": self.target_branch,
                "goal_audit_enabled": self.goal_audit_enabled,
                "independent_validation_levels": sorted(
                    set(self.independent_validation_levels)
                    | (set(self.manual_review_levels) - {"critical"})
                ),
                "goal_stage_parent": self.goal_stage_parent,
                "goal_stage_number": self.goal_stage_number,
                "isolation": self.isolation.describe() if self.isolation else None,
            },
            correlation_id=self.correlation_id,
        )
        if self.goal_audit_enabled or self.goal_stage_parent:
            from daedalus.application.repair_evidence import freeze_contract

            self.store.append(
                aggregate_id=f"run:{self.run_id}", execution_id=self.execution_id,
                event_type="TrunkExpectationsFrozen", actor=self.actor,
                payload=freeze_contract(self.bundle), correlation_id=self.correlation_id,
            )
        return pool

    def scheduler(self) -> Scheduler:
        return Scheduler(
            store=self.store,
            fsm=self.fsm,
            plan=self.bundle.plan,
            execution_id=self.execution_id,
            run_id=self.run_id,
            quota=self.quota,
            boundary=self.bundle.boundary,
            actor=self.actor,
            correlation_id=self.correlation_id,
        )

    # ------------------------------------------------------------------ the loop
    def run(self, *, max_rounds: int = 64) -> RunResult:
        """Drive one repository under an interprocess writer lock."""
        from daedalus.infrastructure.repository_lock import repository_lock
        with repository_lock(self.repo_path):
            if self.resume:
                from daedalus.application.service_lifecycle import assert_checkpoint_reviewed
                assert_checkpoint_reviewed(self.store, self.run_id, identity=self.identity)
            return self._drive_run(max_rounds=max_rounds)

    def _drive_run(self, *, max_rounds: int = 64) -> RunResult:
        """Drive the whole DAG to a terminal state."""
        self.assert_spec_may_run()
        pool = self.pool if self.pool is not None else self.create_run()
        scheduler = self.scheduler()
        scheduler.declare_all_nodes(self.spec_digest, base_commit=pool.base_commit)

        result = RunResult(
            run_id=self.run_id,
            execution_id=self.execution_id,
            spec_digest=self.spec_digest,
            status="RUNNING",
            worktree_path=str(self.run_root),
            run_branch=pool.run_branch,
        )
        terminal: set[str] = set()

        from daedalus.application.service_lifecycle import stop_requested
        if stop_requested():
            return self._park_for_service_stop(pool, result)

        if self.resume:
            self._restore_model_budget()
            self.budget.check()
            self._apply_resume(result, pool=pool, scheduler=scheduler)
            # Whether we are still parked is decided by whether any escalated step remains
            # *without* an answer, not by the run's status: the status only changes once we
            # decide to unpark, so reading it here would always look parked.
            if self._approval_step_ids():
                result.status = RunState.AWAITING_APPROVAL.value
                result.escalated_steps = tuple(self._approval_step_ids())
                result.notes.append(
                    "still parked: at least one escalated step has no owner decision yet, or "
                    "its approved content could not be committed"
                )
                return result
            for step in self.store.list_steps(self.run_id):
                if str(step["execution_id"]) != self.execution_id:
                    continue
                if StepState(str(step["state"])) in {
                    StepState.COMMITTED,
                    StepState.CANCELLED,
                    StepState.SUPERSEDED,
                    StepState.FAILED,
                    StepState.TIMEOUT,
                    StepState.ESCALATED,
                }:
                    terminal.add(str(step["step_id"]))
            self._restore_committed_receipts(result)
            if self.store.get_run(self.run_id)["status"] == "AWAITING_APPROVAL":
                self.fsm.transition_run(
                    run_id=self.run_id,
                    execution_id=self.execution_id,
                    event_type="RunResumed",
                    actor=self.actor,
                    payload={"reason": "owner decisions applied"},
                    correlation_id=self.correlation_id,
                )
            self.store.append(aggregate_id=f"run:{self.run_id}", execution_id=self.execution_id,
                event_type="AuditNote", actor="resume", payload={"message":"explicit resume; committed receipts restored without rerunning them"},
                correlation_id=self.correlation_id)
            result.notes.append("resumed explicitly from recorded decisions and commit receipts")

        for _round in range(max_rounds):
            if stop_requested():
                return self._park_for_service_stop(pool, result)
            decision = scheduler.refresh(self.spec_digest)
            for note in decision.notes:
                if note not in result.notes:
                    result.notes.append(note)

            for step_id in decision.to_escalate:
                self._escalate(step_id, "retry policy exhausted", result)
                terminal.add(step_id)

            admitted = [item for item in decision.to_activate if item not in terminal]
            if not admitted:
                if decision.deadlocked or self._is_finished():
                    break
                # Nothing runnable and nothing in flight: the remaining work waits on a
                # dependency that will never commit.
                break

            # --- control plane: reuse verified work, then admit the rest ---
            # A cache hit is decided before any worktree is created or any lease is
            # issued, so skipping a step costs nothing and cannot half-apply.
            to_run: list[str] = []
            for step_id in admitted:
                reused = self._try_cache_hit(step_id, pool=pool)
                if reused is None:
                    to_run.append(step_id)
                    continue
                result.steps.append(reused)
                result.commits.append(reused.commit)
                terminal.add(step_id)

            prepared: list[_PreparedStep] = []
            for step_id in to_run:
                # Spec §27 requires the logs to carry step_id and worker_id, not just the run.
                # Bound around each phase of the step rather than at the top of the run,
                # because the whole point is to tell one step's lines from another's — and
                # because a worker thread must not inherit another step's context.
                with log_context(step_id=step_id, worker_id=self.worker_id):
                    candidate = self._prepare_step(step_id, pool=pool, scheduler=scheduler)
                if candidate is not None:
                    prepared.append(candidate)

            # --- execution plane: run the untrusted workers concurrently ---
            executions = self._run_workers(prepared)

            # --- control plane: gate, commit and integrate, one step at a time ---
            for execution in executions:
                with log_context(
                    step_id=execution.prepared.step_id, worker_id=self.worker_id
                ):
                    outcome = self._finish_step(execution, pool=pool, scheduler=scheduler)
                    from daedalus.application.branch_repair import finish_step_repair

                    finish_step_repair(self, outcome)
                    result.steps.append(outcome)
                    if outcome.committed:
                        result.commits.append(outcome.commit)
                        result.rebase_count += outcome.rebased
                        terminal.add(outcome.step_id)
                    else:
                        self._handle_failed_step(outcome.step_id, outcome, result)
                        # REVISE stays eligible: the next round re-attempts it under a new
                        # lease and a fresh attempt counter. Everything else is terminal.
                        if StepState(outcome.state) is not StepState.REVISE:
                            terminal.add(outcome.step_id)
                    pool.release(outcome.step_id, keep=not outcome.committed)

            # An ordinary failure is not an approval request. Only a mandatory risk
            # authorization can interrupt execution; final review follows full acceptance.
            if self.park_on_escalation and self._approval_step_ids():
                self.fsm.transition_run(
                    run_id=self.run_id,
                    execution_id=self.execution_id,
                    event_type="RunEscalated",
                    actor=self.actor,
                    payload={"escalated_steps": self._approval_step_ids(),
                             "source": "execution_authorization"},
                    correlation_id=self.correlation_id,
                )
                pool.park()
                result.status = RunState.AWAITING_APPROVAL.value
                result.tokens_used = self.budget.run_used
                result.escalated_steps = tuple(self._approval_step_ids())
                result.notes.append(
                    "parked in AWAITING_APPROVAL: "
                    f"{len(result.escalated_steps)} step(s) need an owner decision; "
                    "run `daedalus approve` then `daedalus resume`"
                )
                return result

            if self._is_finished():
                break
        else:
            result.notes.append(
                f"loop budget exhausted after {max_rounds} rounds without reaching a "
                "terminal state; this indicates a retry cycle that the FSM could not "
                "resolve and is reported rather than hidden"
            )

        if stop_requested():
            return self._park_for_service_stop(pool, result)
        result.status = self._final_status()
        result.tokens_used = self.budget.run_used
        if result.status == "COMPLETED" and self.goal_audit_enabled:
            from daedalus.application.branch_repair import ensure_goal_delivery
            if not ensure_goal_delivery(self, pool, result):
                pool.park()
                return result
        result.tokens_used = self.budget.run_used
        if stop_requested():
            return self._park_for_service_stop(pool, result)
        self._integrate(pool, result)
        if result.status == "AWAITING_APPROVAL":
            pool.park()
            return result
        pool.destroy(keep_failed=False)
        self._close_run(result)
        return result

    def _park_for_service_stop(self, pool, result):
        """Keep verified receipts, leases settled, and the target branch unpublished."""
        run = self.store.get_run(self.run_id)
        if run["status"] == "RUNNING":
            self.fsm.transition_run(run_id=self.run_id, execution_id=self.execution_id,
                event_type="RunEscalated", actor=self.actor,
                payload={"reason": "service stopped at a recoverable boundary", "source": "service_shutdown"},
                correlation_id=self.correlation_id)
        from daedalus.application.service_lifecycle import CHECKPOINT_KIND
        self.store.append(aggregate_id=f"run:{self.run_id}", execution_id=self.execution_id,
            event_type="AuditNote", actor="service", payload={"kind": CHECKPOINT_KIND,
            "note": "停止在步骤批次边界；下次启动仅提醒，人工审查后继续", "automatic_resume": False})
        pool.park()
        result.status = "AWAITING_APPROVAL"
        result.tokens_used = self.budget.run_used
        result.notes.append("service checkpoint saved; manual review required before resuming")
        return result

    def _restore_committed_receipts(self, result: RunResult) -> None:
        receipts = {
            e.step_id: e.payload
            for e in self.store.events_for_execution(self.execution_id)
            if e.event_type in {"StepCommitted", "StepCacheHit"}
        }
        known = {s.step_id for s in result.steps}
        for step in self.store.list_steps(self.run_id):
            if (
                step["execution_id"] != self.execution_id
                or step["state"] != "COMMITTED"
                or step["step_id"] in known
            ):
                continue
            receipt = receipts.get(step["step_id"])
            if not receipt or not receipt.get("commit"):
                raise DaedalusError("committed step has no recorded commit receipt; refusing resume")
            result.steps.append(
                StepOutcome(
                    step_id=step["step_id"],
                    node_id=step["node_id"],
                    state="COMMITTED",
                    attempt=int(step["attempt"]),
                    commit=receipt["commit"],
                    artifact_digest=receipt.get("artifact_digest", ""),
                    decision="APPROVE",
                )
            )
            result.commits.append(receipt["commit"])


    def complete_validated_delivery(self) -> RunResult:
        from daedalus.application.independent_validation import IndependentValidationService, _head
        from daedalus.infrastructure.repository_lock import repository_lock

        with repository_lock(self.repo_path):
            from daedalus.application.service_lifecycle import assert_checkpoint_reviewed, stop_requested
            assert_checkpoint_reviewed(self.store, self.run_id, identity=self.identity)
            self.assert_spec_may_run()
            run = self.store.get_run(self.run_id)
            if run is None or run["status"] != "AWAITING_APPROVAL" or self._execution_expired():
                raise DaedalusError("validated delivery is no longer current")
            commit = _head(self.repo_path, run["branch"])
            receipt = IndependentValidationService(self.store, self.identity).authorise_delivery(
                self.run_id, commit
            )
            if self.goal_audit_enabled:
                goals = [
                    event for event in self.store.events_for(f"goal:{self.run_id}")
                    if event.event_type != "GoalTrunkSnapshot"
                ]
                if (
                    not goals
                    or goals[-1].event_type != "GoalAuditCompleted"
                    or goals[-1].payload.get("decision") != "APPROVE"
                    or goals[-1].payload.get("commit") != commit
                ):
                    raise DaedalusError("the existing goal approval does not authorize this commit")
                self._goal_approved_commit = commit
            steps = self.store.list_steps(self.run_id)
            if not steps or any(s["state"] != "COMMITTED" for s in steps):
                raise DaedalusError("validated delivery has unfinished steps")
            self._independent_approved_commit = commit
            self._independent_validation_id = receipt["validation_id"]
            result = RunResult(
                self.run_id, self.execution_id, self.spec_digest, "COMPLETED", run_branch=run["branch"]
            )
            self._restore_committed_receipts(result)
            self._restore_model_budget()
            self.budget.check()
            result.tokens_used = self.budget.run_used
            if stop_requested():
                if self.pool is None:
                    raise DaedalusError("delivery requires the recorded integration pool")
                return self._park_for_service_stop(self.pool, result)
            self.fsm.transition_run(
                run_id=self.run_id,
                execution_id=self.execution_id,
                event_type="RunResumed",
                actor=self.actor,
                payload={
                    "reason": "independent validation attested",
                    "validation_id": receipt["validation_id"],
                },
                correlation_id=self.correlation_id,
            )
            pool = self.pool
            if pool is None:
                raise DaedalusError("delivery requires the recorded integration pool")
            self._integrate(pool, result)
            pool.destroy(keep_failed=False)
            self._close_run(result)
            return result

    # ------------------------------------------------------------ spec approval
    def assert_spec_may_run(self) -> None:
        """Refuse to execute a HIGH/CRITICAL spec that no owner has signed off (Spec §3.2).

        Two different questions are answered here, and they are not the same question:

        * has anyone signed off at all?  — the original §10 requirement;
        * was that sign-off *verified*?  — the §3.2 requirement, which only bites once owner
          identity is enrolled or required.

        Keeping them apart is what lets a single-user workspace keep working while a
        deployment that has enrolled owners cannot be talked out of checking them.
        """
        if not self.require_spec_approval:
            return
        risk = self.bundle.goal.risk_level.value
        # The *requirement* is about high-risk change (§10). Enrolling owners raises the bar
        # for an approval that is given; it must not make every ordinary edit need one, or
        # operators would disable the control to get their work done.
        if risk not in {"high", "critical"}:
            return
        verified_required = self._identity_enforced() or self._requires_delivery_review()
        if self.store.is_spec_approved(self.spec_digest, verified_only=verified_required):
            return
        if verified_required and self.store.is_spec_approved(self.spec_digest):
            raise IdentityRequired(
                f"spec {self.spec_digest[:12]} has an owner approval, but it was not a "
                "verified signature, and this workspace verifies approvals. Re-approve it "
                f"with a signature: `daedalus approve-spec --spec {self.spec_digest} "
                "--by <owner> --signature <hex>`",
                spec_digest=self.spec_digest,
                risk_level=risk,
            )
        raise SpecApprovalRequired(
            f"spec {self.spec_digest[:12]} is risk={risk} and has no owner approval. "
            "Approve it first: `daedalus approve-spec --spec "
            f"{self.spec_digest} --by <you>`",
            spec_digest=self.spec_digest,
            risk_level=risk,
        )

    def approve_spec(self, *, approved_by: str, signature: str = "") -> None:
        """Record an owner's sign-off on the frozen spec, verified when identity is enforced."""
        if not approved_by.strip():
            raise SpecApprovalRequired(
                "a spec approval must name who gave it (Spec §27)"
            )
        risk = self.bundle.goal.risk_level
        # `register_spec` first: the registry reads the spec's risk level from the caller, and
        # an approval for a spec that is not registered would be an approval of nothing.
        self.store.register_spec(
            spec_digest=self.spec_digest,
            goal_id=self.bundle.goal.goal_id,
            spec_version=self.bundle.spec_version,
            document=self.bundle.to_dict(),
            risk_level=risk.value,
            owner_id=self.bundle.owner_id,
            parent_spec_digest=self.bundle.parent_spec_digest,
        )
        self._spec_approvals().record(
            spec_digest=self.spec_digest,
            approved_by=approved_by.strip(),
            signature=signature,
            execution_id=self.execution_id,
            correlation_id=self.correlation_id,
        )

    def _identity_enforced(self) -> bool:
        """Whether this workspace verifies owner decisions (Spec §3.2).

        A workspace with no owners enrolled records decisions unverified; one with an owner
        ever registered must not commit on a typed name. Read once, here, so the commit gate
        and run admission cannot disagree about the policy.

        `identity` is never None after `__post_init__`, so this cannot silently report
        "unenforced" for a workspace that has owners — the failure mode that made three
        entry points bypass the control.
        """
        assert self.identity is not None, "the registry is established in __post_init__"
        return self.identity.enforced

    def _spec_approvals(self) -> Any:
        """The shared approval service, so this path and the HTTP path cannot diverge.

        Before this existed, `POST /api/specs/{id}/approve` wrote the approval straight to the
        projection and never consulted the registry at all — a second write path with a second
        policy, in the one place where that is least acceptable.
        """
        from daedalus.application.spec_approval import SpecApprovalService

        if self.identity is None:
            # No registry: an unverified approval is exactly what `authorise` returns when
            # enforcement is off, so a default registry keeps one code path rather than two.
            self.identity = OwnerRegistry(store=self.store, required=False)
        return SpecApprovalService(store=self.store, identity=self.identity)

    # ------------------------------------------------------------ park / resume
    def _escalated_step_ids(self) -> list[str]:
        return [
            str(row["step_id"])
            for row in self.store.list_steps(self.run_id)
            if str(row["execution_id"]) == self.execution_id
            and str(row["state"]) == StepState.ESCALATED.value
        ]

    def _approval_step_ids(self) -> list[str]:
        return [
            step_id for step_id in self._escalated_step_ids()
            if execution_authorization_required(self.store, step_id)
        ]

    def _apply_resume(
        self,
        result: RunResult,
        *,
        pool: WorktreePool,
        scheduler: Scheduler,
    ) -> None:
        """Apply recorded owner decisions, in the order that keeps the audit honest.

        REJECT and RETRY are pure state transitions. PROCEED needs the worktree, so it is
        committed here with the same tree-digest check as any other commit: the owner
        approved a *specific artifact*, and we re-verify that the artifact is still what the
        worktree holds.
        """
        service = ApprovalService(
            store=self.store, fsm=self.fsm, actor=self.actor, identity=self.identity
        )
        applied = service.apply_decisions(self.run_id)
        for step_id, action in sorted(applied.items()):
            result.notes.append(f"owner decision on {step_id.split(':')[-1]}: {action}")
            if action != "proceed":
                continue

            approval_row = self.store.latest_approval(step_id)
            artifact_digest = str(approval_row["artifact_digest"]) if approval_row else ""
            outcome = self._commit_approved(
                step_id=step_id,
                artifact_digest=artifact_digest,
                pool=pool,
                scheduler=scheduler,
                result=result,
            )
            result.steps.append(outcome)
            if outcome.committed:
                result.commits.append(outcome.commit)

    def _commit_approved(
        self,
        *,
        step_id: str,
        artifact_digest: str,
        pool: WorktreePool,
        scheduler: Scheduler,
        result: RunResult,
    ) -> StepOutcome:
        step = self.store.get_step(step_id)
        with self.budget.step_scope(step_id, int(step["attempt"])):
            return self._commit_approved_in_scope(
                step_id=step_id, artifact_digest=artifact_digest,
                pool=pool, scheduler=scheduler, result=result,
            )

    def _commit_approved_in_scope(
        self,
        *,
        step_id: str,
        artifact_digest: str,
        pool: WorktreePool,
        scheduler: Scheduler,
        result: RunResult,
    ) -> StepOutcome:
        """Commit an artifact the owner explicitly accepted.

        Refuses in three ways, all fail-closed:

        * no approval names this exact artifact,
        * the worktree is gone, so the approved content cannot be reconstructed,
        * the worktree no longer holds the gated tree, so the approval describes something
          that no longer exists.
        """
        step = self.store.get_step(step_id)
        node = self.bundle.plan.node(str(step["node_id"]))
        # The gate is the domain predicate, not the lookup. `Approval.authorises()` was
        # documented as "the single predicate the commit path consults" while the commit path
        # actually called `find_approval_authorising`, whose query omitted the frozen-spec
        # comparison the predicate performs — so half the binding was never enforced. A
        # docstring is not a control; the predicate now decides, and the store is only asked
        # for the record.
        authorising = self.store.find_approval_authorising(
            step_id, artifact_digest, subject_digest=self.spec_digest
        )
        # The requirement is symmetric with the one the approval was verified under, so a
        # legitimate normal-risk override is not retroactively refused at commit time.
        if not authorising or not Approval.from_row(authorising).authorises(
            artifact_digest,
            self.spec_digest,
            require_verified=(
                self._identity_enforced()
                and decision_needs_signature(self.bundle.goal.risk_level)
            ),
        ):
            result.notes.append(
                f"{node.node_id}: no approval authorises artifact {artifact_digest[:12]} "
                f"under spec {self.spec_digest[:12]}; staying parked"
            )
            return self._uncommitted_outcome(step_id, node.node_id, "missing approval")

        artifact_row = self.store.get_artifact(artifact_digest)
        if artifact_row is None:
            result.notes.append(f"{node.node_id}: artifact {artifact_digest[:12]} is gone")
            return self._uncommitted_outcome(step_id, node.node_id, "artifact missing")

        document = json.loads(str(artifact_row["document"]))
        gated_tree = str(document.get("extra", {}).get("gated_tree", ""))
        worktree_path = str(step["worktree_path"])
        if not worktree_path:
            result.notes.append(
                f"{node.node_id}: no worktree recorded for the escalated attempt; "
                "re-run the step instead of approving it"
            )
            return self._uncommitted_outcome(step_id, node.node_id, "worktree not recorded")

        try:
            sandbox = pool.reopen_step(
                step_id,
                base_commit=str(step["base_commit"] or pool.base_commit),
                worktree_path=worktree_path,
            )
        except DaedalusError as error:
            result.notes.append(f"{node.node_id}: {error.message}")
            return self._uncommitted_outcome(step_id, node.node_id, "worktree unusable")

        actual_tree = sandbox.tree_digest()
        if gated_tree and actual_tree != gated_tree:
            # The content moved after the owner looked at it. The approval is void.
            result.notes.append(
                f"{node.node_id}: the worktree no longer holds the approved tree "
                f"({gated_tree[:12]} != {actual_tree[:12]}); the approval is void"
            )
            return self._uncommitted_outcome(step_id, node.node_id, "approval no longer valid")

        self.fsm.transition_step(
            step_id=step_id,
            event_type="StepApproved",
            actor=self.actor,
            execution_id=self.execution_id,
            payload={
                "artifact_digest": artifact_digest,
                "approved_by": str(
                    (self.store.latest_approval(step_id) or {}).get("approved_by", "")
                ),
                "owner_override": True,
            },
            correlation_id=self.correlation_id,
        )
        gate = self._reconstruct_gate_outcome(step_id, artifact_digest, str(node.node_id))
        outcome = self._commit_step(
            step_id=step_id,
            node=node,
            sandbox=sandbox,
            pool=pool,
            scheduler=scheduler,
            lease_id="",
            artifact_digest=artifact_digest,
            gated_tree=gated_tree,
            gate=gate,
            attempt=int(step["attempt"]),
            duration_ms=0,
            approved=True,
        )
        if outcome.committed:
            accepted_gate = self._rebase_gate if outcome.rebased else gate
            self._record_trunk_node(
                node, sandbox, accepted_gate, committed=True,
                changed_files=tuple(document["changed_files"]), attempt=int(step["attempt"]),
            )
            from daedalus.application.branch_repair import finish_step_repair

            finish_step_repair(self, outcome)
        pool.release(step_id, keep=not outcome.committed)
        return outcome

    def _reconstruct_gate_outcome(
        self, step_id: str, artifact_digest: str, node_id: str
    ) -> GateOutcome:
        """Rebuild the gate verdict for an already-gated artifact.

        The commit path needs a `GateOutcome` for its provenance, and re-running the gate
        would be wrong: the owner overrode the *recorded* verdict, and the artifact must
        keep pointing at the verdict it actually received.
        """
        rows = [row for row in self.store.gate_results_for_step(step_id) if row["artifact_digest"] == artifact_digest]
        tier1 = next((row for row in reversed(rows) if int(row["tier"]) == 1), None)
        tier2 = next((row for row in reversed(rows) if int(row["tier"]) == 2), None)
        if tier1 is None or tier1["decision"] != "PASS" or tier1["subject_digest"] != self.spec_digest:
            raise DaedalusError("the approved artifact has no matching passing deterministic gate")
        subject = str(tier1["subject_digest"])

        from daedalus.application.gatekeeper.decision import GateDecision
        from daedalus.application.gatekeeper.tier1 import CheckResult, Tier1Report
        from daedalus.application.gatekeeper.tier2 import SemanticReviewResult

        tier1_report = Tier1Report(
            step_id=step_id,
            subject_digest=subject,
            checks=(
                CheckResult(
                    name="owner_override",
                    passed=True,
                    detail="deterministic checks were recorded when the gate first ran",
                    evidence={"reconstructed": True},
                ),
            ),
            decision=GateDecision(
                str(tier1["decision"]) if tier1 else GateDecision.PASS.value
            ),
            reasons=(),
        )
        review = None
        if tier2 is not None:
            review = SemanticReviewResult(
                decision=GateDecision(str(tier2["decision"])),
                reasons=tuple(json.loads(str(tier2["reasons"]))),
                violations=tuple(json.loads(str(tier2["violations"]))),
                confidence=float(tier2["confidence"] or 0.0),
            )
        return GateOutcome(
            step_id=step_id,
            execution_id=self.execution_id,
            artifact_digest=artifact_digest,
            subject_digest=subject,
            decision=GateDecision.APPROVE,
            tier1=tier1_report,
            tier2=review,
            tier1_result_id=str(tier1["gate_result_id"]) if tier1 else "",
            tier2_result_id=str(tier2["gate_result_id"]) if tier2 else "",
            skipped_tier2=False,
        )

    def _uncommitted_outcome(self, step_id: str, node_id: str, reason: str) -> StepOutcome:
        return StepOutcome(
            step_id=step_id,
            node_id=node_id,
            state=StepState.ESCALATED.value,
            attempt=0,
            decision="ESCALATE",
            feedback=reason,
            reasons=(reason,),
        )

    def _adopt_worker_budget(self) -> None:
        """Make the control plane's budget the single accounting object.

        If the worker was handed its own budget, the **stricter** limit of the two wins and
        the worker is pointed at the control plane's object. Two independent budgets would
        mean the worker's spending is accounted somewhere the gate never inspects, which
        silently disables the resource boundary — the gate would pass a step that had already
        blown its allowance.
        """
        if not hasattr(self.worker, "budget"):
            # The worker has no budget concept at all (a scripted worker), which is fine.
            return
        worker_budget = getattr(self.worker, "budget", None)
        if worker_budget is self.budget:
            return
        if worker_budget is None:
            # The control plane hands its budget to the worker. Leaving it unset would mean
            # the SPEC-03 limit is only checked after the money is spent.
            self.worker.budget = self.budget  # type: ignore[attr-defined]
            return
        tightened_step = min(
            self.budget.max_tokens_per_step, int(getattr(worker_budget, "max_tokens_per_step", 0) or 0)
        )
        tightened_run = min(
            self.budget.max_tokens_per_run, int(getattr(worker_budget, "max_tokens_per_run", 0) or 0)
        )
        if tightened_step != self.budget.max_tokens_per_step:
            logger.info(
                "tightening the per-step token budget from %s to %s",
                self.budget.max_tokens_per_step,
                tightened_step,
            )
        self.budget.max_tokens_per_step = tightened_step
        self.budget.max_tokens_per_run = tightened_run
        try:
            self.worker.budget = self.budget  # type: ignore[attr-defined]
        except AttributeError:
            # A frozen worker is not an error: it simply has no budget to adopt.
            return
        # Preserve usage already spent on planning before this execution was created.
        # Only usage metadata is retained; prompts and generated text are never copied.
        history = getattr(worker_budget, "usage_history", ())
        for completion in history:
            carried = replace(completion, raw={**completion.raw, "phase": "planning"})
            self.budget.record(carried)
        if history:
            self.budget.reset_step()

    # ----------------------------------------------------------- artifact reuse
    def _dependency_digest_at(self, commit: str) -> str:
        """Dependency digest computed straight from Git, with no worktree."""
        manifest = self.bundle.boundary.dependency_manifest
        lock = self.bundle.boundary.lock_file
        entries: dict[str, str] = {}
        for path in (manifest, lock):
            if not path:
                continue
            blob = GitSandbox.read_file_at(self.repo_path, commit, path)
            if blob:
                entries[path] = sha256_hex(blob)
        return digest_of(entries)

    def _reuse_key(self, step_id: str, pool: WorktreePool) -> ReuseKey:
        row = self.store.get_step(step_id)
        node = self.bundle.plan.node(str(row["node_id"])) if row else None
        deps = _json_list(str(row["deps"])) if row else []
        inputs: list[tuple[str, str]] = []
        for dep in deps:
            for artifact in self.store.artifacts_for_step(f"{self.run_id}:{dep}"):
                if str(artifact["status"]) == "COMMITTED":
                    inputs.append(
                        (str(artifact["step_id"]), str(artifact["artifact_digest"]))
                    )
        base = pool.integration_head()
        return reuse_key_for(
            # The node's own subject, not the whole bundle: a change elsewhere in the plan
            # must not invalidate this node's verified work (Spec §13.1 B).
            spec_digest=node_subject_digest(self.bundle, node),
            base_commit=base,
            dependency_digest=self._dependency_digest_at(base),
            toolchain_digest=self._toolchain_digest(),
            input_artifacts=tuple(sorted(inputs)),
        )

    def _try_cache_hit(self, step_id: str, *, pool: WorktreePool) -> StepOutcome | None:
        """Reuse an already-verified artifact, or return None to execute normally.

        Fail-closed by construction: every uncertainty (disabled cache, incomplete key,
        missing gate provenance, a commit that cannot be reached from the current
        integration point, an artifact from this very execution) results in `None`, which
        means "run it".
        """
        if not self.reuse_artifacts:
            return None

        # Cached code cannot bypass the current content-addressed dependency cache.
        if self.bundle.boundary.dependency_manifest or self.bundle.boundary.lock_file:
            from daedalus.application.dependencies import validate_dependencies
            try:
                validate_dependencies(boundary=self.bundle.boundary, changed_files=(),
                    read=lambda path: GitSandbox.read_file_at(self.repo_path,pool.integration_head(),path),
                    cache=self.store.path.parent / "dependency-cache")
            except Exception:  # noqa: BLE001 - an uncertain cache is never reusable
                return None
        row = self.store.get_step(step_id)
        if row is None:
            return None
        node = self.bundle.plan.node(str(row["node_id"]))
        if (self.replay_reusable_nodes is not None
                and node.node_id not in self.replay_reusable_nodes):
            return None
        key = self._reuse_key(step_id, pool)
        decision = self.cache.lookup(key, exclude_execution_id=self.execution_id)
        if not decision.reusable:
            self.store.record_metric(
                name="cache_misses",
                value=1,
                unit="count",
                run_id=self.run_id,
                step_id=step_id,
                labels={"reason": decision.reason[:120]},
            )
            return None

        head = pool.integration_head()
        if not pool.contains_commit(decision.commit):
            # The cached commit must be reachable from where this run currently is.
            artifact = self.store.get_artifact(decision.artifact_digest)
            base_digest = str(artifact["code_base_digest"]) if artifact else ""
            if sha256_hex(head) != base_digest:
                self.store.record_metric(
                    name="cache_misses",
                    value=1,
                    unit="count",
                    run_id=self.run_id,
                    step_id=step_id,
                    labels={"reason": "cached commit not reachable from the integration point"},
                )
                return None
            if not _is_ancestor_commit(self.repo_path, head, decision.commit):
                return None
            fast_forward_branch(
                self.repo_path, pool.run_branch, decision.commit, expected_old=head,
            )

        self.store.record_metric(
            name="cache_hits",
            value=1,
            unit="count",
            run_id=self.run_id,
            step_id=step_id,
            labels={"source": decision.artifact_digest[:12]},
        )
        from daedalus.application.fsm_service import _cache_hit_transaction

        dependents = tuple(
            (f"{self.run_id}:{candidate.node_id}", decision.commit)
            for candidate in self.bundle.plan.nodes
            if node.node_id in candidate.deps
        )
        _cache_hit_transaction(
            self.fsm,
            step_id=step_id,
            execution_id=self.execution_id,
            actor=self.actor,
            payload={
                "source_artifact_digest": decision.artifact_digest,
                "gate_result_ref": decision.gate_result_ref,
                "reuse_key": key.to_dict(),
                "reason": decision.reason,
            },
            correlation_id=self.correlation_id,
            run_id=self.run_id,
            node_id=node.node_id,
            commit=decision.commit,
            dependents=dependents,
        )
        self.store.update_artifact_status(
            decision.artifact_digest,
            status="COMMITTED",
            gate_result_ref=decision.gate_result_ref,
        )
        return StepOutcome(
            step_id=step_id,
            node_id=node.node_id,
            state=StepState.COMMITTED.value,
            attempt=0,
            decision="REUSED",
            commit=decision.commit,
            artifact_digest=decision.artifact_digest,
            feedback=f"reused {decision.artifact_digest[:12]}: {decision.reason}",
        )

    # ------------------------------------------------------------- concurrency
    def _run_workers(self, prepared: list["_PreparedStep"]) -> list["_StepExecution"]:
        """Run the untrusted workers concurrently, and nothing else.

        The thread pool exists only around `worker.implement`. Every store write, Git
        mutation and gate decision happens on the caller's thread.
        """
        if not prepared:
            return []
        if len(prepared) == 1 or self.quota.max_parallel_steps <= 1:
            return [self._execute_worker(item) for item in prepared]
        with ThreadPoolExecutor(
            max_workers=min(len(prepared), self.quota.max_parallel_steps),
            thread_name_prefix="daedalus-worker",
        ) as pool:
            return list(pool.map(self._execute_worker, prepared))

    def _execute_worker(self, prepared: "_PreparedStep") -> "_StepExecution":
        started = time.monotonic()
        step_cap = self._attempt_step_cap(prepared.node.node_id, prepared.attempt)
        try:
            # Bound inside the thread so a concurrently running step's lines are not mixed
            # with this one's, and reset on exit so a reused pool thread starts clean.
            with self.budget.step_scope(
                prepared.step_id, prepared.attempt, max_tokens=step_cap,
            ), log_context(
                step_id=prepared.step_id, worker_id=self.worker_id, phase="worker"
            ):
                worker_result = self.worker.implement(prepared.sandbox, prepared.context)
        except Exception as error:  # noqa: BLE001 - a crashed worker is a failed candidate
            worker_result = WorkerResult(
                ok=False,
                summary="worker raised an unhandled exception",
                execution_log=f"{type(error).__name__}: {error}",
                worker_id=self.worker_id,
                error="worker_crashed",
            )
        return _StepExecution(
            prepared=prepared,
            worker_result=worker_result,
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    # ------------------------------------------------------------------- promote
    def _integrate(self, pool: WorktreePool, result: RunResult) -> None:
        """Promote the run branch onto the authoritative branch, all-or-nothing.

        A partially failed run keeps its successful commits on the run branch — they are
        evidence, and history is never deleted (Spec §12.1) — but the target branch is not
        advanced to half a plan.
        """
        if not result.commits:
            result.notes.append("no step committed; the target branch was left untouched by design")
            return
        if result.status != "COMPLETED":
            result.notes.append(
                f"{result.committed_count} step(s) committed on {pool.run_branch}, but the "
                "run is partial: the target branch was NOT advanced automatically"
            )
            return
        if self.goal_audit_enabled and pool.integration_head() != self._goal_approved_commit:
            result.status = "PARTIAL_FAILURE"
            result.notes.append("promotion blocked: no goal approval for the current commit")
            return
        if (
            self._requires_delivery_review()
            and self._independent_approved_commit != pool.integration_head()
        ):
            from daedalus.application.independent_validation import pending_validation

            request = pending_validation(self.store, self.run_id)
            if request is None:
                request = {
                    "request_id": new_id("validation-request"),
                    "run_id": self.run_id,
                    "execution_id": self.execution_id,
                    "spec_digest": self.spec_digest,
                    "commit": pool.integration_head(),
                    "created_at": utc_now(),
                }
                self.store.append(
                    aggregate_id=f"validation:{self.run_id}",
                    execution_id=self.execution_id,
                    event_type="IndependentValidationRequired",
                    actor=self.actor,
                    payload=request,
                    correlation_id=self.correlation_id,
                )
            self.fsm.transition_run(
                run_id=self.run_id,
                execution_id=self.execution_id,
                event_type="RunEscalated",
                actor=self.actor,
                payload={"source": "independent_validation", "request_id": request["request_id"]},
                correlation_id=self.correlation_id,
            )
            result.status = "AWAITING_APPROVAL"
            result.notes.append(
                "waiting for fresh acceptance and a distinct registered validator's attestation"
            )
            return
        if self._requires_delivery_review():
            from daedalus.application.independent_validation import IndependentValidationService

            IndependentValidationService(self.store, self.identity).recorded_delivery(
                self.run_id, pool.integration_head(), validation_id=self._independent_validation_id
            )
        from daedalus.infrastructure.git_sandbox import _git

        before = _git(
            self.repo_path, ["rev-parse", "refs/heads/" + self.target_branch], check=True
        ).stdout.strip()
        delivery = {
            "run_id": self.run_id,
            "execution_id": self.execution_id,
            "spec_digest": self.spec_digest,
            "target_branch": self.target_branch,
            "before": before,
            "commit": pool.integration_head(),
            "goal_audit_enabled": self.goal_audit_enabled,
            "goal_approved_commit": self._goal_approved_commit,
            "independent_validation_required": self._requires_delivery_review(),
            "independent_validation_id": self._independent_validation_id,
        }
        self.store.append(
            aggregate_id=f"delivery:{self.run_id}",
            execution_id=self.execution_id,
            event_type="DeliveryRequested",
            actor=self.actor,
            payload=delivery,
            correlation_id=self.correlation_id,
        )
        try:
            promoted = pool.promote_to_target(
                expected_commit=self._goal_approved_commit if self.goal_audit_enabled else ""
            )
        except DaedalusError as error:
            result.status = "PARTIAL_FAILURE"
            result.notes.append(f"promotion refused: {error.message}")
            return
        self.store.append(
            aggregate_id=f"delivery:{self.run_id}",
            execution_id=self.execution_id,
            event_type="DeliveryCompleted",
            actor=self.actor,
            payload=delivery,
            correlation_id=self.correlation_id,
        )
        result.promoted_commit = promoted
        result.notes.append(f"target branch {self.target_branch} fast-forwarded to {promoted[:12]}")

    # ------------------------------------------------------------- one step
    def _prepare_step(
        self,
        step_id: str,
        *,
        pool: WorktreePool,
        scheduler: Scheduler,
    ) -> "_PreparedStep | None":
        """Admit one step: lease it and give it its own worktree.

        Runs on the control-plane thread. Everything here is deterministic and cheap;
        the expensive, untrusted part is deferred to `_execute_worker`.
        """
        row = self.store.get_step(step_id)
        if row is None:
            return None

        node = self.bundle.plan.node(str(row["node_id"]))
        attempt = int(row["attempt"]) + 1
        if self.goal_audit_enabled and attempt > 1:
            from daedalus.application.branch_repair import repair_branch_count
            from daedalus.application.goal_audit import MAX_GOAL_STAGES

            if repair_branch_count(self) >= MAX_GOAL_STAGES - 1 or not node.expected_artifacts:
                self.fsm.transition_step(
                    step_id=step_id, execution_id=self.execution_id,
                    event_type="StepExecutionFailed", actor=self.actor, outcome="escalate",
                    payload={"reason": "shared repair allowance exhausted or output scope missing",
                             "error_code": "repair_admission_refused", "branch_retryable": False},
                    correlation_id=self.correlation_id,
                )
                scheduler.propagate_failure(node.node_id)
                return None
        try:
            worker_boundary = self._step_boundary(node, attempt)
        except BoundaryViolation as error:
            self.fsm.transition_step(
                step_id=step_id, execution_id=self.execution_id,
                event_type="StepExecutionFailed", actor=self.actor, outcome="escalate",
                payload={"reason": redact_text(error.message),
                         "error_code": error.code, "branch_retryable": False},
                correlation_id=self.correlation_id,
            )
            scheduler.propagate_failure(node.node_id)
            return None
        # The control plane owns the budget (SPEC-03 per step, quota per run). A worker that
        # was handed a different TokenBudget would have its spending accounted somewhere the
        # gate never looks, which silently disables the resource boundary.
        self._adopt_worker_budget()
        self._current_step_id = step_id
        # Always branch from the current integration point. A dependency-ordered step can
        # only be admitted once its deps have committed into the run branch, so this is
        # never behind them; and a retry after a rebase conflict must re-base on what has
        # already landed, otherwise it would replay the same conflict until it escalated.
        base_commit = pool.integration_head()

        self._touch_worker(status="BUSY", current_step_id=step_id)
        lease = scheduler.acquire_lease(step_id, worker_id=self.worker_id)
        try:
            sandbox = pool.acquire(step_id, base_commit=base_commit, attempt=attempt)
        except DaedalusError:
            scheduler.release_lease_by_id(lease.lease_id, "RELEASED")
            raise

        self.fsm.transition_step(
            step_id=step_id,
            event_type="StepStarted",
            actor=self.worker_id,
            execution_id=self.execution_id,
            payload={
                "lease_id": lease.lease_id,
                # The expiry travels with the lease id. `lease_expires_at` is written
                # unconditionally, so omitting it here left a RUNNING step holding a lease id
                # with no expiry — an inconsistent pair, and one condition away from the
                # double lease that leases exist to prevent.
                "expire_at": lease.expire_at,
                "timeout_sec": node.timeout_sec,
                "worktree": str(sandbox.worktree_path),
                "base_commit": base_commit,
            },
            correlation_id=self.correlation_id,
        )
        self._record_queue_and_parallelism(step_id)
        # Record exactly which worktree holds this attempt, so a parked or crashed run can
        # re-attach to the pending change instead of guessing or re-running.
        self.store.update_step_state(
            step_id, state=StepState.RUNNING.value, worktree_path=str(sandbox.worktree_path)
        )

        worker_bundle = self.bundle if worker_boundary is self.bundle.boundary else replace(
            self.bundle, boundary=worker_boundary,
        )
        recall = attempt > 1 or self.resume or node.extra.get("repair_memory") or (
            self.parent_execution_id and self.replay_from_commit
        )
        run_events = self.store.events_for(f"run:{self.run_id}") if recall else ()
        rejected = frozenset(
            tree for event in run_events
            if event.execution_id == self.execution_id and event.event_type == "TrunkNodeFailed"
            and event.payload.get("node_id") == node.node_id
            and event.payload.get("base_commit", event.payload.get("commit")) == base_commit
            and event.payload.get("spec_digest") == self.spec_digest
            and event.payload.get("rejected_by_gate") is True
            and isinstance(tree := event.payload.get("candidate_tree"), str) and tree
        )

        context = WorkerContext(
            step_id=step_id,
            execution_id=self.execution_id,
            node=node,
            bundle=worker_bundle,
            base_commit=base_commit,
            attempt=attempt,
            revision_feedback="\n".join(filter(None, [
                self.stage_feedback,
                self._revision_feedback(step_id, events=run_events) if attempt > 1 else "",
            ])),
            input_artifacts=self._input_artifacts(node.deps),
            repair_memory=self._repair_memory(step_id, base_commit=base_commit, events=run_events)
            if recall else (),
            rejected_candidate_trees=rejected,
        )
        prepared = _PreparedStep(
            step_id=step_id,
            node=node,
            attempt=attempt,
            lease_id=lease.lease_id,
            sandbox=sandbox,
            context=context,
            base_commit=base_commit,
        )
        from daedalus.application.branch_repair import start_step_repair

        start_step_repair(self, prepared)
        return prepared

    def _finish_step(
        self,
        execution: "_StepExecution",
        *,
        pool: WorktreePool,
        scheduler: Scheduler,
    ) -> StepOutcome:
        prepared = execution.prepared
        step_cap = self._attempt_step_cap(prepared.node.node_id, prepared.attempt)
        with self.budget.step_scope(prepared.step_id, prepared.attempt, max_tokens=step_cap):
            return self._finish_step_in_scope(execution, pool=pool, scheduler=scheduler)

    def _finish_step_in_scope(
        self,
        execution: "_StepExecution",
        *,
        pool: WorktreePool,
        scheduler: Scheduler,
    ) -> StepOutcome:
        """Gate, commit and integrate one executed candidate, on the control-plane thread."""
        prepared = execution.prepared
        step_id = prepared.step_id
        sandbox = prepared.sandbox
        node = prepared.node
        worker_result = execution.worker_result
        duration_ms = execution.duration_ms
        try:
            worker_metadata = self._worker_metadata(worker_result)
        except SecretInPayload as error:
            worker_result = replace(
                worker_result, ok=False, summary="worker observations contain sensitive data",
                execution_log="Sensitive worker observations were refused before persistence.",
                error=error.code, extra={},
            )
            worker_metadata = {}
        if any(worker_metadata.values()):
            path_checks = any("behavior_path_evidence" in row for row in worker_metadata.get("check_receipts", ()))
            worker_spec = (
                {"worker_spec_digest": self.spec_digest if prepared.context.bundle is self.bundle
                 else prepared.context.bundle.digest()} if path_checks else {}
            )
            self.store.append(
                aggregate_id=f"run:{self.run_id}", execution_id=self.execution_id,
                event_type="WorkerEngineeringObserved", actor=self.actor,
                payload={
                    "node_id": node.node_id, "step_id": step_id, "attempt": prepared.attempt,
                    "spec_digest": self.spec_digest, **worker_metadata,
                    **worker_spec,
                },
                correlation_id=self.correlation_id,
            )

        self.store.record_metric(
            name="sandbox_runtime_ms",
            value=duration_ms,
            unit="ms",
            run_id=self.run_id,
            step_id=step_id,
        )

        # ---- worker failure: never reaches the gate as a candidate to approve
        if not worker_result.ok:
            return self._fail_step(
                step_id=step_id,
                node_id=node.node_id,
                attempt=prepared.attempt,
                reason=worker_result.summary or worker_result.error or "worker failed",
                detail=worker_result.execution_log,
                duration_ms=duration_ms,
                tokens_used=worker_result.tokens_used,
                scheduler=scheduler,
                lease_id=prepared.lease_id,
                decision="FAIL",
                non_retryable=worker_result.error in NON_RETRYABLE_ERRORS,
                sandbox=sandbox,
                error_code=worker_result.error,
                worker_metadata=worker_metadata,
            )

        if (prepared.context.rejected_candidate_trees
                and sandbox.tree_digest() in prepared.context.rejected_candidate_trees):
            return self._fail_step(
                step_id=step_id, node_id=node.node_id, attempt=prepared.attempt,
                reason="candidate already rejected on the same base and frozen spec",
                detail="This exact tree was already rejected on this base. Propose a different "
                       "implementation; unchanged rejected candidates are not re-gated.",
                duration_ms=duration_ms, tokens_used=worker_result.tokens_used,
                scheduler=scheduler, lease_id=prepared.lease_id, sandbox=sandbox,
                error_code="repeated_rejected_candidate",
                worker_metadata=worker_metadata,
            )

        self.fsm.transition_step(
            step_id=step_id,
            event_type="StepGatekeeperEntered",
            actor=self.actor,
            execution_id=self.execution_id,
            payload={"changed_files": list(worker_result.changed_files)},
            correlation_id=self.correlation_id,
        )

        artifact = self._build_artifact(
            step_id=step_id,
            node_id=node.node_id,
            sandbox=sandbox,
            worker_result=worker_result,
            attempt=prepared.attempt,
        )
        artifact_digest = self.fsm.record_artifact(artifact)
        artifact = replace(artifact, artifact_digest=artifact_digest)

        gate = self._gate(
            node=node,
            artifact=artifact,
            sandbox=sandbox,
            execution_log=worker_result.execution_log,
            elapsed_sec=duration_ms / 1000.0,
        )
        self._record_gate(gate, artifact_digest=artifact_digest)
        if not gate.allows_commit:
            self._record_trunk_node(
                node, sandbox, gate, committed=False, attempt=prepared.attempt,
            )

        # ---- tier1 decision
        self.fsm.transition_step(
            step_id=step_id,
            event_type="StepTier1Decided",
            actor=self.actor,
            execution_id=self.execution_id,
            outcome="pass" if gate.tier1.passed else "revise",
            payload={
                "summary": "; ".join(
                    f"{c.name}={'pass' if c.passed else 'FAIL'}" for c in gate.tier1.checks
                ),
                "reason": gate.tier1.revise_feedback() or "all deterministic checks passed",
                "error_codes": list(gate.tier1.infrastructure_errors),
                "artifact_digest": artifact_digest,
            },
            correlation_id=self.correlation_id,
        )

        if not gate.tier1.passed:
            return self._fail_tier1(
                gate, sandbox,
                step_id=step_id,
                node_id=node.node_id,
                attempt=prepared.attempt,
                reason="execution environment unavailable" if gate.tier1.infrastructure_errors else "Tier-1 deterministic gate failed",
                duration_ms=duration_ms,
                tokens_used=self.budget.step_used,
                scheduler=scheduler,
                lease_id=prepared.lease_id,
                already_decided=True,
            )

        # ---- tier2 decision (only reachable after tier1 passed)
        tier2_outcome = self._emit_tier2_decision(
            step_id=step_id, gate=gate, artifact_digest=artifact_digest
        )

        if tier2_outcome is GateDecision.ESCALATE:
            approval_required = bool(
                gate.tier2 and not gate.tier2.fail_closed
                and gate.tier2.decision is GateDecision.APPROVE
                and self.bundle.goal.risk_level.value == "critical"
            )
            self._record_failed_candidate(
                step_id, sandbox, "mandatory execution authorization" if approval_required
                else "semantic acceptance is inconclusive",
                "\n".join(gate.reasons), True, error_code="approval_required"
                if approval_required else "review_inconclusive",
            )
            self.fsm.transition_step(
                step_id=step_id,
                event_type="StepExecutionFailed",
                actor=self.actor,
                execution_id=self.execution_id,
                outcome="escalate",
                payload={"reason": "mandatory execution authorization" if approval_required
                         else "semantic acceptance is inconclusive",
                         "approval_required": approval_required, "branch_retryable": False},
                correlation_id=self.correlation_id,
            )
            scheduler.release_lease_by_id(prepared.lease_id, "RELEASED")
            return StepOutcome(
                step_id=step_id,
                node_id=node.node_id,
                state=StepState.ESCALATED.value,
                attempt=prepared.attempt,
                decision=GateDecision.ESCALATE.value,
                artifact_digest=artifact_digest,
                feedback=" ".join(gate.tier2.reasons) if gate.tier2 else "",
                tokens_used=self.budget.step_used,
                duration_ms=duration_ms,
                reasons=tuple(gate.tier2.reasons) if gate.tier2 else (),
            )

        if tier2_outcome is GateDecision.REVISE:
            return self._fail_step(
                step_id=step_id,
                node_id=node.node_id,
                attempt=prepared.attempt,
                reason="Tier-2 semantic review requested changes",
                detail=(
                    "Required changes:\n" + "\n".join(gate.tier2.violations)
                    + "\nCode-inspection evidence (not executed tests):\n"
                    + "\n".join(gate.tier2.reasons)
                ) if gate.tier2 else "",
                duration_ms=duration_ms,
                tokens_used=self.budget.step_used,
                scheduler=scheduler,
                lease_id=prepared.lease_id,
                decision=GateDecision.REVISE.value,
                already_decided=True,
                sandbox=sandbox,
                error_code="semantic_revision",
                rejected_by_gate=True,
                worker_metadata=worker_metadata,
            )

        # ---- commit and integrate
        outcome = self._commit_step(
            step_id=step_id,
            node=node,
            sandbox=sandbox,
            pool=pool,
            scheduler=scheduler,
            lease_id=prepared.lease_id,
            artifact_digest=artifact_digest,
            gated_tree=str(artifact.extra.get("gated_tree") or ""),
            gate=gate,
            attempt=prepared.attempt,
            duration_ms=duration_ms,
        )
        if outcome.committed:
            accepted_gate = self._rebase_gate if outcome.rebased else gate
            if accepted_gate is None:
                raise DaedalusError("committed candidate has no current acceptance evidence")
            self._record_trunk_node(
                node, sandbox, accepted_gate, committed=True,
                changed_files=artifact.changed_files, attempt=prepared.attempt,
            )
        return outcome

    def _emit_tier2_decision(
        self,
        *,
        step_id: str,
        gate: GateOutcome,
        artifact_digest: str,
    ) -> GateDecision:
        if gate.tier2 is None:
            self.fsm.transition_step(
                step_id=step_id,
                event_type="StepTier2Decided",
                actor=self.actor,
                execution_id=self.execution_id,
                outcome="approve" if gate.allows_commit else "escalate",
                payload={
                    "summary": "no semantic reviewer configured",
                    "reason": "" if gate.allows_commit else "required semantic reviewer unavailable",
                    "artifact_digest": artifact_digest,
                },
                correlation_id=self.correlation_id,
            )
            return GateDecision.APPROVE if gate.allows_commit else GateDecision.ESCALATE

        outcome_map = {
            GateDecision.APPROVE: "approve",
            GateDecision.REVISE: "revise",
            GateDecision.ESCALATE: "escalate",
        }
        # The transition follows the PIPELINE's decision, not the reviewer's. The pipeline may
        # have escalated a review the reviewer approved (Spec §10: a CRITICAL change may not
        # auto-merge on a semantic review alone). Using the reviewer's own decision here
        # silently discarded that escalation and let a critical change commit automatically.
        effective = gate.decision
        self.fsm.transition_step(
            step_id=step_id,
            event_type="StepTier2Decided",
            actor=self.actor,
            execution_id=self.execution_id,
            outcome=outcome_map.get(effective, "escalate"),
            payload={
                "summary": " ".join(gate.tier2.reasons)
                or f"reviewer said {gate.tier2.decision.value}",
                "violations": list(gate.tier2.violations),
                "reason": "\n".join(gate.tier2.violations or gate.tier2.reasons)
                if effective is not GateDecision.APPROVE else "",
                "confidence": gate.tier2.confidence,
                "fail_closed": gate.tier2.fail_closed,
                # Both are recorded: the reviewer's own verdict and the effective one, so the
                # audit can show that a human was required even though the model approved.
                "reviewer_decision": gate.tier2.decision.value,
                "effective_decision": effective.value,
                "overridden_by_policy": effective is not gate.tier2.decision,
                "artifact_digest": artifact_digest,
            },
            correlation_id=self.correlation_id,
        )
        return effective

    @property
    def worker_id(self) -> str:
        return getattr(self.worker, "worker_id", "worker-01")

    # ------------------------------------------------------------------ commit
    def _commit_step(
        self,
        *,
        step_id: str,
        node: PlanNode,
        sandbox: GitSandbox,
        pool: WorktreePool,
        scheduler: Scheduler,
        lease_id: str,
        artifact_digest: str,
        gated_tree: str,
        gate: GateOutcome,
        attempt: int,
        duration_ms: int,
        approved: bool = False,
    ) -> StepOutcome:
        """Commit inside the step's worktree, then integrate it into the run branch.

        Two things make this safe under concurrency:

        * the commit is **content-addressed** — the tree that was gated (`expected_tree`)
          is what gets committed, so a crash between `git commit` and the control-plane
          transaction reuses the existing commit instead of creating a second one;
        * integration is a fast-forward, and a step that cannot fast-forward is rebased
          and **re-gated** before it is allowed to land (Spec §11.2).
        """
        key = idempotency_key(self.execution_id, step_id, "commit")
        existing = self.store.idempotent_result(key)
        if existing is not None:
            commit = str(existing.get("commit", ""))
            row = self.store.get_step(step_id)
            if row is None or row["state"] != StepState.COMMITTED.value or existing.get("artifact_digest") != artifact_digest:
                raise DaedalusError("commit receipt conflicts with the step projection or artifact; run recovery")
            return StepOutcome(
                step_id=step_id,
                node_id=node.node_id,
                state=StepState.COMMITTED.value,
                attempt=attempt,
                decision=gate.decision.value,
                commit=commit,
                artifact_digest=artifact_digest,
                tokens_used=self.budget.step_used,
                duration_ms=duration_ms,
            )

        row = self.store.get_step(step_id)
        # Spec §11.1: re-verify every precondition at the moment of commit.
        if self._execution_expired():
            return self._fail_step(
                step_id=step_id,
                node_id=node.node_id,
                attempt=attempt,
                reason="the execution has expired and may no longer commit",
                detail=(
                    f"the run was created more than {self.execution_ttl_sec}s ago; a commit "
                    "against a base the world has moved past is refused (Spec §11.1)"
                ),
                duration_ms=duration_ms,
                tokens_used=self.budget.step_used,
                scheduler=scheduler,
                lease_id=lease_id,
                decision=GateDecision.ESCALATE.value,
                non_retryable=True,
                sandbox=sandbox,
            )
        if str(row["spec_digest"]) != self.spec_digest:
            raise SpecDigestMismatch(
                f"step {step_id} is pinned to {str(row['spec_digest'])[:12]} but the run "
                f"is pinned to {self.spec_digest[:12]}"
            )

        if not approved:
            # The ordinary path: APPROVED -> COMMITTING. An owner-approved commit already
            # reached COMMITTING via `StepApproved`, so re-emitting would be illegal.
            self.fsm.transition_step(
                step_id=step_id,
                event_type="StepCommitRequested",
                actor=self.actor,
                execution_id=self.execution_id,
                payload={
                    "artifact_digest": artifact_digest,
                    "gate_result_digest": gate_result_digest(gate),
                    "idempotency_key": key,
                    "run_branch": pool.run_branch,
                    "gated_tree": gated_tree,
                    "lease_id": lease_id,
                    "base_commit": sandbox.base_commit,
                    "spec_digest": self.spec_digest,
                    "gate_result_ids": [gate.tier1_result_id, gate.tier2_result_id],
                },
                correlation_id=self.correlation_id,
            )

        # Invariant: the tree that lands must be the tree the gate approved. Anything the
        # gate's own test run (or the worker) wrote after the review would otherwise ride
        # into the commit unreviewed.
        expected_tree = gated_tree
        actual_tree = sandbox.tree_digest()
        if expected_tree and actual_tree != expected_tree:
            return self._fail_step(
                step_id=step_id,
                node_id=node.node_id,
                attempt=attempt,
                reason="the worktree changed after the gate reviewed it",
                detail=(
                    f"gated tree {expected_tree[:12]} != current tree {actual_tree[:12]}; "
                    "the change set is no longer the reviewed one"
                ),
                duration_ms=duration_ms,
                tokens_used=self.budget.step_used,
                scheduler=scheduler,
                lease_id=lease_id,
                decision=GateDecision.REVISE.value,
                sandbox=sandbox,
            )

        commit = sandbox.commit_once(
            self._commit_message(node, artifact_digest, gate), expected_tree=expected_tree
        )
        rebased = 0

        # Integrate into the run branch. A genuine non-fast-forward is the ONLY thing that
        # requires the Spec §11.2 sequence, so we attempt the fast-forward first and treat
        # `CommitConflict` as the trigger. Asking "is this commit already an ancestor of
        # the branch?" is a different question, and answering it here caused a spurious
        # rebase-and-re-gate on every ordinary commit.
        try:
            integrated = pool.integrate(sandbox)
        except CommitConflict:
            rebased, _rebased_commit, effective_digest = self._rebase_and_integrate(
                step_id=step_id,
                node=node,
                sandbox=sandbox,
                pool=pool,
                scheduler=scheduler,
                lease_id=lease_id,
                artifact_digest=artifact_digest,
                gate=gate,
                attempt=attempt,
                duration_ms=duration_ms,
            )
            if rebased < 0:
                # `_rebase_and_integrate` already produced the failed outcome.
                assert self._rebase_failure is not None
                return self._rebase_failure
            artifact_digest = effective_digest or artifact_digest
            if self._rebase_gate is None or not self._rebase_gate.allows_commit:
                raise DaedalusError("the rebased artifact has no accepting gate")
            gate = self._rebase_gate
            approved = False  # acceptance now comes from the new gate, not an old artifact's approval
            # The rebased tree is what lands, so re-message it rather than leaving a commit
            # description that talks about a tree nobody reviewed.
            _git_amend_message(sandbox, self._commit_message(node, artifact_digest, gate))
            integrated = pool.integrate(sandbox)

        # One transaction for: idempotency claim, commit event, run event, lease release
        # and dependent base advance. A crash either leaves all of it or none.
        from daedalus.application.fsm_service import _commit_step_transaction

        dependents = tuple(
            (f"{self.run_id}:{candidate.node_id}", integrated)
            for candidate in self.bundle.plan.nodes
            if node.node_id in candidate.deps
        )
        _commit_step_transaction(
            self.fsm,
            step_id=step_id,
            execution_id=self.execution_id,
            actor=self.actor,
            payload={
                "commit": integrated,
                "artifact_digest": artifact_digest,
                "node_id": node.node_id,
                "attempt": attempt,
                "run_branch": pool.run_branch,
                "rebased": rebased,
                # Non-empty only when a human overrode an escalation. The commit record must
                # show that, otherwise a high-risk merge looks like an automatic one.
                "approved_by": (
                    str((self.store.latest_approval(step_id) or {}).get("approved_by", ""))
                    if approved
                    else ""
                ),
                "owner_override": approved,
            },
            correlation_id=self.correlation_id,
            idempotency_key=key,
            idempotency_result={
                "commit": integrated,
                "artifact_digest": artifact_digest,
                "gate_result_digest": gate_result_digest(gate),
                "rebased": rebased,
            },
            run_id=self.run_id,
            node_id=node.node_id,
            commit=integrated,
            dependents=dependents,
            lease_id=lease_id,
        )
        self.store.record_metric(
            name="step_rebases",
            value=float(rebased),
            unit="count",
            run_id=self.run_id,
            step_id=step_id,
        )

        return StepOutcome(
            step_id=step_id,
            node_id=node.node_id,
            state=StepState.COMMITTED.value,
            attempt=attempt,
            decision=gate.decision.value,
            commit=integrated,
            artifact_digest=artifact_digest,
            tokens_used=self.budget.step_used,
            duration_ms=duration_ms,
            rebased=rebased,
        )

    def _rebase_and_integrate(
        self,
        *,
        step_id: str,
        node: PlanNode,
        sandbox: GitSandbox,
        pool: WorktreePool,
        scheduler: Scheduler,
        lease_id: str,
        artifact_digest: str,
        gate: GateOutcome,
        attempt: int,
        duration_ms: int,
    ) -> tuple[int, str, str]:
        """Spec §11.2: REBASE_REQUIRED -> rebase -> Tier-1 -> Tier-2 -> commit.

        Returns `(rebases_applied, commit, effective_artifact_digest)` on success. On
        failure it records `self._rebase_failure` and returns `(-1, "", "")`.

        The re-gate produces its own artifact and gate results, because the rebased tree
        is *not* the tree the original gate approved. Reusing the earlier verdict would be
        exactly the "cache the wrong thing" failure that Spec §13.2 warns about.
        """
        upstream = pool.integration_head()
        old_base = sandbox.base_commit
        self._note_rebase_required(step_id, node.node_id, sandbox.head(), upstream)

        ok, detail = sandbox.rebase_onto(upstream)
        if not ok:
            # The change does not apply on top of what has already landed. That is a
            # semantic conflict the worker must resolve, never something to force through.
            self._rebase_failure = self._fail_step(
                step_id=step_id,
                node_id=node.node_id,
                attempt=attempt,
                reason="rebase onto the run branch conflicted",
                detail=f"the change does not apply on top of {upstream[:12]}: {detail}",
                duration_ms=duration_ms,
                tokens_used=self.budget.step_used,
                scheduler=scheduler,
                lease_id=lease_id,
                decision=GateDecision.REVISE.value,
                sandbox=sandbox,
            )
            return -1, "", ""

        # The sibling commits are already on the integration trunk. The re-gate
        # must see only this candidate's delta against its new parent.
        sandbox.base_commit = upstream

        rebase_artifact = self._artifact_for(
            step_id=step_id,
            node_id=node.node_id,
            sandbox=sandbox,
            attempt=attempt,
            status="REBASE_REQUIRED",
        )
        rebase_artifact_digest = self.fsm.record_artifact(rebase_artifact)
        rebase_artifact = replace(rebase_artifact, artifact_digest=rebase_artifact_digest)

        defer_tier2 = False
        if (
            self.fast_disjoint_rebase_review
            and self.goal_audit_enabled
            and self.bundle.goal.risk_level.value in {"low", "normal"}
            and gate.tier2 is not None
            and gate.tier2.decision is GateDecision.APPROVE
            and not gate.tier2.fail_closed
        ):
            orig = self.store.get_artifact(artifact_digest)
            if (
                orig is not None
                and str(orig["patch_digest"] or "") == rebase_artifact.patch_digest
                and is_disjoint_rebase(
                    self.repo_path, old_base, upstream, rebase_artifact.changed_files, sandbox
                )
            ):
                defer_tier2 = True

        regate = self._gate(
            node=node,
            artifact=rebase_artifact,
            sandbox=sandbox,
            execution_log=f"re-gate after rebase onto {upstream[:12]}",
            elapsed_sec=duration_ms / 1000.0,
            defer_tier2=defer_tier2,
        )
        self._record_gate(regate, artifact_digest=rebase_artifact_digest)
        self.store.record_metric(
            name="regate_after_rebase",
            value=1,
            unit="count",
            run_id=self.run_id,
            step_id=step_id,
            labels={
                "tier1": regate.tier1.decision.value,
                "disjoint_tier2_deferred": str(defer_tier2).lower(),
            },
        )
        if defer_tier2:
            self.store.record_metric(
                name="regate_tier2_skipped_disjoint",
                value=1,
                unit="count",
                run_id=self.run_id,
                step_id=step_id,
            )

        if not regate.tier1.passed:
            self._rebase_failure = self._fail_tier1(
                regate, sandbox,
                step_id=step_id,
                node_id=node.node_id,
                attempt=attempt,
                reason="Tier-1 failed after rebasing onto the run branch",
                duration_ms=duration_ms,
                tokens_used=self.budget.step_used,
                scheduler=scheduler,
                lease_id=lease_id,
            )
            return -1, "", ""

        if not regate.allows_commit:
            self._rebase_failure = self._fail_step(
                step_id=step_id,
                node_id=node.node_id,
                attempt=attempt,
                reason="Tier-2 rejected the rebased tree",
                detail=" ".join(regate.reasons + regate.violations),
                duration_ms=duration_ms,
                tokens_used=self.budget.step_used,
                scheduler=scheduler,
                lease_id=lease_id,
                decision=regate.decision.value,
                sandbox=sandbox,
            )
            return -1, "", ""
        if (sandbox.head() != detail
                or sandbox.tree_digest() != rebase_artifact.extra["gated_tree"]):
            self._rebase_failure = self._fail_step(
                step_id=step_id, node_id=node.node_id, attempt=attempt,
                reason="the worktree changed after the rebase gate reviewed it",
                detail="The rebased commit or content tree no longer matches the reviewed artifact.",
                duration_ms=duration_ms, tokens_used=self.budget.step_used,
                scheduler=scheduler, lease_id=lease_id,
                decision=GateDecision.REVISE.value, sandbox=sandbox,
            )
            return -1, "", ""

        self._rebase_gate = regate
        return 1, sandbox.head(), rebase_artifact_digest

    def _note_rebase_required(
        self, step_id: str, node_id: str, commit: str, upstream: str
    ) -> None:
        try:
            self.fsm.transition_run(
                run_id=self.run_id,
                execution_id=self.execution_id,
                event_type="RunRebaseRequired",
                actor=self.actor,
                payload={
                    "step_id": step_id,
                    "node_id": node_id,
                    "commit": commit,
                    "upstream": upstream,
                },
                correlation_id=self.correlation_id,
            )
        except DaedalusError:
            # The run may already be terminal; the rebase itself still has to happen.
            pass

    def _commit_message(self, node: PlanNode, artifact_digest: str, gate: GateOutcome) -> str:
        return (
            f"{self.bundle.goal.goal_id}: {node.node_id}\n\n"
            f"execution: {self.execution_id}\n"
            f"spec: {self.spec_digest[:12]}\n"
            f"artifact: {artifact_digest[:12]}\n"
            f"gate: tier1={gate.tier1.decision.value} "
            f"tier2={gate.tier2.decision.value if gate.tier2 else 'n/a'}\n"
        )

    def _artifact_common(
        self,
        *,
        step_id: str,
        node_id: str,
        sandbox: GitSandbox,
        attempt: int,
        status: str,
        changed_files: tuple[str, ...],
        patch: str,
        model: str,
        extra: dict[str, Any],
    ) -> Artifact:
        """The fields every recorded artifact carries, written once.

        Both artifact paths need: the §14 traceability reference, the digests that make the
        artefact reproducible, and `gated_tree` — the identity of the tree the gate reviewed,
        which the commit path re-checks. They were spelled out twice and drifted, so the rebase
        artifact had neither a log reference nor a gated tree, and a rebased commit therefore
        skipped the "the tree that lands is the tree that was approved" check entirely.
        """
        return Artifact(
            step_id=step_id,
            execution_id=self.execution_id,
            parent_commit=sandbox.base_commit,
            changed_files=tuple(sorted(changed_files)),
            patch_digest=sha256_hex(patch),
            artifact_digest="",
            spec_digest=self.spec_digest,
            node_spec_digest=node_subject_digest(self.bundle, self.bundle.plan.node(node_id)),
            dependency_digest=self._dependency_digest(sandbox),
            toolchain_digest=self._toolchain_digest(),
            code_base_digest=sha256_hex(sandbox.base_commit),
            input_artifact_digest=self._input_digest(node_id),
            execution_log_ref=execution_log_ref(self.run_id, step_id),
            status=status,
            worker_id=self.worker_id,
            sandbox_image="host-process",
            model=model,
            created_at=utc_now(),
            extra={
                "node_id": node_id,
                "attempt": attempt,
                "diff_stat": sandbox.diff().stat,
                # The patch itself, bounded. A rejected attempt has no commit, so Git cannot be
                # asked for it later — and a rejected attempt is exactly what an operator wants
                # to look at.
                "patch_preview": patch[:PATCH_PREVIEW_BYTES],
                "patch_truncated": len(patch) > PATCH_PREVIEW_BYTES,
                "gated_tree": sandbox.tree_digest(),
                **extra,
            },
        )

    def _input_digest(self, node_id: str) -> str:
        return digest_of(
            sorted(
                (artifact.step_id, artifact.artifact_digest)
                for artifact in self._input_artifacts(self.bundle.plan.node(node_id).deps)
            )
        )

    def _artifact_for(
        self,
        *,
        step_id: str,
        node_id: str,
        sandbox: GitSandbox,
        attempt: int,
        status: str,
    ) -> Artifact:
        """An artifact for a stage that ran without a worker (currently: the rebase re-gate)."""
        diff = sandbox.diff()
        return self._artifact_common(
            step_id=step_id,
            node_id=node_id,
            sandbox=sandbox,
            attempt=attempt,
            status=status,
            changed_files=tuple(sorted(diff.files)),
            patch=diff.patch,
            model=str(getattr(self.worker, "name", "")),
            extra={"stage": status},
        )

    # ------------------------------------------------------------------ failure
    def _fail_tier1(
        self, gate: GateOutcome, sandbox: GitSandbox, *, step_id: str, node_id: str,
        attempt: int, reason: str, duration_ms: int, tokens_used: int, scheduler: Scheduler,
        lease_id: str, already_decided: bool = False,
    ) -> StepOutcome:
        settled = [row for check in gate.tier1.checks for row in check.evidence.get("criteria", ())
                   if settled_acceptance(row)]
        outcomes = {row["criterion_id"]: row["ok"] for row in settled}
        actual_failure = False in outcomes.values()
        blocking_code = next(
            (code for code in gate.tier1.infrastructure_errors if code in NON_RETRYABLE_ERRORS), "",
        )
        return self._fail_step(
            step_id=step_id, node_id=node_id, attempt=attempt, reason=reason,
            detail=gate.tier1.revise_feedback(), duration_ms=duration_ms, tokens_used=tokens_used,
            scheduler=scheduler, lease_id=lease_id, already_decided=already_decided,
            non_retryable=bool(blocking_code),
            error_code=blocking_code or ("executed_acceptance_failure" if actual_failure else ""),
            rejected_by_gate=actual_failure, gate_outcomes=outcomes,
            behavior_gate_result_id=gate.tier1_result_id
            if any(row.get("behavior_evidence") for row in settled) else "",
            sandbox=sandbox,
        )

    def _fail_step(
        self,
        *,
        step_id: str,
        node_id: str,
        attempt: int,
        reason: str,
        detail: str,
        duration_ms: int,
        tokens_used: int,
        scheduler: Scheduler,
        lease_id: str,
        decision: str = "REVISE",
        already_decided: bool = False,
        non_retryable: bool = False,
        sandbox: GitSandbox | None = None,
        error_code: str = "",
        rejected_by_gate: bool = False,
        gate_outcomes: dict[str, bool] | None = None,
        behavior_gate_result_id: str = "",
        worker_metadata: dict | None = None,
    ) -> StepOutcome:
        # Preserve evidence before reverting, so rejected code cannot leak into a retry.
        candidate_tree = sandbox.tree_digest() if sandbox is not None else ""
        if sandbox is not None:
            self._record_failed_candidate(
                step_id, sandbox, reason, detail, non_retryable,
                error_code=error_code,
                rejected_by_gate=rejected_by_gate,
                gate_outcomes=gate_outcomes,
                behavior_gate_result_id=behavior_gate_result_id,
                worker_metadata=worker_metadata,
            )
        if sandbox is not None:
            sandbox.reset_hard()

        retryable = (not non_retryable) and attempt < self._max_attempts(step_id)
        retry_block_reason = ""
        if retryable:
            policy = self._step_budget_policy(node_id)
            gated = bool(
                self.progress_gated_retry
                or (isinstance(policy, dict) and policy.get("progress_gated_retry"))
            )
            if gated:
                prior_failures, current_failure = self._failure_progress_records(
                    node_id, attempt,
                    candidate_tree=candidate_tree,
                    gate_outcomes=gate_outcomes,
                    worker_metadata=worker_metadata,
                )
                allowed, gate_reason = should_allow_retry(
                    attempt=attempt,
                    max_attempts=self._max_attempts(step_id),
                    error_code=error_code,
                    prior_failures=prior_failures,
                    current_failure=current_failure,
                    progress_gated=True,
                )
                if not allowed:
                    retryable = False
                    retry_block_reason = gate_reason
        if retryable and self.goal_audit_enabled:
            from daedalus.application.branch_repair import repair_branch_count
            from daedalus.application.goal_audit import MAX_GOAL_STAGES

            retryable = repair_branch_count(self) < MAX_GOAL_STAGES - 1
        if retryable:
            # Spec §17: exponential backoff, capped. Sleeping here rather than in the scheduler
            # keeps the delay attributable to the step that failed.
            self._sleep_before_retry(attempt)

        # A retrying gate result is already in REVISE. A terminal gate/environment fault
        # must still move REVISE -> ESCALATED, or the scheduler will lease it again.
        if not already_decided or not retryable:
            self.fsm.transition_step(
                step_id=step_id,
                event_type="StepExecutionFailed",
                actor=self.actor,
                execution_id=self.execution_id,
                outcome="revise" if retryable else "escalate",
                payload={
                    "reason": reason,
                    "detail": detail[:4000],
                    "recoverable": retryable,
                    "branch_retryable": not non_retryable,
                    "error_code": error_code,
                    **({"retry_block_reason": retry_block_reason} if retry_block_reason else {}),
                },
                correlation_id=self.correlation_id,
            )

        scheduler.release_lease_by_id(lease_id, "RELEASED")
        self.store.record_metric(
            name="step_failures",
            value=1,
            unit="count",
            run_id=self.run_id,
            step_id=step_id,
            labels={"reason": reason[:80]},
        )

        if retryable:
            # REVISE is already a lease-ready state and needs no recovery event;
            # LOST / FAILED / TIMEOUT do. Sending StepRecovered to REVISE would be an
            # illegal transition, and swallowing that quietly is exactly how a retry
            # loop stops retrying without anyone noticing.
            current = self.store.get_step(step_id)
            if current is not None and current["state"] != StepState.REVISE.value:
                self.fsm.transition_step(
                    step_id=step_id,
                    event_type="StepRecovered",
                    actor=self.actor,
                    payload={"reason": f"retry {attempt} of {self._max_attempts(step_id)}"},
                    correlation_id=self.correlation_id,
                )
        state = self.store.get_step(step_id)
        return StepOutcome(
            step_id=step_id,
            node_id=node_id,
            state=str(state["state"]) if state else StepState.FAILED.value,
            attempt=attempt,
            decision=decision,
            feedback=detail,
            tokens_used=tokens_used,
            duration_ms=duration_ms,
            reasons=(reason,),
        )

    def _escalate(self, step_id: str, reason: str, result: RunResult) -> None:
        row = self.store.get_step(step_id)
        if row is None:
            return
        state = StepState(row["state"])
        if state is StepState.ESCALATED:
            return
        try:
            self.fsm.transition_step(
                step_id=step_id,
                event_type="StepExecutionFailed",
                actor=self.actor,
                execution_id=self.execution_id,
                outcome="escalate",
                payload={"reason": reason},
                correlation_id=self.correlation_id,
            )
        except DaedalusError as error:
            result.notes.append(f"could not escalate {step_id}: {error.message}")

    def _handle_failed_step(
        self,
        step_id: str,
        outcome: StepOutcome,
        result: RunResult,
    ) -> None:
        state = StepState(outcome.state)
        if state in {StepState.ESCALATED, StepState.FAILED, StepState.TIMEOUT}:
            node_id = outcome.node_id
            affected = self.scheduler().propagate_failure(node_id)
            if affected:
                result.notes.append(
                    f"failure in {node_id} unreachable downstream nodes: {affected}"
                )

    def _max_attempts(self, step_id: str) -> int:
        row = self.store.get_step(step_id)
        return int(row["max_attempts"]) if row else 3

    def _step_budget_policy(self, node_id: str) -> dict | None:
        try:
            node = self.bundle.plan.node(node_id)
        except KeyError:
            return None
        policy = node.extra.get("budget_policy") if isinstance(node.extra, dict) else None
        return policy if isinstance(policy, dict) else None

    def _attempt_step_cap(self, node_id: str, attempt: int) -> int:
        policy = self._step_budget_policy(node_id)
        return attempt_cap_for(policy, attempt, self.budget.max_tokens_per_step)

    def _failure_progress_records(
        self,
        node_id: str,
        attempt: int,
        *,
        candidate_tree: str,
        gate_outcomes: dict[str, bool] | None,
        worker_metadata: dict | None,
    ) -> tuple[list[dict], dict]:
        """Collect per-attempt pass/fail criterion counts for progress-gated retry decisions."""
        def _extract(
            *,
            tree: str,
            outcomes: dict[str, bool] | None,
            criteria_rows: list[dict] | None = None,
            evidence: dict | None = None,
        ) -> dict:
            passed: set[str] = set()
            failed: set[str] = set()
            if isinstance(outcomes, dict):
                for cid, ok in outcomes.items():
                    if ok is True:
                        passed.add(str(cid))
                    elif ok is False:
                        failed.add(str(cid))
            for row in criteria_rows or ():
                if isinstance(row, dict) and row.get("criterion_id"):
                    if row.get("ok") is True:
                        passed.add(str(row["criterion_id"]))
                    elif row.get("ok") is False:
                        failed.add(str(row["criterion_id"]))
            failed_paths: set[str] = set()
            receipts = evidence.get("check_receipts", []) if isinstance(evidence, dict) else []
            for row in receipts if isinstance(receipts, list) else ():
                if not isinstance(row, dict):
                    continue
                bpe = row.get("behavior_path_evidence")
                if isinstance(bpe, dict) and isinstance(bpe.get("outcomes"), dict):
                    for pid, met in bpe["outcomes"].items():
                        if met is False:
                            failed_paths.add(str(pid))
            return {
                "candidate_tree": tree,
                "passed_criteria": sorted(passed),
                "failed_criteria": sorted(failed),
                "failed_behavior_paths": sorted(failed_paths),
            }

        prior: list[dict] = []
        by_attempt: dict[int, dict] = {}
        for event in self.store.events_for_execution(self.execution_id):
            if event.event_type != "TrunkNodeFailed":
                continue
            payload = event.payload
            if payload.get("node_id") != node_id:
                continue
            ev_attempt = int(payload.get("attempt", 0))
            if ev_attempt <= 0 or ev_attempt >= attempt:
                continue
            rec = _extract(
                tree=str(payload.get("candidate_tree") or ""),
                outcomes=payload.get("gate_outcomes"),
                criteria_rows=payload.get("criteria"),
                evidence=payload.get("worker_evidence"),
            )
            existing = by_attempt.get(ev_attempt)
            if existing is None:
                by_attempt[ev_attempt] = rec
            else:
                existing["passed_criteria"] = sorted(
                    set(existing["passed_criteria"]) | set(rec["passed_criteria"])
                )
                existing["failed_criteria"] = sorted(
                    set(existing["failed_criteria"]) | set(rec["failed_criteria"])
                )
                existing["failed_behavior_paths"] = sorted(
                    set(existing["failed_behavior_paths"]) | set(rec["failed_behavior_paths"])
                )
                if rec["candidate_tree"] and not existing["candidate_tree"]:
                    existing["candidate_tree"] = rec["candidate_tree"]
        for key in sorted(by_attempt):
            prior.append(by_attempt[key])
        current = _extract(
            tree=candidate_tree,
            outcomes=gate_outcomes,
            evidence=worker_metadata,
        )
        return prior, current

    # --------------------------------------------------------------- artifacts
    def _worker_metadata(self, result: WorkerResult) -> dict:
        """Persist bounded observations, never arbitrary worker extras or claimed approval."""
        extra = result.extra if isinstance(result.extra, dict) else {}
        metadata = {
            "inspection_receipts": safe_receipts(extra),
            "check_receipts": safe_check_receipts(extra),
        }
        observations = safe_engineering_observations(extra.get("engineering_observations"))
        if observations["records"] or observations["omitted_records"]:
            metadata["engineering_observations"] = observations
        diagnosis = safe_engineering_diagnosis(extra.get("engineering_diagnosis"))
        if diagnosis:
            metadata["engineering_diagnosis"] = diagnosis
        capabilities = extra.get("capabilities", {})
        if isinstance(capabilities, dict):
            metadata["capabilities"] = {
                key: capabilities[key] for key in (
                    "source", "inspection", "checks", "reference", "investigation", "continuations",
                ) if type(capabilities.get(key)) is bool
            }
        loop = extra.get("engineering_loop", {})
        if isinstance(loop, dict) and loop:
            actions = loop.get("actions", [])
            metadata["engineering_loop"] = {
                key: loop[key] for key in ("rounds", "edit_rounds")
                if type(loop.get(key)) is int and 0 <= loop[key] <= 12
            }
            if isinstance(actions, list):
                metadata["engineering_loop"]["actions"] = [
                    {"action": row["action"], "ok": row["ok"]}
                    for row in actions[:12] if isinstance(row, dict)
                    and isinstance(row.get("action"), str)
                    and row["action"] in {
                        "candidate", "inspect", "investigate", "check", "edit", "finish",
                    } and type(row.get("ok")) is bool
                ]
        return metadata

    def _build_artifact(
        self,
        *,
        step_id: str,
        node_id: str,
        sandbox: GitSandbox,
        worker_result: Any,
        attempt: int,
    ) -> Artifact:
        diff = sandbox.diff()
        changed = tuple(sorted(set(diff.files) | set(worker_result.changed_files)))
        return self._artifact_common(
            step_id=step_id,
            node_id=node_id,
            sandbox=sandbox,
            attempt=attempt,
            status="AWAITING_GATEKEEPER",
            changed_files=changed,
            patch=diff.patch,
            model=str(getattr(worker_result, "model", "")),
            extra={"worker_summary": getattr(worker_result, "summary", ""),
                   **self._worker_metadata(worker_result)},
        )

    def _input_artifacts(self, deps: tuple[str, ...]) -> tuple[Artifact, ...]:
        found: list[Artifact] = []
        for dep in deps:
            step_id = f"{self.run_id}:{dep}"
            for row in self.store.artifacts_for_step(step_id):
                found.append(
                    Artifact(
                        step_id=str(row["step_id"]),
                        execution_id=str(row["execution_id"]),
                        parent_commit=str(row["parent_commit"]),
                        changed_files=tuple(_json_list(str(row["changed_files"]))),
                        patch_digest=str(row["patch_digest"]),
                        artifact_digest=str(row["artifact_digest"]),
                        spec_digest=str(row["spec_digest"]),
                        status=str(row["status"]),
                    )
                )
        return tuple(found)

    def _dependency_digest(self, sandbox: GitSandbox) -> str:
        manifest = self.bundle.boundary.dependency_manifest
        lock = self.bundle.boundary.lock_file
        entries: dict[str, str] = {}
        for path in (manifest, lock):
            if path and sandbox.exists(path):
                entries[path] = sha256_hex(sandbox.read_file(path))
        return digest_of(entries)

    def _toolchain_digest(self) -> str:
        import platform
        import sys

        return digest_of(
            {
                "python": sys.version.split()[0],
                "platform": platform.platform(),
                "gatekeeper": "daedalus-gatekeeper/5",
            }
        )

    # ---------------------------------------------------------------- gatekeeper
    def _record_trunk_node(self, node, sandbox, gate, *, committed, changed_files=(), attempt=0):
        if not (self.goal_audit_enabled or self.goal_stage_parent):
            return
        from daedalus.application.repair_evidence import affected_nodes

        criteria = [row for check in gate.tier1.checks
                    for row in check.evidence.get("criteria", [])]
        self.store.append(
            aggregate_id=f"run:{self.run_id}", execution_id=self.execution_id,
            event_type="TrunkNodeValidated" if committed else "TrunkNodeFailed",
            actor=self.actor,
            payload={
                "node_id": node.node_id, "commit": sandbox.head(), "criteria": criteria,
                "attempt": attempt,
                "invalidated_nodes": [
                    node_id for node_id in affected_nodes(
                        self.bundle, node.node_id, changed_files
                    ) if node_id != node.node_id
                ] if committed else [],
                "gate_result_id": gate.tier1_result_id,
                "reason": "; ".join(gate.reasons), "retryable": gate.decision is GateDecision.REVISE,
            },
            correlation_id=self.correlation_id,
        )

    def _record_failed_candidate(self, step_id, sandbox, reason, detail, non_retryable, *,
                                 error_code="", rejected_by_gate=False, gate_outcomes=None,
                                 behavior_gate_result_id="", worker_metadata=None):
        row = self.store.get_step(step_id)
        diff = sandbox.diff()
        clean_detail = redact_text(detail)
        worktree = str(sandbox.worktree_path)
        self.store.append(
            aggregate_id=f"run:{self.run_id}", execution_id=self.execution_id,
            event_type="TrunkNodeFailed", actor=self.actor,
            payload={
                "node_id": str(row["node_id"]), "commit": sandbox.head(), "criteria": [],
                "base_commit": sandbox.base_commit,
                "spec_digest": self.spec_digest,
                "candidate_tree": sandbox.tree_digest(),
                "step_id": step_id, "attempt": int(row["attempt"]),
                "error_code": error_code,
                "rejected_by_gate": rejected_by_gate,
                **({"gate_outcomes": gate_outcomes} if gate_outcomes is not None else {}),
                **({"behavior_gate_result_id": behavior_gate_result_id} if behavior_gate_result_id else {}),
                "reason": redact_text(reason),
                "detail": failure_excerpt(clean_detail.replace(worktree + "/", ""), limit=4000),
                "detail_digest": digest_of(clean_detail),
                "detail_paths": "relative_to_worktree",
                "worktree": worktree,
                "retryable": not non_retryable, "patch_digest": digest_of(diff.patch),
                "patch": redact_text(diff.patch)[:PATCH_PREVIEW_BYTES],
                "changed_files": list(diff.files),
                "worker_evidence": worker_metadata or {},
            },
            correlation_id=self.correlation_id,
        )

    def _replay_parent_history(self) -> tuple[Event, ...]:
        """Load one explicitly named failed parent, never search unrelated tasks."""
        if not self.parent_execution_id or not self.replay_from_commit or self.goal_stage_parent:
            return ()
        if self._replay_history is not None:
            return self._replay_history
        self._replay_history = ()
        source = self.store.get_execution(self.parent_execution_id)
        if not source or source["spec_digest"] != self.spec_digest:
            return ()
        end = None
        events = tuple(
            event for event in self.store.events_for(f"run:{source['run_id']}")
            if event.execution_id == self.parent_execution_id
        )
        start = next((event for event in events if event.event_type == "RunStarted"), None)
        if (
            start is None or start.payload.get("spec_digest") != self.spec_digest
            or start.payload.get("base_commit") != self.replay_from_commit
            or start.payload.get("repo_path") != str(self.repo_path)
        ):
            return ()
        for i, event in enumerate(events):
            if event.event_type in {"RunFailed", "RunPartiallyFailed"}:
                end = i
                break
        if end is not None:
            self._replay_history = events[:end]
        return self._replay_history

    def _historical_behavior_paths(self, record: dict, gate: dict, criteria: dict[str, str]) -> list[dict]:
        """Read the exact recorded Tier-1 result; never turn history into current approval."""
        if (
            gate.get("tier") != 1
            or gate.get("execution_id") != record["source_execution_id"]
            or gate.get("subject_digest") != self.spec_digest
            or record["source_spec_digest"] != self.spec_digest
        ):
            return []
        try:
            checks = json.loads(gate["evidence"])["checks"]
        except (KeyError, TypeError, ValueError):
            return []
        remembered = []
        for check in checks:
            for row in check.get("evidence", {}).get("criteria", ()):
                evidence = row.get("behavior_evidence")
                if not evidence or not settled_acceptance(row):
                    continue
                criterion_id = row["criterion_id"]
                receipt = evidence["receipt"]
                if (
                    receipt.get("reviewed_tree") != record["candidate_tree"]
                    or receipt.get("reviewed_commit") != record["commit"]
                    or criterion_id not in criteria
                    or evidence.get("criterion_digest") != criteria.get(criterion_id)
                    or receipt.get("passed") is not row["ok"]
                ):
                    continue
                try:
                    verify_seal(receipt)
                except ValueError:
                    continue
                paths = model_behavior_evidence(evidence).get("behavior_paths")
                if paths:
                    remembered.append({"criterion_id": criterion_id, "receipt_sha256": receipt["sha256"],
                                       "paths": paths})
        return remembered

    def _repair_memory(
        self, step_id: str, *, base_commit: str = "", events: list[Event] | tuple[Event, ...] | None = None,
    ) -> tuple[dict[str, Any], ...]:
        """Recall local failures and explicitly scoped lineage as historical evidence."""
        step = self.store.get_step(step_id)
        if step is None:
            return ()
        node = self.bundle.plan.node(str(step["node_id"]))
        seed = node.extra.get("repair_memory", {})
        records = []
        if (isinstance(seed, dict) and seed.get("goal_id") == self.bundle.goal.goal_id
                and seed.get("node_id") == node.node_id
                and seed.get("paths") == list(node.expected_artifacts)
                and isinstance(seed.get("entries"), list)):
            records.extend({
                key: value for key, value in item.items()
                if key not in {"behavior_gate_result_id", "requested_checks", "worker_spec_digest"}
            } for item in seed["entries"] if isinstance(item, dict))
        checked, worker_history = {}, {}

        parent = self._replay_parent_history() if base_commit else ()
        definitions = {
            criterion.criterion_id: criterion
            for criterion in (node.acceptance_criteria or self.bundle.goal.acceptance_criteria)
        }
        criteria = {key: digest_of(criterion.to_dict()) for key, criterion in definitions.items()}
        if events is None:
            events = self.store.events_for(f"run:{self.run_id}")
        for event in chain(parent, events):
            if event.payload.get("node_id") != node.node_id:
                continue
            identity = (event.execution_id, event.payload.get("attempt"))
            if event.event_type == "WorkerEngineeringObserved":
                worker_history[identity] = {
                    "requested_checks": safe_check_receipts(event.payload),
                    "worker_spec_digest": event.payload.get("worker_spec_digest"),
                    "engineering_observations": safe_engineering_observations(
                        event.payload.get("engineering_observations")),
                    "engineering_diagnosis": safe_engineering_diagnosis(
                        event.payload.get("engineering_diagnosis")),
                    "source_spec_digest": event.payload.get("spec_digest", ""),
                }
            if event.event_type == "TrunkNodeFailed" and event.payload.get("gate_result_id"):
                checked[identity] = {
                    "failed_criteria": [
                        row["criterion_id"] for row in event.payload.get("criteria", [])
                        if row.get("ok") is False and settled_acceptance(row)
                    ],
                    "passed_criteria": [
                        row["criterion_id"] for row in event.payload.get("criteria", [])
                        if row.get("ok") is True and settled_acceptance(row)
                    ],
                }
            if event.event_type == "TrunkNodeFailed" and event.payload.get("patch_digest"):
                inherited = event.execution_id == self.parent_execution_id and bool(parent)
                if inherited and (
                    event.payload.get("base_commit", event.payload.get("commit")) != base_commit
                    or event.payload.get("spec_digest") != self.spec_digest
                    or (
                        event.payload.get("error_code") not in {
                            "executed_acceptance_failure", "semantic_revision",
                        }
                        and not worker_history.get(identity, {}).get("requested_checks")
                    )
                ):
                    continue
                outcomes = event.payload.get("gate_outcomes")
                observations = checked.get(identity, {}) if outcomes is None else {
                    "failed_criteria": [key for key, value in outcomes.items() if value is False],
                    "passed_criteria": [key for key, value in outcomes.items() if value is True],
                }
                records.append({
                    **event.payload, "source_event_id": event.event_id,
                    "source_run_id": event.aggregate_id.removeprefix("run:"),
                    "source_execution_id": event.execution_id,
                    **worker_history.get(identity, {}),
                    "source_spec_digest": event.payload.get("spec_digest")
                    or worker_history.get(identity, {}).get("source_spec_digest", ""),
                    **observations,
                })
        selected, seen, used = [], set(), 0
        gate_history: dict[str, dict[str, dict]] = {}
        for item in reversed(records):
            key = (str(item.get("source_run_id", "")), str(item.get("source_execution_id", "")),
                   str(item.get("attempt", "")), str(item.get("patch_digest", "")))
            if key in seen:
                continue
            seen.add(key)
            record = {
                field: str(item.get(field, ""))[:256] for field in (
                    "source_event_id", "source_run_id", "source_execution_id", "source_spec_digest",
                    "attempt", "error_code", "commit", "candidate_tree", "patch_digest",
                )
            }
            record_base = item.get("base_commit", record["commit"])
            if record_base != record["commit"]:
                record["base_commit"] = record_base
            failed = item.get("failed_criteria", [])
            record["failed_criteria"] = [str(key)[:128] for key in failed[:12]] \
                if isinstance(failed, list) else []
            passed = item.get("passed_criteria", [])
            record["historical_passed_criteria"] = (
                [str(key)[:128] for key in passed[:12]] if isinstance(passed, list) else []
            )
            record["evidence_kind"] = (
                "executed_check_failure" if record["failed_criteria"]
                else "review_hypothesis" if record["error_code"] in {
                    "semantic_revision", "repeated_rejected_candidate", "historical_stop"}
                else "edit_or_control_failure"
            )
            if (base_commit and record_base == base_commit
                    and (gate_id := item.get("behavior_gate_result_id"))
                    and (source_step := item.get("step_id"))):
                if source_step not in gate_history:
                    gate_history[source_step] = {
                        gate["gate_result_id"]: gate for gate in self.store.gate_results_for_step(source_step)
                    }
                if paths := self._historical_behavior_paths(record, gate_history[source_step].get(gate_id, {}), criteria):
                    record["historical_behavior_paths"] = paths
            requested = item.get("requested_checks", [])
            if isinstance(requested, list) and requested:
                scoped = [
                    check for check in requested[:3]
                    if check["execution_id"] == record["source_execution_id"]
                    and check["step_id"] == item.get("step_id")
                    and check["attempt"] == item.get("attempt")
                    and check.get("base_commit") == record_base
                    and check.get("tree_digest") == check.get("after_tree_digest")
                    and bool(check.get("tree_digest")) and check["executed"]
                    and not check["error_code"]
                    and check.get("criterion_digest") == criteria.get(check["criterion_id"])
                ]
                record["historical_requested_checks"] = [
                    {key: check[key] for key in (
                        "criterion_id", "tree_digest", "after_tree_digest",
                        "passed", "executed", "error_code",
                    )} for check in scoped
                ]
                if base_commit and record_base == base_commit and record["source_spec_digest"] == self.spec_digest:
                    paths = {row["criterion_id"]: row for row in record.get("historical_behavior_paths", ())}
                    for check in reversed(scoped):
                        criterion = definitions.get(check["criterion_id"])
                        if criterion is None or criterion.criterion_id in paths:
                            continue
                        observed = observed_behavior_paths(
                            check, criterion, spec_digest=item.get("worker_spec_digest"),
                            commit=record["commit"], tree=record["candidate_tree"],
                        )
                        if observed:
                            paths[criterion.criterion_id] = observed
                    if paths:
                        record["historical_behavior_paths"] = list(paths.values())
            detail = redact_text(str(item.get("reason", "")) + "\n" + str(item.get("detail", "")))
            observation = failure_excerpt(detail, limit=700)
            if record["evidence_kind"] == "executed_check_failure" and len(detail) > 700:
                frames = re.findall(r'(?m)^[ \t]*(File "[^"\r\n]{1,160}", line [1-9][0-9]{0,5})',
                                    detail)
                if frames and frames[-1] not in observation:
                    frame = frames[-1] + "\n"
                    observation = frame + failure_excerpt(detail, limit=700 - len(frame))
            record["observation"] = observation
            history = safe_engineering_observations(item.get("engineering_observations"))
            if history["records"] or history["omitted_records"]:
                recent = history["records"][-2:]
                record["historical_engineering_observations"] = {
                    "records": [
                        {**observation,
                         "content": failure_excerpt(observation["content"], limit=600),
                         "truncated": observation["truncated"]
                         or len(observation["content"]) > 600}
                        for observation in recent
                    ],
                    "omitted_records": history["omitted_records"]
                    + len(history["records"]) - len(recent),
                }
            diagnosis = safe_engineering_diagnosis(item.get("engineering_diagnosis"))
            if diagnosis:
                record["historical_diagnosis"] = diagnosis
            size = len(json.dumps(record, ensure_ascii=False))
            if len(selected) < 8 and used + size <= 6000:
                selected.append(record)
                used += size
        selected.reverse()
        omitted = len(seen) - len(selected)
        if omitted:
            selected.insert(0, {"older_records_omitted": omitted,
                                "note": "History is bounded; omitted observations are not resolved."})
        return tuple(selected)

    def _revision_feedback(self, step_id: str, *, events: list[Event] | tuple[Event, ...] | None = None) -> str:
        row = self.store.get_step(step_id)
        if row is None:
            return ""
        if events is None:
            events = self.store.events_for(f"run:{self.run_id}")
        for event in reversed(events):
            if (event.execution_id == self.execution_id and event.event_type == "TrunkNodeFailed"
                    and event.payload.get("node_id") == row["node_id"]
                    and event.payload.get("patch_digest")):
                if event.payload.get("error_code") == "repeated_rejected_candidate":
                    continue
                evidence = event.payload
                feedback = (
                    str(evidence.get("reason", "")) + "\n"
                    + str(evidence.get("detail", ""))
                    + "\nRepair the current accepted base, not the rejected source. "
                    + "Verify the actual changed behavior; comments and summaries are not fixes."
                )
                if evidence.get("patch"):
                    feedback += "\nRejected patch (not current source):\n" + evidence["patch"][:1200]
                return feedback[:5500]
        return str(row["last_failure"] or "")

    def _gate(
        self,
        *,
        node: PlanNode,
        artifact: Artifact,
        sandbox: GitSandbox,
        execution_log: str,
        elapsed_sec: float,
        defer_tier2: bool = False,
    ) -> GateOutcome:
        """Run the two-tier gate against one worktree, bound to the frozen spec digest."""
        gatekeeper = self._get_gatekeeper(node, defer_tier2=defer_tier2)
        started = time.monotonic()
        outcome = gatekeeper.gate(
            artifact=artifact,
            sandbox=sandbox,
            goal_intent=self.bundle.goal.objective
            + "\nInvariants: " + json.dumps(self.bundle.goal.invariants),
            node_intent=node.intent or node.objective,
            acceptance_criteria=tuple(
                f"{c.criterion_id}: {c.statement or c.command or c.path}"
                for c in gatekeeper.tier1._criteria()[0]
            ),
            subject_digest=self.spec_digest,
            execution_log=execution_log,
            elapsed_sec=elapsed_sec,
            tokens_used=self.budget.step_used,
        )
        self.store.record_metric(
            name="gate_runtime_ms", value=(time.monotonic() - started) * 1000, unit="ms",
            run_id=self.run_id, step_id=artifact.step_id,
            labels={"phase": "rebase" if artifact.status == "REBASE_REQUIRED" else "candidate"},
        )
        return outcome

    def _step_boundary(self, node: PlanNode, attempt: int):
        """Narrow owned DAG artifacts and repair scopes against the original authority."""
        from daedalus.application.branch_repair import repair_boundary

        boundary = self.bundle.boundary
        explicit = node.extra.get("repair_allowed_paths")
        if explicit is not None:
            if type(explicit) not in (list, tuple):
                raise BoundaryViolation("repair output scope must be concrete paths")
            boundary = repair_boundary(self.bundle, tuple(explicit))
        if self.bundle.plan.integrated_acceptance or (self.goal_audit_enabled and attempt > 1):
            expected = repair_boundary(self.bundle, tuple(node.expected_artifacts))
            if explicit is not None:
                paths = tuple(path for path in expected.fs_whitelist
                              if path in boundary.fs_whitelist)
                boundary = repair_boundary(self.bundle, paths)
            else:
                boundary = expected
        return boundary

    def _get_gatekeeper(self, node: Any, *, defer_tier2: bool = False) -> Gatekeeper:
        if self.tier2 is not None and hasattr(self.tier2.reviewer, "budget"):
            self.tier2.reviewer.budget = self.budget
        row = self.store.get_step(f"{self.run_id}:{node.node_id}")
        boundary = self._step_boundary(node, int(row["attempt"]) if row else 1)
        if self.goal_audit_enabled and row and int(row["attempt"]) > 1:
            from daedalus.application.branch_repair import _node_evidence
            from daedalus.application.repair_evidence import build_snapshot

            snapshot = build_snapshot(
                self.bundle, self.pool.integration_head(),
                node_evidence=_node_evidence(self),
            )
            checks = {c.criterion_id: c for c in (
                node.acceptance_criteria or self.bundle.goal.acceptance_criteria
            )}
            definitions = {
                c.criterion_id: c
                for original in self.bundle.plan.nodes
                for c in (original.acceptance_criteria or self.bundle.goal.acceptance_criteria)
            }
            for record in snapshot["nodes"]:
                for expectation in record["expectations"]:
                    if expectation["status"] == "MET":
                        key = expectation["criterion_id"]
                        checks.setdefault(key, definitions[key])
            node = replace(node, extra={
                **node.extra, "acceptance_criteria": [c.to_dict() for c in checks.values()]
            })
        tier1 = Tier1Gate(
            goal=self.bundle.goal,
            plan_node=node,
            boundary=boundary,
            meta=self.bundle.meta,
            driver=self.isolation.driver if self.isolation else None,
            dependency_cache=self.store.path.parent / "dependency-cache",
        )
        return Gatekeeper(
            tier1=tier1,
            tier2=None if defer_tier2 else self.tier2,
            risk_level=self.bundle.goal.risk_level.value,
            manual_review_levels=frozenset({"critical"}),
        )

    def _requires_delivery_review(self) -> bool:
        risk = self.bundle.goal.risk_level.value
        return risk in self.independent_validation_levels or (
            risk != "critical" and risk in self.manual_review_levels
        )

    def _record_gate(self, gate: GateOutcome, *, artifact_digest: str) -> None:
        self.store.record_gate_result(
            gate_result_id=gate.tier1_result_id or new_id("gate"),
            step_id=gate.step_id,
            execution_id=gate.execution_id,
            artifact_digest=artifact_digest,
            tier=1,
            decision=gate.tier1.decision.value,
            subject_digest=gate.subject_digest,
            reasons=list(gate.tier1.reasons),
            violations=list(gate.tier1.revise_feedback().splitlines()) if gate.tier1.reasons else [],
            confidence=None,
            evidence={"checks": [c.to_payload() for c in gate.tier1.checks]},
        )
        if gate.tier2 is not None:
            self.store.record_gate_result(
                gate_result_id=gate.tier2_result_id or new_id("gate"),
                step_id=gate.step_id,
                execution_id=gate.execution_id,
                artifact_digest=artifact_digest,
                tier=2,
                decision=gate.tier2.decision.value,
                subject_digest=gate.subject_digest,
                reasons=list(gate.tier2.reasons),
                violations=list(gate.tier2.violations),
                confidence=gate.tier2.confidence,
                evidence={"fail_closed": gate.tier2.fail_closed},
            )

    # -------------------------------------------------------------------- status
    def _is_finished(self) -> bool:
        steps = self.store.list_steps(self.run_id)
        if not steps:
            return False
        for row in steps:
            if str(row["execution_id"]) != self.execution_id:
                continue
            state = StepState(row["state"])
            if state not in {
                StepState.COMMITTED,
                StepState.CANCELLED,
                StepState.SUPERSEDED,
                StepState.FAILED,
                StepState.TIMEOUT,
                StepState.ESCALATED,
            }:
                return False
        return True

    def _final_status(self) -> str:
        steps = [
            row
            for row in self.store.list_steps(self.run_id)
            if str(row["execution_id"]) == self.execution_id
        ]
        if not steps:
            return "FAILED"
        committed = [r for r in steps if str(r["state"]) == StepState.COMMITTED.value]
        if len(committed) == len(steps):
            return "COMPLETED"
        if committed:
            return "PARTIAL_FAILURE"
        return "FAILED"

    #: The terminal statuses a run can be closed with. `AWAITING_APPROVAL` is deliberately
    #: absent: a parked run has *not* finished, and the park path returns before this point.
    #: Naming the mapping by constant means a future status that reaches here is a clear
    #: error rather than a bare `KeyError` three frames deep.
    _CLOSE_EVENTS = {
        "COMPLETED": "RunCompleted",
        "PARTIAL_FAILURE": "RunPartiallyFailed",
        "FAILED": "RunFailed",
        "CANCELLED": "RunCancelled",
    }

    def _close_run(self, result: RunResult) -> None:
        try:
            event_type = self._CLOSE_EVENTS[result.status]
        except KeyError:
            raise DaedalusError(
                f"run status {result.status!r} has no closing event. A parked run must not "
                "reach `_close_run`: it is not finished, and closing it would record a "
                "terminal outcome for work that is still waiting on a human."
            ) from None
        self.fsm.transition_run(
            run_id=self.run_id,
            execution_id=self.execution_id,
            event_type=event_type,
            actor=self.actor,
            payload={
                "status": result.status,
                "committed": result.committed_count,
                "steps": len(result.steps),
                "tokens_used": result.tokens_used,
                "commits": result.commits,
            },
            correlation_id=self.correlation_id,
        )
        self._close_execution(result)
        self.store.record_metric(
            name="run_tokens",
            value=float(result.tokens_used),
            unit="tokens",
            run_id=self.run_id,
        )

    # --------------------------------------------------- §19 projections
    def _touch_worker(self, *, status: str, current_step_id: str | None = None) -> None:
        """Keep the worker registry current.

        Best-effort on purpose: a worker that cannot be registered is a visibility gap, not a
        reason to abandon a run whose work is already committed to the repository.
        """
        worker_id = self.worker_id
        if not worker_id:
            return
        try:
            self.store.register_worker(
                worker_id,
                kind="model" if getattr(self.worker, "uses_model", False) else "scripted",
                status=status,
                current_step_id=current_step_id,
                notes=type(self.worker).__name__,
            )
        except Exception:  # noqa: BLE001 - visibility must not break execution
            get_logger("orchestrator").warning(
                "could not update the worker registry for %s", worker_id, exc_info=True
            )

    def _close_execution(self, result: RunResult) -> None:
        """Write the execution's outcome, derived from its steps rather than counted."""
        steps = [r for r in self.store.list_steps(self.run_id) if r["execution_id"] == self.execution_id]
        # One summary function, so the counters reconcile by construction and cannot disagree
        # with the metric summary or the per-worker counts. This previously listed a
        # `"REJECTED"` state that does not exist and omitted ESCALATED, so a PARTIAL_FAILURE
        # run could report zero failures.
        counters = execution_counters([str(row["state"]) for row in steps])
        self.store.upsert_execution(
            {
                "execution_id": self.execution_id,
                "run_id": self.run_id,
                "parent_execution_id": self.parent_execution_id,
                "replay_from_commit": self.replay_from_commit,
                "kind": "replay" if self.parent_execution_id else "run",
                "status": result.status,
                "spec_digest": self.spec_digest,
                "finished_at": utc_now(),
                **counters,
            }
        )
        self._touch_worker(status="IDLE")


# ---------------------------------------------------------------------------
# Disjoint rebase analysis
# ---------------------------------------------------------------------------


def _module_tokens(path: str) -> set[str]:
    """Conservative set of module/stem names a file path could be imported as."""
    clean = path.replace("\\", "/").strip("/")
    if not clean.endswith(".py"):
        return set()
    no_ext = clean[:-3]
    parts = [part for part in no_ext.split("/") if part and part != "__init__"]
    tokens: set[str] = set()
    if parts:
        tokens.add(parts[-1])
        tokens.add(".".join(parts))
        if parts[0] == "src" and len(parts) > 1:
            tokens.add(".".join(parts[1:]))
    return tokens


def _imported_symbols(source: str) -> set[str] | None:
    """Return imported module/symbol names from Python source, or None on syntax failure."""
    import ast

    try:
        tree = ast.parse(source)
    except (SyntaxError, RecursionError):
        return None
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
                imported.update(alias.name.split("."))
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported.add(node.module)
                imported.update(node.module.split("."))
            for alias in node.names:
                if alias.name != "*":
                    imported.add(alias.name)
    return imported


def _init_package_prefix(path: str) -> str:
    """Return directory prefix for an `__init__.py` file, or '' for non-init files."""
    clean = path.replace("\\", "/").strip("/")
    if clean == "__init__.py":
        return ""
    if clean.endswith("/__init__.py"):
        return clean[: -len("__init__.py")]
    return ""


def _touches_ancestor_init(init_files: set[str], other_files: set[str]) -> bool:
    """True if any `__init__.py` in `init_files` is a package ancestor of any file in `other_files`."""
    for init_path in init_files:
        clean = init_path.replace("\\", "/").strip("/")
        if clean == "__init__.py":
            return True
        prefix = _init_package_prefix(clean)
        if prefix and any(other.replace("\\", "/").strip("/").startswith(prefix) for other in other_files):
            return True
    return False


def is_disjoint_rebase(
    repo_path: Path,
    old_base: str,
    upstream: str,
    candidate_files: tuple[str, ...],
    sandbox: GitSandbox,
) -> bool:
    """True only when sibling commits share zero files and zero Python AST imports with candidate.

    Conservative by design: any non-Python file overlap, unreadable source, syntax error,
    ancestor `__init__.py` edit, or matching import stem returns False so full Tier-2 review
    still runs. Sibling file contents are always read from the `upstream` commit rather than
    `sandbox` so upstream-only edits, new files, reverse imports, and syntax errors are never missed.
    """
    from daedalus.infrastructure.git_sandbox import _git

    if not old_base or not upstream or not candidate_files:
        return False
    diff = _git(repo_path, ["diff", "--name-only", old_base, upstream, "--"], check=False)
    if not diff.ok:
        return False
    sibling_files = tuple(line.strip() for line in diff.stdout.splitlines() if line.strip())
    if not sibling_files:
        return False
    candidate_set = set(candidate_files)
    sibling_set = set(sibling_files)
    if candidate_set & sibling_set:
        return False
    # If either side touches non-Python files (configs/manifests/scripts), stay conservative.
    if any(not p.endswith(".py") for p in sibling_set | candidate_set):
        return False
    # Importing `pkg.mod` executes `pkg/__init__.py`, so ancestor package init edits are coupled.
    if _touches_ancestor_init(sibling_set, candidate_set) or _touches_ancestor_init(candidate_set, sibling_set):
        return False

    sibling_tokens = {tok for path in sibling_set for tok in _module_tokens(path)}
    candidate_tokens = {tok for path in candidate_set for tok in _module_tokens(path)}

    for path in candidate_set:
        if not sandbox.exists(path):
            continue
        imports = _imported_symbols(sandbox.read_file(path))
        if imports is None or (imports & sibling_tokens):
            return False

    for path in sibling_set:
        exists_in_upstream = _git(repo_path, ["cat-file", "-e", f"{upstream}:{path}"], check=False)
        if not exists_in_upstream.ok:
            # Sibling deleted this file; candidate imports of its module tokens were checked above.
            continue
        show = _git(repo_path, ["show", f"{upstream}:{path}"], check=False)
        if not show.ok:
            return False
        imports = _imported_symbols(show.stdout)
        if imports is None or (imports & candidate_tokens):
            return False

    return True


# ---------------------------------------------------------------------------
# Internal step-pipeline records
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _PreparedStep:
    """An admitted step: leased, with its own worktree and a frozen worker context."""

    step_id: str
    node: PlanNode
    attempt: int
    lease_id: str
    sandbox: GitSandbox
    context: WorkerContext
    base_commit: str


@dataclass(frozen=True, slots=True)
class _StepExecution:
    """The result of running one prepared step's worker."""

    prepared: _PreparedStep
    worker_result: WorkerResult
    duration_ms: int


def _default_worker() -> CodingWorker:
    from daedalus.application.coding_worker import ScriptedWorker

    return ScriptedWorker(ops=(), worker_id="worker-empty")


def _is_ancestor_commit(repo_path: Path, ancestor: str, descendant: str) -> bool:
    from daedalus.infrastructure.git_sandbox import _git  # noqa: PLC2701 - same package

    return _git(repo_path, ["merge-base", "--is-ancestor", ancestor, descendant], check=False).exit_code == 0




def _git_amend_message(sandbox: GitSandbox, message: str) -> None:
    """Rewrite only the message of the step's own commit. Never rewrites shared history."""
    from daedalus.infrastructure.git_sandbox import _git  # noqa: PLC2701 - same package

    _git(sandbox.worktree_path, ["commit", "--amend", "-m", message, "--no-verify"], check=True)


def _json_list(raw: str) -> list[str]:
    import json

    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return []
    return [str(item) for item in value] if isinstance(value, list) else []


def _is_ancestor(sandbox: GitSandbox, commit: str) -> bool:
    from daedalus.infrastructure.git_sandbox import _git

    result = _git(
        sandbox.worktree_path,
        ["merge-base", "--is-ancestor", commit, "HEAD"],
        check=False,
    )
    return result.exit_code == 0
