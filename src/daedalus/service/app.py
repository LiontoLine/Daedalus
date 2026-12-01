"""HTTP service (Spec §15 observability, §10 owner approval).

One FastAPI process serves the JSON API and the operator console from the same origin, so
there is no CORS surface and no second deployment to keep in sync — the same choice
AgentPanelX made, for the same reason.

The API is a *projection plus commands* surface. Reads come from the event store and its
projections; writes go through the same services the CLI uses (`RunOrchestrator`,
`ApprovalService`, `ReplayService`). Nothing here writes SQLite or Git directly, just as
nothing in the CLI does.
"""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from daedalus import __version__
from daedalus.application import model_settings
from daedalus.application.approvals import ApprovalError, ApprovalService, NotEscalated
from daedalus.application.backup import BackupError, create_backup, restore_backup
from daedalus.application.fsm_service import StateMachineService
from daedalus.application.gatekeeper.tier2 import ClientReviewer, Tier2Gate
from daedalus.application.identity import OwnerRegistry
from daedalus.application.intake import IntakeService, ModelQuestioner
from daedalus.application.observability import configure_logging, get_logger
from daedalus.application.planner import (
    DeterministicPlanner,
    ModelPlanner,
    PlanRequest,
    ResourceBounds,
    SpecHardening,
)
from daedalus.application.recovery import recover_workspace
from daedalus.application.replay import ReplayService, classify_spec_change, run_repo_path
from daedalus.application.resume import resume_run
from daedalus.application.spec_approval import SpecApprovalService
from daedalus.application.worker_factory import build_model_worker
from daedalus.config import ConfigError, Settings, load_settings
from daedalus.domain.approval import ApprovalDecision
from daedalus.domain.spec import MetaSpec, NetworkPolicy, RiskLevel, SpecBundle
from daedalus.errors import DaedalusError, SpecApprovalRequired
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import ModelRegistry, TokenBudget
from daedalus.model.openai_compatible import OpenAICompatibleClient
from daedalus.security.secrets import CapabilityDenied, SecretBroker
from daedalus.service.dispatcher import RunDispatcher, ServiceBusy, build_orchestrator
from daedalus.service.intake_routes import require_behavior_paths
from daedalus.service.run_read_routes import run_commits

logger = get_logger("service")

TEMPLATES_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"

# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------


class RunRequest(BaseModel):
    repo_path: str = Field(min_length=1)
    objective: str = Field(min_length=1)
    goal_id: str = "GOAL-001"
    target_paths: list[str] = Field(min_length=1)
    test_command: str = Field(min_length=1)
    risk_level: RiskLevel = RiskLevel.NORMAL
    invariants: list[str] = Field(default_factory=list)
    network_policy: NetworkPolicy = NetworkPolicy.DENY
    use_model: bool = False
    enable_review: bool = False
    approve_spec_by: str = ""
    #: Spec §3.2. The HMAC signature over the spec digest. Required once any owner is
    #: enrolled; without it a high-risk run is refused before it is created.
    spec_signature: str = ""
    requirement_check_id: str = ""
    require_behavior_paths: bool = False


class ApprovalRequest(BaseModel):
    step: str = Field(min_length=1, description="step id or node id")
    decision: ApprovalDecision
    approved_by: str = Field(min_length=1)
    note: str = ""
    artifact_digest: str = ""
    granted_attempts: int = 0
    #: Spec §3.2. Required for proceed/retry on a HIGH or CRITICAL step once owners are
    #: enrolled. Sign it with `daedalus sign-step`.
    signature: str = ""



class SpecApprovalRequest(BaseModel):
    approved_by: str = Field(min_length=1)
    signature: str = ""


class RollbackRequest(BaseModel):
    reason: str = Field(min_length=1)
    to_commit: str = ""


class ReplayRequest(BaseModel):
    reason: str = "replay requested through the console"
    rollback_first: bool = False
    use_model: bool = False
    #: Start the new execution at this commit instead of the run's base. The console sets it
    #: when the operator picks a step to replay from. Verified against the repository before
    #: anything is created, because "replay from <typo>" would otherwise produce a run whose
    #: base does not exist and fail deep inside the worktree pool.
    from_commit: str = ""
    spec_digest: str = Field(default="", max_length=64)


class RestoreRequest(BaseModel):
    source: str = Field(min_length=1)
    force: bool = False


# ---------------------------------------------------------------------------
# Service container
# ---------------------------------------------------------------------------


class ServiceState:
    """Everything the routes need, built once from configuration."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        settings.ensure_directories()
        self.store = EventStore(settings.workspace.database_path)
        from daedalus.application.agentic_rag import AgenticRAG
        from daedalus.infrastructure.knowledge import KnowledgeStore
        from daedalus.infrastructure.vector_index import LocalRetrievalRuntime
        self.knowledge = KnowledgeStore(settings.workspace.root_path / "knowledge")
        self.retrieval = LocalRetrievalRuntime(self.knowledge.root / ".retrieval")
        self.rag = AgenticRAG(self.knowledge, self.store,retrieval=self.retrieval)
        self.fsm = StateMachineService(self.store)
        # Spec §3.2. Whether this *enforces* anything depends on enrolment: see
        # `OwnerRegistry.enforced`. Built first, because both approval services consult it, so
        # every interface — HTTP, CLI and the orchestrator — shares one policy object instead
        # of each deciding for itself.
        self.identity = OwnerRegistry(store=self.store, required=settings.identity.required)
        self.approvals = ApprovalService(
            store=self.store, fsm=self.fsm, identity=self.identity
        )
        self.spec_approvals = SpecApprovalService(store=self.store, identity=self.identity)
        self.replay = ReplayService(store=self.store, fsm=self.fsm)
        # The front door. The intake is a *pre-run* use case: it asks, records the answers and
        # derives a spec, but it never writes to the FSM — `freeze()` hands back a bundle and
        # run creation stays in the run handler, so the intake cannot become a second write path.
        self.intake = IntakeService(
            store=self.store,
            questioner_factory=lambda: ModelQuestioner(
                client=self.build_task_client("planner", "structured_questions"), budget=None
            ),
            planner_factory=lambda: ModelPlanner(
                client=self.build_task_client("planner", "structured_plan"),
                budget=TokenBudget(max_tokens_per_run=settings.quota.max_tokens_per_run),
                require_model=True,
                hardening=SpecHardening(bounds=ResourceBounds.for_quota(settings.quota)),
            ),
            repo_roots=(settings.workspace.repos_root,)
            if settings.workspace.repos_root
            else (),
            # The values an unanswered field keeps. `network_policy` starts at deny and the
            # review screen names every field the model decided instead of the human.
            base_request={"goal_id": "GOAL-001", "risk_level": "normal",
                          "network_policy": "deny"},
            reference_context_factory=lambda repo, request, budget: self.rag.context(
                repo, request.objective, phase="planning",
                client=self.build_model_client("planner"),
                budget=budget, target_paths=request.target_paths,
            ),
        )
        self.dispatcher = RunDispatcher(
            settings=settings,
            store=self.store,
            max_concurrent_runs=settings.service.max_concurrent_runs,
        )
        self.startup_findings: list[dict[str, Any]] = []
        #: Temporary connections retain a key in memory; saved connections retain only
        #: a keychain reference. Neither puts credentials into workspace files or events.
        self.model_override: model_settings.ModelOverride | None = None
        self.model_overrides: dict[str, model_settings.ModelOverride] = {}
        import threading
        self.model_config_lock = threading.RLock()
        from daedalus.application.saved_models import SavedModelProfiles
        self.saved_models = SavedModelProfiles(settings.workspace.root_path)
        restored = self.saved_models.load()
        self.model_override = restored.get("")
        self.model_overrides.update({role: value for role, value in restored.items() if role})
        from daedalus.application.service_lifecycle import ServiceLifecycle
        self.lifecycle = ServiceLifecycle(self.store, settings.workspace.root_path)
        self._closed = False

    def close(self, *, drain: bool = True) -> None:
        """Stop the dispatcher, then close the store.

        `drain=True` waits for a run to finish its current step. Aborting a step mid-flight
        would leave a lease and a worktree that only `daedalus recover` could explain, so the
        default is to let the step finish and then stop.
        """
        if self._closed:
            return
        from daedalus.service.control import pending_note
        self.lifecycle.record["model_connections_need_reentry"] = any(
            value is not None and not value.persisted
            for value in (self.model_override, *self.model_overrides.values())
        )
        self.lifecycle.stopping(pending_note(self.settings) or "服务退出，保留断点；下次启动等待人工审查")
        self.dispatcher.shutdown(wait=drain)
        if drain:
            self.lifecycle.stopped()
            self.store.close()
            self._closed = True

    # ------------------------------------------------------------------ workers
    def build_task_client(self, role, purpose):
        client = self.build_model_client(role)
        factory = getattr(client, "for_task", None)
        return factory(purpose) if callable(factory) else client

    def observed_client(self, client, role):
        from daedalus.domain.ids import new_id
        from daedalus.model.observed import ObservedClient

        def report(record):
            labels = {"role": role, "request_id": new_id("model-request"),
                      "ok": record["ok"], "error_code": record["error_code"],
                      "inference_profile": record.get("inference_profile", "configured")}
            if "http_status" in record:
                labels["http_status"] = record["http_status"]
            self.store.record_metric(name="provider_attempts", value=1, unit="count", labels=labels)
            self.store.record_metric(name="provider_latency_ms", value=record["latency_ms"], unit="ms", labels=labels)
            if record["usage_known"]:
                self.store.record_metric(name="provider_reported_tokens", value=record["tokens"], unit="tokens", labels=labels)
                for name in ("prompt_tokens", "completion_tokens"):
                    if record.get(name) is not None:
                        self.store.record_metric(name="provider_" + name, value=record[name], unit="tokens", labels=labels)
                usage = record.get("usage_details", {})
                cached = usage.get("prompt_cache_hit_tokens", usage.get("prompt_tokens_details", {}).get("cached_tokens", usage.get("input_tokens_details", {}).get("cached_tokens")))
                uncached = usage.get("prompt_cache_miss_tokens")
                for name, value in (("cached_input_tokens", cached), ("uncached_input_tokens", uncached)):
                    if value is not None:
                        self.store.record_metric(name="provider_" + name, value=value, unit="tokens", labels=labels)
            else:
                self.store.record_metric(name="provider_usage_unknown", value=1, unit="count", labels=labels)

        return ObservedClient(client, report)

    def build_model_client(self, role: str = "") -> OpenAICompatibleClient:
        with self.model_config_lock:
            return self._build_model_client(role)

    def _build_model_client(self, role: str = "") -> OpenAICompatibleClient:
        wanted = role or self.settings.default_role
        override = self.model_overrides.get(wanted) or self.model_override
        # The override is consulted *before* the config, because a workspace with no model
        # configured is exactly when someone reaches for this panel. Resolving the configured
        # provider first raised "no model provider configured" and made the feature unusable in
        # the one situation it exists for.
        if override is not None and override.applies_to(wanted):
            # Inline keys remain in the override; named environment credentials are redeemed
            # only at call time. Local endpoints may legitimately need no credential.
            from daedalus.model.multi_provider import build_client
            # Snapshot at this explicit client's creation, so rotating a saved key does
            # not invalidate an already accepted run. The global override retains a ref only.
            stored_key = self.saved_models.resolve(override) if override.credential_ref else None

            def resolve_override():
                if stored_key:
                    return stored_key
                if override.api_key or not override.api_key_env:
                    return override.api_key
                broker = SecretBroker(fallback_env_names=())
                return broker.redeem(broker.request("model.api_key", scope=override.api_key_env))

            return self.observed_client(build_client(override.as_provider(),
                name=f"console-{wanted}",
                api_key_resolver=resolve_override,
            ), wanted)

        if self.saved_models.restore_error:
            raise DaedalusError(self.saved_models.restore_error)
        provider = self.settings.provider(wanted)
        broker = SecretBroker() if provider.api_format == "openai_chat" and provider.provider == "custom" else SecretBroker(fallback_env_names=())

        def resolve() -> str:
            if not provider.api_key_env:
                return ""
            grant = broker.request("model.api_key", scope=provider.api_key_env)
            try:
                return broker.redeem(grant)
            except CapabilityDenied as error:
                raise DaedalusError(
                    f"no credential available for role {provider.name!r}: set "
                    f"{provider.api_key_env} in the environment before starting the "
                    f"service. {error.message}"
                ) from error

        from daedalus.model.multi_provider import build_client
        return self.observed_client(build_client(provider,
            name=f"service-{provider.name}",
            api_key_resolver=resolve,
        ), wanted)

    def build_worker(
        self, *, use_model: bool, enable_review: bool, budget: TokenBudget | None = None,
        repo_path: str = "",
    ) -> tuple[Any, Tier2Gate | None]:
        """Build the worker and reviewer, sharing one token budget with the planner.

        A per-role budget would let each role spend its own allowance, so the run-level limit
        in the config would bound nothing in particular.
        """
        if not use_model:
            from daedalus.application.cache_worker import CacheMissWorker

            return CacheMissWorker(), None
        shared = budget or TokenBudget()
        registry = ModelRegistry()
        planner_client = self.build_model_client("planner")
        coder_client = self.build_model_client("coder")
        if callable(getattr(coder_client, "for_task", None)):
            coder_client = coder_client.for_task("structured_edit")
        registry.register("planner", planner_client)
        registry.register("coder", coder_client)
        worker = build_model_worker(
            coder_client, budget=shared, repo_path=repo_path,
            rag=self.rag, reference_client=planner_client,
        )
        tier2 = None
        if enable_review or use_model:
            reviewer_client = self.build_model_client("reviewer")
            if callable(getattr(reviewer_client, "for_task", None)):
                reviewer_client = reviewer_client.for_task("structured_review")
            tier2 = Tier2Gate(
                reviewer=ClientReviewer(
                    client=reviewer_client, budget=shared
                )
            )
        return worker, tier2


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------


def create_app(
    settings: Settings | None = None,
    *,
    config_path: str = "",
) -> FastAPI:
    configure_logging()
    resolved = settings or load_settings(config_path or None)
    from daedalus.service.access import AccessControl, install_access
    AccessControl(resolved).validate_bind()
    state = ServiceState(resolved)
    state.dispatcher.start()

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        try:
            yield
        finally:
            state.close()

    app = FastAPI(
        title="Daedalus",
        version=__version__,
        description=(
            "Deterministic control plane for model-driven delivery. "
            "Reads are projections; writes go through the same services the CLI uses."
        ),
        lifespan=_lifespan,
    )
    install_access(app, resolved)

    @app.exception_handler(RequestValidationError)
    async def model_validation_error(request, error):
        if request.url.path.startswith("/api/requirement-checks"):
            return JSONResponse(status_code=422, content={"detail": "需求核对字段无效；输入原文不会回显"})
        if request.url.path.startswith("/api/model"):
            return JSONResponse(status_code=422,content={"detail":"模型配置字段无效，请检查字段类型与必填项；输入原文不会回显"})
        if request.url.path.startswith("/api/knowledge"):
            return JSONResponse(status_code=422, content={"detail": "项目资料字段无效，请检查类型与长度；输入原文不会回显"})
        if request.url.path.startswith("/api/comparisons"):
            return JSONResponse(status_code=422, content={"detail": "对照参数无效，请检查任务与预算；输入原文不会回显"})
        from fastapi.exception_handlers import request_validation_exception_handler
        return await request_validation_exception_handler(request,error)

    app.state.daedalus = state
    from daedalus.service.startup_manifest import (
        collect_startup_source_sha256,
        register_service_routers,
    )
    try:
        enabled_components = register_service_routers(app, state, resolved)
        # Freeze at startup; recomputing on GET would mislabel an old process after a source edit.
        package_root = Path(__file__).resolve().parents[1]
        startup_source_sha256 = collect_startup_source_sha256(package_root, enabled_components)
    except Exception:
        state.close()
        raise
    if TEMPLATES_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR)) if TEMPLATES_DIR.is_dir() else None

    # Report what startup found, without acting on it.
    report = recover_workspace(
        store=state.store, apply=False, worktrees_root=state.settings.workspace.worktrees_path
    )
    state.startup_findings = [item.describe() for item in report.items]
    if state.startup_findings:
        logger.warning(
            "startup found %d workspace finding(s); run `daedalus recover` to inspect",
            len(state.startup_findings),
        )

    # ---------------------------------------------------------------- helpers
    def _store() -> EventStore:
        return state.store

    def _run_or_404(run_id: str) -> dict[str, Any]:
        run = _store().get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"unknown run {run_id}")
        return run

    def _resolve_step_id(run_id: str, reference: str) -> str:
        if _store().get_step(reference) is not None:
            return reference
        for step in _store().list_steps(run_id):
            if str(step["node_id"]) == reference or str(step["step_id"]).endswith(f":{reference}"):
                return str(step["step_id"])
        raise HTTPException(status_code=404, detail=f"no step {reference!r} in run {run_id}")

    def _bundle_for(run_id: str) -> SpecBundle:
        run = _run_or_404(run_id)
        spec = _store().get_spec(str(run["spec_digest"]))
        if spec is None:
            raise HTTPException(status_code=409, detail="the run's spec is not in the registry")
        return SpecBundle.from_dict(json.loads(str(spec["document"])))

    @app.exception_handler(DaedalusError)
    async def _domain_error(request: Request, error: DaedalusError) -> JSONResponse:
        """Domain errors are 4xx with their code, never an opaque 500."""
        payload = {"error": error.to_payload()}
        status = 409
        if isinstance(error, (NotEscalated, ApprovalError, ConfigError)):
            status = 400
        if isinstance(error, ServiceBusy):
            status = 429
        from daedalus.infrastructure.keychain import SecureCredentialError
        if isinstance(error, SecureCredentialError):
            status = 503
        if isinstance(error, SpecApprovalRequired):
            status = 428  # precondition required
        return JSONResponse(status_code=status, content=payload)

    # ---------------------------------------------------------------- meta
    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "workspace": str(state.settings.workspace.root_path),
            "database": str(state.settings.workspace.database_path),
            "dispatcher": state.dispatcher.describe(),
            "startup_findings": len(state.startup_findings),
            "service_session_id": state.lifecycle.session_id,
            "process_id": os.getpid(),
            "enabled_components": list(enabled_components),
            "startup_source_sha256": startup_source_sha256,
        }

    @app.get("/api/config")
    def config() -> dict[str, Any]:
        return state.settings.describe()

    @app.get("/api/meta-spec")
    def meta_spec() -> dict[str, Any]:
        return MetaSpec.default().to_dict()

    @app.get("/api/alerts")
    def alerts() -> dict[str, Any]:
        """Whether anything needs attention, evaluated from persisted evidence."""
        from daedalus.application.alerting import evaluate_alerts

        return evaluate_alerts(store=state.store, settings=state.settings).describe()

    @app.get("/api/isolation")
    def isolation(isolation_level: str = "") -> dict[str, Any]:
        """The isolation actually in force, with the gaps named (Spec §7, §25).

        Exposed as an endpoint rather than buried in a document because a security reviewer
        should be able to ask the running system what protects it.
        """
        from daedalus.application.preflight import run_preflight

        return run_preflight(
            state.settings, requested=isolation_level, store=state.store
        ).describe()

    # --------------------------------------------------------------- commands
    @app.post("/api/runs", status_code=202)
    def create_run(request: RunRequest) -> dict[str, Any]:
        repo = Path(request.repo_path).expanduser().resolve()
        if not (repo / ".git").exists():
            raise HTTPException(status_code=400, detail=f"{repo} is not a Git repository")
        if request.requirement_check_id:
            from daedalus.infrastructure.repository_lock import repository_lock
            from daedalus.service.requirement_routes import load_ready
            with repository_lock(repo):
                checked = load_ready(state, request.requirement_check_id, repo,
                                     request.objective, request.target_paths)
                if request.require_behavior_paths:
                    require_behavior_paths(checked)
                orchestrator = _prepare_run(request, repo, checked)
        else:
            if request.require_behavior_paths:
                require_behavior_paths(None)
            orchestrator = _prepare_run(request, repo)
        return _dispatch_run(request, repo, orchestrator)

    def _prepare_run(request: RunRequest, repo: Path, checked=None):
        planner_request = PlanRequest(
            request_id="REQ-API",
            goal_id=request.goal_id,
            objective=request.objective,
            target_paths=tuple(request.target_paths),
            test_command=request.test_command,
            invariants=tuple(request.invariants),
            risk_level=request.risk_level,
            network_policy=request.network_policy,
        )
        budget = TokenBudget(max_tokens_per_run=state.settings.quota.max_tokens_per_run)
        worker, tier2 = state.build_worker(
            use_model=request.use_model, enable_review=request.enable_review, budget=budget,
            repo_path=str(repo),
        )
        if request.use_model:
            from dataclasses import replace
            planner_request = replace(planner_request, extra_context=state.rag.context(
                str(repo), request.objective, phase="planning",
                client=state.build_task_client("planner", "structured_plan"), budget=budget,
                target_paths=tuple(request.target_paths),
            ))
        if request.use_model:
            planner: Any = ModelPlanner(
                client=state.build_task_client("planner", "structured_plan"),
                fallback=DeterministicPlanner(bounds=ResourceBounds.for_quota(state.settings.quota)),
                hardening=SpecHardening(bounds=ResourceBounds.for_quota(state.settings.quota)),
                budget=budget,
            )
        else:
            planner = DeterministicPlanner(bounds=ResourceBounds.for_quota(state.settings.quota))
        if checked:
            from daedalus.application.requirement_evidence import with_behavior_path_context

            planner_request = with_behavior_path_context(planner_request, checked)
        bundle = planner.plan(planner_request)
        if checked:
            from daedalus.application.requirement_evidence import bind_qualified_bundle

            try:
                bundle = bind_qualified_bundle(bundle, *checked)
            except (ValueError, TypeError, KeyError, SyntaxError):
                raise HTTPException(409, "the plan no longer matches the qualified requirement "
                                    "scope or goal") from None

        orchestrator = build_orchestrator(
            settings=state.settings,
            store=state.store,
            bundle=bundle,
            repo_path=str(repo),
            worker=worker,
            tier2=tier2,
            identity=state.identity,
        )
        orchestrator.register_spec()
        if request.approve_spec_by or request.spec_signature:
            orchestrator.approve_spec(
                approved_by=request.approve_spec_by,
                signature=request.spec_signature,
            )
        # Refuse synchronously, before anything is created. A 202 that later turns out to have
        # been unsignable is worse than a 428 now.
        orchestrator.assert_spec_may_run()
        # Create the run on the REQUEST thread, not the dispatcher thread. The receipt is
        # supposed to be durable, and it is not durable if following it 404s until the
        # background worker happens to reach `create_run`.
        orchestrator.create_run(base_ref=checked[1]["base_commit"] if checked else "HEAD")
        return orchestrator

    def _dispatch_run(request: RunRequest, repo: Path, orchestrator) -> dict[str, Any]:
        bundle = orchestrator.bundle

        receipt = state.dispatcher.submit(
            orchestrator.run_id, str(repo), orchestrator.run
        )
        logger.info(
            "accepted run for %s (goal=%s, risk=%s)",
            repo,
            request.goal_id,
            request.risk_level.value,
        )
        return {
            **receipt.describe(),
            "execution_id": orchestrator.execution_id,
            "spec_digest": bundle.digest(),
            "risk_level": bundle.goal.risk_level.value,
            "whitelist": list(bundle.boundary.fs_whitelist),
            **({"requirement_check_id": request.requirement_check_id} if request.requirement_check_id else {}),
        }

    @app.post("/api/runs/{run_id}/approve")
    def approve(run_id: str, request: ApprovalRequest) -> dict[str, Any]:
        _run_or_404(run_id)
        step_id = _resolve_step_id(run_id, request.step)
        result = state.approvals.approve(
            run_id=run_id,
            step_id=step_id,
            decision=request.decision,
            approved_by=request.approved_by,
            note=request.note,
            artifact_digest=request.artifact_digest,
            granted_attempts=request.granted_attempts,
            signature=request.signature,
        )
        return result.describe()

    @app.post("/api/runs/{run_id}/resume", status_code=202)
    def resume(run_id: str) -> dict[str, Any]:
        run = _run_or_404(run_id)
        repo_path = run_repo_path(_store(), run_id)
        if not repo_path:
            raise HTTPException(status_code=409, detail="the run records no repository path")
        from daedalus.application.service_lifecycle import assert_checkpoint_reviewed, checkpoint
        try:
            assert_checkpoint_reviewed(state.store, run_id, identity=state.identity)
        except DaedalusError as error:
            raise HTTPException(status_code=409, detail={"message": error.message, "recovery_required": True}) from None

        from daedalus.application.independent_validation import (
            IndependentValidationService,
            pending_validation,
        )
        request = pending_validation(_store(), run_id)
        if request:
            # A refusal leaves the run parked; never enqueue a known-invalid delivery.
            IndependentValidationService(_store(), state.identity).authorise_delivery(
                run_id, request["commit"]
            )

        worker, tier2 = (None, None)
        if checkpoint(state.store, run_id)["frontier"]:
            worker, tier2 = state.build_worker(use_model=True, enable_review=True,
                                              repo_path=repo_path)

        def invoke():
            return resume_run(
                store=state.store,
                run_id=run_id,
                workspace=str(state.settings.workspace.root_path),
                park_on_escalation=state.settings.execution.park_on_escalation,
                manual_review_levels=tuple(state.settings.policy.manual_review_levels),
                max_parallel_steps=state.settings.quota.max_parallel_steps,
                worker=worker,
                tier2=tier2,
                # Without this a resume would have no registry and would treat the workspace
                # as unenrolled, silently undoing enforcement configured after the run parked.
                identity=state.identity,
            )

        receipt = state.dispatcher.submit(run_id, repo_path, invoke)
        return {**receipt.describe(), "status_before": str(run["status"])}

    @app.post("/api/runs/{run_id}/rollback")
    def rollback(run_id: str, request: RollbackRequest) -> dict[str, Any]:
        _run_or_404(run_id)
        result = state.replay.rollback(
            run_id, reason=request.reason, to_commit=request.to_commit
        )
        return result.describe()

    @app.post("/api/runs/{run_id}/replay", status_code=202)
    def replay(run_id: str, request: ReplayRequest) -> dict[str, Any]:
        run = _run_or_404(run_id)
        repo_path = run_repo_path(_store(), run_id)
        if not repo_path:
            raise HTTPException(status_code=409, detail="the run records no repository path")
        bundle = _bundle_for(run_id)
        selection = None
        if request.spec_digest:
            from daedalus.application.replay import plan_selective_replay

            row = _store().get_spec(request.spec_digest)
            if row is None:
                raise HTTPException(404, "the revised spec is not registered")
            revised = SpecBundle.from_dict(json.loads(str(row["document"])))
            revised.validate()
            if revised.digest() != request.spec_digest or revised.goal.goal_id != bundle.goal.goal_id:
                raise HTTPException(409, "the revised spec does not match this task")
            if bundle.goal.risk_level.rank > revised.goal.risk_level.rank:
                raise HTTPException(409, "selective replay cannot lower the source run's risk")
            from daedalus.application.requirement_evidence import is_behavior

            if any(is_behavior(c) and c not in revised.goal.acceptance_criteria
                   for c in bundle.goal.acceptance_criteria):
                raise HTTPException(409, "selective replay cannot remove a frozen behavior check")
            if request.rollback_first:
                raise HTTPException(409, "a revised spec starts a new execution; do not roll back its source run")
            selection = plan_selective_replay(bundle, revised)
            bundle = revised
        replay_from = request.from_commit.strip() or str(run["base_commit"])
        if request.from_commit.strip():
            known = _known_commits(run_id)
            if replay_from not in known:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        f"{replay_from[:12]} is not a commit this run recorded. Replay needs a "
                        "base it can name: pass one of the run's step commits or its own base."
                    ),
                )
        if request.rollback_first:
            state.replay.rollback(
                run_id, reason=request.reason, to_commit=request.from_commit.strip()
            )

        worker, tier2 = state.build_worker(
            use_model=request.use_model, enable_review=False, repo_path=repo_path,
        )
        orchestrator = build_orchestrator(
            settings=state.settings,
            store=state.store,
            bundle=bundle,
            repo_path=repo_path,
            worker=worker,
            tier2=tier2,
            run_root=state.settings.workspace.worktrees_path / "replays",
            identity=state.identity,
            reuse_artifacts=True,
        )
        orchestrator.parent_execution_id = str(run["execution_id"])
        orchestrator.replay_from_commit = replay_from
        if selection is not None:
            orchestrator.replay_reusable_nodes = selection.reusable_nodes
            try:
                orchestrator.assert_spec_may_run()
            except SpecApprovalRequired as error:
                raise HTTPException(428, detail=str(error)) from error
        orchestrator.register_spec()
        orchestrator.create_run()
        receipt = state.dispatcher.submit(orchestrator.run_id, repo_path, orchestrator.run)
        return {
            **receipt.describe(),
            "replayed_execution_id": str(run["execution_id"]),
            "replay_from_commit": replay_from,
            **({"selective_replay": selection.describe(), "spec_digest": bundle.digest()}
               if selection is not None else {}),
        }

    def _known_commits(run_id: str) -> set[str]:
        """Every commit this run can legitimately replay from.

        The set is built from what the run recorded — its own base, each step's base, each
        artifact's parent, and the commit each step committed — so a typo cannot silently become
        a replay of something unrelated, and a caller cannot point a replay at an arbitrary commit
        of the repository.

        The committed commits come from the event log because that is the only place they exist:
        `artifacts` stores the tree a step was based on, not the one it produced. Leaving them out
        made the refusal below reject the single commit an operator is most likely to name.
        """
        run = _store().get_run(run_id)
        if run is None:
            return set()
        commits = {str(run["base_commit"])} if run["base_commit"] else set()
        commits.update(run_commits(_store(), run_id).values())
        for step in _store().list_steps(run_id):
            if step["base_commit"]:
                commits.add(str(step["base_commit"]))
        for step in _store().list_steps(run_id):
            for artifact in _store().artifacts_for_step(str(step["step_id"])):
                if artifact["parent_commit"]:
                    commits.add(str(artifact["parent_commit"]))
        return commits

    @app.post("/api/specs/{spec_digest}/approve")
    def approve_spec(spec_digest: str, request: SpecApprovalRequest) -> dict[str, Any]:
        rows = _store().connection.execute("SELECT spec_digest FROM specs").fetchall()
        digests = [str(row["spec_digest"]) for row in rows]
        matches = [d for d in digests if d == spec_digest or d.startswith(spec_digest)]
        if not matches:
            raise HTTPException(status_code=404, detail=f"no spec matches {spec_digest}")
        if len(matches) > 1:
            raise HTTPException(status_code=409, detail="ambiguous spec digest prefix")
        digest = matches[0]
        # One implementation, shared with the orchestrator. This endpoint used to write the
        # approval straight to the projection, so a signature supplied here was stored and
        # never checked — the one place where that is least acceptable.
        outcome = state.spec_approvals.record(
            spec_digest=digest,
            approved_by=request.approved_by,
            signature=request.signature,
        )
        return {
            "spec_digest": digest,
            "approved_by": outcome.owner_id,
            "verified": outcome.verified,
            "approval_scheme": outcome.scheme,
            "key_fingerprint": outcome.fingerprint,
            "statement": state.spec_approvals.approval_view(digest)["statement"],
        }

    @app.post("/api/recover")
    def recover(apply: bool = False) -> dict[str, Any]:
        if apply and state.dispatcher.active_runs():
            raise HTTPException(status_code=409, detail="正在执行任务，请在任务停止后修复工作区。")
        report = recover_workspace(
            store=_store(),
            apply=apply,
            worktrees_root=state.settings.workspace.worktrees_path,
        )
        return report.describe()

    @app.post("/api/backup")
    def backup(label: str = "") -> dict[str, Any]:
        try:
            result = create_backup(state.settings.workspace, label=label)
        except BackupError as error:
            raise HTTPException(status_code=409, detail=error.message) from error
        return result.describe()

    @app.post("/api/restore")
    def restore(request: RestoreRequest) -> dict[str, Any]:
        try:
            result = restore_backup(
                state.settings.workspace, source=request.source, force=request.force
            )
        except BackupError as error:
            raise HTTPException(status_code=409, detail=error.message) from error
        return result.describe()

    @app.post("/api/classify-change")
    def classify(
        previous_spec: str = Body(...), current_spec: str = Body(...)
    ) -> dict[str, Any]:
        """Spec §13.1 classification, exposed so an operator can predict a replay's scope."""
        before = _store().get_spec(previous_spec)
        after = _store().get_spec(current_spec)
        if before is None or after is None:
            raise HTTPException(status_code=404, detail="one of the specs is not registered")
        report = classify_spec_change(
            SpecBundle.from_dict(json.loads(str(before["document"]))),
            SpecBundle.from_dict(json.loads(str(after["document"]))),
        )
        return report.describe()

    # ---------------------------------------------------------------- console
    if templates is not None:
        from daedalus.service.console_routes import console_router

        app.include_router(console_router(state, templates))

    return app


def main() -> None:  # pragma: no cover - exercised through the console, not unit tests
    """Entry point for `daedalus serve`."""
    import argparse

    import uvicorn

    parser = argparse.ArgumentParser(prog="daedalus serve")
    parser.add_argument("--config", default="")
    parser.add_argument("--host", default="")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--log-level", default="info")
    args = parser.parse_args()

    try:
        settings = load_settings(
            args.config or None,
            host=args.host or None,
            port=args.port or None,
        )
    except ConfigError as error:
        raise SystemExit(f"configuration error: {error.message}") from error

    app = create_app(settings)
    print(
        f"Daedalus console on http://{settings.service.host}:{settings.service.port}\n"
        f"  workspace: {settings.workspace.root_path}\n"
        f"  database : {settings.workspace.database_path}"
    )
    uvicorn.run(app, host=settings.service.host, port=settings.service.port,
                log_level=args.log_level, proxy_headers=False)


if __name__ == "__main__":  # pragma: no cover
    main()
