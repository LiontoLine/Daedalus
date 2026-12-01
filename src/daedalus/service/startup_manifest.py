"""Component-scoped startup source manifests and service router registration.

Core control-plane, requirement-evidence, and console files are always strictly
hashed at startup. Optional study/research components contribute their own file
manifests ONLY when explicitly registered; a missing file in any enabled
component fails startup closed rather than silently skipping hashes.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from daedalus.config import ConfigError

CORE_SOURCE_FILES: tuple[str, ...] = (
    "config.py",
    "cli.py",
    "domain/events.py",
    "model/base.py",
    "model/observed.py",
    "model/multi_provider.py",
    "infrastructure/vector_index.py",
    "infrastructure/keychain.py",
    "infrastructure/retrieval_tools.py",
    "infrastructure/behavior_runner.py",
    "application/agentic_rag.py",
    "application/hybrid_retrieval.py",
    "application/saved_models.py",
    "application/model_settings.py",
    "application/coding_worker.py",
    "application/planner.py",
    "application/worker_factory.py",
    "application/worker_checks.py",
    "application/gatekeeper/tier2.py",
    "application/gatekeeper/tier1.py",
    "application/gatekeeper/pipeline.py",
    "application/orchestrator.py",
    "application/intake.py",
    "application/approvals.py",
    "application/worktree_pool.py",
    "application/inspection.py",
    "application/route.py",
    "application/review_context.py",
    "application/goal_audit.py",
    "application/repair_evidence.py",
    "application/trunk_view.py",
    "application/branch_repair.py",
    "application/commit_recovery.py",
    "application/source_context.py",
    "application/upstream_contract.py",
    "application/native_verifier.py",
    "application/requirement_evidence.py",
    "service/app.py",
    "service/console_routes.py",
    "service/intake_routes.py",
    "service/model_routes.py",
    "service/run_read_routes.py",
    "service/access.py",
    "service/access_config.py",
    "service/autostart.py",
    "service/autostart_probe.py",
    "service/control.py",
    "service/terminal.py",
    "service/requirement_routes.py",
    "service/job_dispatch.py",
    "service/realwork_history_routes.py",
    "service/startup_manifest.py",
    "service/static/console.js",
    "service/static/access-handoff.js",
    "service/templates/workflow.html",
    "service/templates/base.html",
    "service/templates/_model_settings.html",
)

OPTIONAL_COMPONENT_FILES: dict[str, tuple[str, ...]] = {
    "benchmark": (
        "application/benchmark.py",
        "application/benchmark_cases.py",
        "service/benchmark_routes.py",
    ),
    "engineering": (
        "application/engineering_cases.py",
        "service/engineering_routes.py",
        "service/static/engineering.js",
        "service/static/engineering.css",
        "service/templates/_engineering_evaluation.html",
    ),
    "review": (
        "application/review_probes.py",
        "service/review_routes.py",
        "service/static/review-evaluation.js",
        "service/templates/_review_evaluation.html",
    ),
    "verification": (
        "application/verification_probes.py",
        "service/verification_routes.py",
    ),
    "realwork_research": (
        "application/realwork.py",
        "application/realwork_workers.py",
        "service/realwork_routes.py",
        "service/capability_budget.py",
        "service/replay_admission.py",
        "service/validation_admission.py",
    ),
}


def register_service_routers(app: Any, state: Any, settings: Any) -> tuple[str, ...]:
    """Mount core and enabled optional routers; return enabled optional component names."""
    from daedalus.service.benchmark_routes import benchmark_router
    from daedalus.service.engineering_routes import engineering_router
    from daedalus.service.intake_routes import intake_router
    from daedalus.service.knowledge_routes import knowledge_router
    from daedalus.service.model_routes import model_router
    from daedalus.service.realwork_history_routes import realwork_history_router
    from daedalus.service.requirement_routes import requirement_router
    from daedalus.service.review_routes import review_router
    from daedalus.service.run_read_routes import run_read_router
    from daedalus.service.verification_routes import verification_router

    app.include_router(run_read_router(state))
    app.include_router(model_router(state))
    app.include_router(intake_router(state))
    app.include_router(knowledge_router(state))
    app.include_router(requirement_router(state))

    enabled: list[str] = []
    app.include_router(benchmark_router(state))
    enabled.append("benchmark")
    app.include_router(engineering_router(state))
    enabled.append("engineering")
    app.include_router(review_router(state))
    enabled.append("review")
    app.include_router(verification_router(state))
    enabled.append("verification")

    if settings.service.enable_realwork_research:
        try:
            from daedalus.service.realwork_routes import realwork_router
        except ImportError as error:
            raise ConfigError(
                "service.enable_realwork_research is enabled, but the optional realwork "
                "research component is not installed"
            ) from error
        app.include_router(realwork_router(state))
        enabled.append("realwork_research")
    else:
        # Historical study receipts remain readable without importing or mounting the
        # private-data realwork research executor.
        app.include_router(realwork_history_router(state))

    return tuple(enabled)


def collect_startup_source_sha256(
    package_root: Path,
    enabled_components: tuple[str, ...],
) -> dict[str, str]:
    """Strictly hash all declared core files plus every enabled optional component."""
    names: list[str] = list(CORE_SOURCE_FILES)
    for component in enabled_components:
        if component not in OPTIONAL_COMPONENT_FILES:
            raise KeyError(f"unknown startup manifest component: {component!r}")
        names.extend(OPTIONAL_COMPONENT_FILES[component])
    return {
        name: hashlib.sha256((package_root / name).read_bytes()).hexdigest()
        for name in names
    }
