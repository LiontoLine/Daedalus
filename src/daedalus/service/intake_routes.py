# ruff: noqa: RUF001
"""Task intake routes (提任务): question flow, spec derivation, and freeze into runs."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from daedalus.domain.intake import (
    IntakeAnswerRejected,
    IntakeModelUnavailable,
    IntakeQuestionsRejected,
)
from daedalus.errors import (
    DaedalusError,
    ModelError,
    SpecApprovalRequired,
    SpecError,
    SpecValidationError,
)
from daedalus.model.base import TokenBudget
from daedalus.service.dispatcher import build_orchestrator


class IntakeStartRequest(BaseModel):
    """The task, in the operator's own words, plus which repository it applies to."""

    repo_path: str = Field(min_length=1)
    objective: str = Field(min_length=1)
    goal_id: str = ""


class IntakeAnswerRequest(BaseModel):
    """One click. A question is answered by an option id, a written answer, or skipped."""

    question_id: str = Field(min_length=1)
    option_id: str = ""
    free_text: str = ""
    skip: bool = False


class IntakeDeriveRequest(BaseModel):
    requirement_check_id: str = Field(default="", max_length=128)
    require_behavior_paths: bool = False


class IntakeFreezeRequest(BaseModel):
    """Freeze the derived spec into a run. §3.2 signatures apply exactly as they do elsewhere."""

    approved_by: str = ""
    spec_signature: str = ""
    use_model: bool = False
    enable_review: bool = False
    spec_digest: str = ""
    require_behavior_paths: bool = False


def build_spec_cards(document: dict[str, Any], approval: dict[str, Any]) -> list[dict[str, Any]]:
    """One card per spec: the summary that shows collapsed, and the document to expand."""
    goal = document.get("spec_01_goal") or {}
    plan = document.get("spec_02_plan") or {}
    boundary = document.get("spec_03_boundary") or {}
    meta = document.get("meta_spec") or {}
    nodes = plan.get("nodes") or []
    criteria = goal.get("acceptance_criteria") or []
    return [
        {
            "key": "spec_01",
            "title": "SPEC-01 · 目标契约",
            "subtitle": "这次要达成什么，以及凭什么判定达成",
            "summary": [
                ["Goal id", str(goal.get("goal_id", ""))],
                ["目标", str(goal.get("objective", ""))],
                ["风险等级", str(goal.get("risk_level", ""))],
                ["验收判据", f"{len(criteria)} 条"],
                ["不变量", f"{len(goal.get('invariants') or [])} 条"],
            ],
            "document": goal,
        },
        {
            "key": "spec_02",
            "title": "SPEC-02 · 执行计划",
            "subtitle": "分成几个节点、谁依赖谁、各自期望产出什么",
            "summary": [
                ["Plan id", str(plan.get("plan_id", ""))],
                ["节点数", str(len(nodes))],
                ["节点", " → ".join(str(node.get("node_id", "")) for node in nodes)],
                [
                    "最大尝试上限",
                    str(
                        max(
                            (
                                int((node.get("retry_policy") or {}).get("max_attempts", 0) or 0)
                                for node in nodes
                            ),
                            default=0,
                        )
                    ),
                ],
            ],
            "document": plan,
        },
        {
            "key": "spec_03",
            "title": "SPEC-03 · 安全与资源边界",
            "subtitle": "允许改哪里、能不能联网、能用多少资源",
            "summary": [
                ["可写路径", f"{len(boundary.get('fs_whitelist') or [])} 条"],
                ["网络策略", str(boundary.get("network_policy", ""))],
                ["隔离级别", str(boundary.get("isolation", "auto"))],
                [
                    "CPU / 内存",
                    f"{boundary.get('cpu_limit', '—')} / {boundary.get('memory_mb', '—')} MB",
                ],
            ],
            "document": boundary,
        },
        {
            "key": "meta_spec",
            "title": "Meta-Spec · 系统不可越权边界",
            "subtitle": "哪些文件 Agent 永远不得修改，哪些动作必须人工批准",
            "summary": [
                ["受保护路径", f"{len(meta.get('protected_paths') or [])} 条"],
                ["必须人工批准", ", ".join(meta.get("human_approval_required") or []) or "—"],
                ["自演进等级", str(meta.get("self_evolution_level", 0))],
                ["签批", str(approval.get("statement", ""))],
            ],
            "document": meta,
        },
    ]


def require_behavior_paths(qualification: Any) -> None:
    from daedalus.application.requirement_evidence import require_path_qualification

    try:
        require_path_qualification(qualification[0] if qualification else None)
    except ValueError as error:
        raise HTTPException(409, str(error)) from None


def intake_router(state: Any) -> APIRouter:
    """Intake front-door routes that converge onto the exact same run creation invariants."""
    router = APIRouter()

    def _intake_or_404(intake_id: str):
        try:
            return state.intake.load(intake_id)
        except DaedalusError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error

    def _prepare_reviewed_intake(session, request: IntakeFreezeRequest, bundle, *, base_ref="HEAD"):
        budget = TokenBudget(max_tokens_per_run=state.settings.quota.max_tokens_per_run)
        worker, tier2 = state.build_worker(
            use_model=request.use_model,
            enable_review=request.enable_review,
            budget=budget,
            repo_path=session.repo_path,
        )
        orchestrator = build_orchestrator(
            settings=state.settings,
            store=state.store,
            bundle=bundle,
            repo_path=session.repo_path,
            worker=worker,
            tier2=tier2,
            identity=state.identity,
        )
        orchestrator.register_spec()
        if request.approved_by or request.spec_signature:
            orchestrator.approve_spec(
                approved_by=request.approved_by, signature=request.spec_signature
            )
        try:
            orchestrator.assert_spec_may_run()
        except SpecApprovalRequired as error:
            raise HTTPException(status_code=428, detail=str(error)) from error

        # The receipt must already be readable when the browser follows its run id.
        orchestrator.create_run(base_ref=base_ref)
        return orchestrator

    def _dispatch_reviewed_intake(session, bundle, orchestrator) -> dict[str, Any]:
        receipt = state.dispatcher.submit(orchestrator.run_id, session.repo_path, orchestrator.run)
        state.intake.mark_frozen(
            session.intake_id, run_id=orchestrator.run_id, spec_digest=bundle.digest()
        )
        return {
            **receipt.describe(),
            "intake_id": session.intake_id,
            "run_id": orchestrator.run_id,
            "spec_digest": bundle.digest(),
        }

    def _submit_reviewed_intake(session, request: IntakeFreezeRequest, bundle) -> dict[str, Any]:
        return _dispatch_reviewed_intake(
            session, bundle, _prepare_reviewed_intake(session, request, bundle)
        )

    @router.get("/api/repos")
    def list_repos() -> dict[str, Any]:
        """Repositories the intake can offer, each with where it came from."""
        return {
            "repos": state.intake.known_repos(),
            "roots": [state.settings.workspace.repos_root]
            if state.settings.workspace.repos_root
            else [],
        }

    @router.post("/api/intakes", status_code=201)
    def start_intake(request: IntakeStartRequest) -> dict[str, Any]:
        """Ask the model what it needs to know. A model failure is a 503, never a silent plan."""
        try:
            outcome = state.intake.start(
                request.repo_path, request.objective, goal_id=request.goal_id
            )
        except IntakeModelUnavailable as error:
            raise HTTPException(status_code=503, detail=str(error)) from error
        except IntakeQuestionsRejected as error:
            raise HTTPException(
                status_code=422,
                detail={"message": str(error), "rejections": list(error.rejections)},
            ) from error
        except DaedalusError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        return {
            "intake": outcome.session.to_payload(),
            "facts": outcome.facts.to_payload(),
        }

    @router.get("/api/intakes")
    def list_intakes(limit: int = 20) -> dict[str, Any]:
        return {"intakes": [item.to_payload() for item in state.intake.recent(limit)]}

    @router.get("/api/intakes/{intake_id}")
    def get_intake(intake_id: str) -> dict[str, Any]:
        session = _intake_or_404(intake_id)
        return {"intake": session.to_payload()}

    @router.post("/api/intakes/{intake_id}/answers")
    def answer_intake(intake_id: str, request: IntakeAnswerRequest) -> dict[str, Any]:
        try:
            session = state.intake.answer(
                intake_id,
                request.question_id,
                option_id=request.option_id,
                free_text=request.free_text,
                skip=request.skip,
            )
        except IntakeAnswerRejected as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        except DaedalusError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        return {"intake": session.to_payload()}

    @router.post("/api/intakes/{intake_id}/spec")
    def derive_intake_spec(
        intake_id: str, request: IntakeDeriveRequest | None = None
    ) -> dict[str, Any]:
        """Derive the spec from the answers. This does not start anything."""
        session = _intake_or_404(intake_id)
        qualification = None
        if request and request.requirement_check_id:
            from daedalus.service.requirement_routes import load_ready

            plan_request = state.intake.request_for(session)
            qualification = load_ready(
                state,
                request.requirement_check_id,
                Path(session.repo_path),
                plan_request.objective,
                plan_request.target_paths,
            )
        if request and request.require_behavior_paths:
            require_behavior_paths(qualification)
        try:
            session, bundle, adjustments = state.intake.derive(
                session.intake_id, qualification=qualification
            )
        except IntakeModelUnavailable as error:
            raise HTTPException(status_code=503, detail=str(error)) from error
        except ModelError as error:
            raise HTTPException(status_code=503, detail=str(error)) from error
        except (SpecError, SpecValidationError) as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        except (ValueError, TypeError, KeyError, SyntaxError):
            raise HTTPException(
                409, "the plan does not match the qualified requirement"
            ) from None
        if qualification is None:
            document = bundle.to_dict()
        else:
            from daedalus.application.requirement_evidence import preview_qualified_bundle

            document = preview_qualified_bundle(bundle)
        return {
            "intake": session.to_payload(with_document=document),
            "document": document,
            "spec_digest": bundle.digest(),
            "adjustments": list(adjustments),
            "requirement_check_id": request.requirement_check_id if qualification else "",
            "specs": build_spec_cards(document, {}),
        }

    @router.post("/api/intakes/{intake_id}/freeze", status_code=202)
    def freeze_intake(intake_id: str, request: IntakeFreezeRequest) -> dict[str, Any]:
        """Turn the reviewed spec into a run through the same FSM invariants as POST /api/runs."""
        session = _intake_or_404(intake_id)
        if not session.spec_digest:
            raise HTTPException(
                status_code=409,
                detail="这次提任务还没有得出 spec；先调用 /spec 生成并复核它",
            )
        try:
            bundle = state.intake.reviewed_bundle(session.intake_id, request.spec_digest)
        except IntakeModelUnavailable as error:
            raise HTTPException(status_code=503, detail=str(error)) from error
        except ModelError as error:
            raise HTTPException(status_code=503, detail=str(error)) from error
        except (SpecError, SpecValidationError) as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        except DaedalusError as error:
            raise HTTPException(status_code=409, detail=error.message) from None

        from daedalus.application.requirement_evidence import bound_qualification
        from daedalus.infrastructure.repository_lock import repository_lock
        from daedalus.service.requirement_routes import load_ready

        try:
            proof = bound_qualification(bundle)
        except (ValueError, KeyError, TypeError, SyntaxError):
            raise HTTPException(409, "the reviewed requirement proof is invalid") from None
        if proof is None:
            if request.require_behavior_paths:
                require_behavior_paths(None)
            return _submit_reviewed_intake(session, request, bundle)
        repo = Path(session.repo_path)
        with repository_lock(repo):
            qualification = load_ready(
                state,
                proof["check_id"],
                repo,
                bundle.goal.objective,
                bundle.boundary.fs_whitelist,
            )
            _, ready = qualification
            if request.require_behavior_paths:
                require_behavior_paths(qualification)
            if ready != proof:
                raise HTTPException(409, "the reviewed requirement proof has changed")
            orchestrator = _prepare_reviewed_intake(
                session, request, bundle, base_ref=proof["base_commit"]
            )
        return _dispatch_reviewed_intake(session, bundle, orchestrator)

    @router.post("/api/intakes/{intake_id}/abandon")
    def abandon_intake(intake_id: str) -> dict[str, Any]:
        session = _intake_or_404(intake_id)
        return {"intake": state.intake.abandon(session.intake_id).to_payload()}

    return router
