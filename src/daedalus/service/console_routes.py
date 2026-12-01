"""Server-rendered HTML console pages sharing the single workflow workbench template."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from daedalus import __version__
from daedalus.application.observability import log_context


def console_router(state: Any, templates: Any) -> APIRouter:
    """Mount all HTML console views while keeping legacy run deep links intact."""
    router = APIRouter()

    def _run_or_404(run_id: str) -> dict[str, Any]:
        run = state.store.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"unknown run {run_id}")
        return run

    def _render(request: Request, template: str, **context: Any) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            template,
            {
                "version": __version__,
                "workspace": str(state.settings.workspace.root_path),
                "settings": state.settings.describe(),
                "service_lifecycle": state.lifecycle.describe(state.dispatcher.busy_runs()),
                **context,
            },
        )

    # The console opens on the work, not on a dashboard. `/` is the intake: one sentence in,
    # a few clicked questions, a reviewed spec, a run. The run list moved to `/runs` because
    # a list of what already happened is not a place to start from.
    @router.get("/", response_class=HTMLResponse)
    def console_intake(request: Request) -> HTMLResponse:
        """提任务 — submit a task and answer the model's questions to derive a spec."""
        with log_context(component="console"):
            return _render(request, "workflow.html", page="intake")

    @router.get("/runs", response_class=HTMLResponse)
    def console_landing(request: Request) -> HTMLResponse:
        """The run list and the headline rates."""
        with log_context(component="console"):
            return _render(request, "board.html", page="board")

    @router.get("/planning", response_class=HTMLResponse)
    def console_planning(request: Request, run: str = "") -> HTMLResponse:
        if run:
            _run_or_404(run)
        return _render(request, "workflow.html", page="planning", run_id=run)

    @router.get("/planning/{run_id}", response_class=HTMLResponse)
    def console_planning_run(request: Request, run_id: str) -> HTMLResponse:
        _run_or_404(run_id)
        return _render(request, "workflow.html", page="planning", run_id=run_id)

    @router.get("/execution", response_class=HTMLResponse)
    def console_execution(request: Request, run: str = "") -> HTMLResponse:
        if run:
            _run_or_404(run)
        return _render(request, "workflow.html", page="execution", run_id=run)

    @router.get("/execution/{run_id}", response_class=HTMLResponse)
    def console_execution_run(request: Request, run_id: str) -> HTMLResponse:
        _run_or_404(run_id)
        return _render(request, "workflow.html", page="execution", run_id=run_id)

    @router.get("/audit", response_class=HTMLResponse)
    def console_audit_page(request: Request, run: str = "") -> HTMLResponse:
        if run:
            _run_or_404(run)
        return _render(request, "workflow.html", page="audit", run_id=run)

    @router.get("/audit/{run_id}", response_class=HTMLResponse)
    def console_audit_run(request: Request, run_id: str) -> HTMLResponse:
        _run_or_404(run_id)
        return _render(request, "workflow.html", page="audit", run_id=run_id)

    @router.get("/runs/{run_id}", response_class=HTMLResponse)
    def console_run(request: Request, run_id: str) -> HTMLResponse:
        """A run's own page moved into the execution module; keep the old URL working."""
        _run_or_404(run_id)
        return RedirectResponse(f"/execution/{run_id}", status_code=307)

    @router.get("/escalations", response_class=HTMLResponse)
    def console_escalations(request: Request) -> HTMLResponse:
        return _render(request, "escalations.html", page="escalations")

    @router.get("/operations", response_class=HTMLResponse)
    def console_operations(request: Request) -> HTMLResponse:
        return _render(request, "operations.html", page="operations")

    return router
