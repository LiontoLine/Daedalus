# ruff: noqa: RUF001
"""Read-only run projections, live SSE event streaming, audit exports, and delivery validation."""

from __future__ import annotations

import csv
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field

from daedalus.application.approvals import execution_authorization_required
from daedalus.application.backup import list_backups
from daedalus.application.execution_log import execution_log_ref
from daedalus.application.inspection import safe_receipts
from daedalus.application.replay import run_repo_path
from daedalus.application.trunk_view import trunk_view
from daedalus.domain.spec import SpecBundle
from daedalus.infrastructure.knowledge import atomic_json
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.service.evidence_projection import (
    public_event_payload,
    public_goal_audit,
    public_trunk,
    public_validation_report,
    public_validation_view,
)
from daedalus.service.intake_routes import build_spec_cards


class ValidationAssessmentRequest(BaseModel):
    model_config = {"extra": "forbid"}
    criterion_id: str
    status: str
    evidence: str = Field(min_length=1, max_length=4000)


class ValidationAttestationRequest(BaseModel):
    model_config = {"extra": "forbid"}
    validator_id: str = Field(min_length=1)
    signature: str = Field(min_length=1)
    decision: str = "APPROVE"
    review_notes: str = Field(min_length=1, max_length=4000)
    natural_language_assessments: list[ValidationAssessmentRequest] = Field(default_factory=list)


def run_commits(store: EventStore, run_id: str) -> dict[str, str]:
    """Which commit each plan node committed, read from the authoritative event log."""
    run = store.get_run(run_id)
    if run is None or not run["execution_id"]:
        return {}
    commits: dict[str, str] = {}
    for event in store.events_for_execution(str(run["execution_id"])):
        if event.event_type != "StepCommitted":
            continue
        node_id = str(event.payload.get("node_id", "") or "")
        commit = str(event.payload.get("commit", "") or "")
        if node_id and commit:
            commits[node_id] = commit
    return commits


def run_read_router(state: Any) -> APIRouter:
    """Mount run read projections, SSE streaming, audit export, and delivery validation routes."""
    router = APIRouter()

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
            raise HTTPException(status_code=409, detail="this run records no registered spec")
        return SpecBundle.from_dict(json.loads(str(spec["document"])))

    def _validation_service():
        from daedalus.application.independent_validation import IndependentValidationService

        return IndependentValidationService(_store(), state.identity)

    def _hidden_runs_path() -> Path:
        return state.settings.workspace.root_path / ".hidden_runs.json"

    def _hidden_run_ids() -> set[str]:
        path = _hidden_runs_path()
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return set()
        if isinstance(raw, list):
            return {str(item) for item in raw if isinstance(item, str) and item}
        return set()

    def _hide_run_id(run_id: str) -> None:
        hidden = _hidden_run_ids()
        hidden.add(run_id)
        path = _hidden_runs_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_json(path, sorted(hidden))

    def _run_output_location(run_id: str) -> dict[str, str]:
        """Resolve the real on-disk output folder and primary artifact file for a run."""
        repo = run_repo_path(_store(), run_id)
        repo_dir = Path(repo) if repo else None
        steps = _store().list_steps(run_id)
        changed_files: list[str] = []
        worktree_dirs: list[Path] = []
        for step in reversed(steps):
            wt = str(step.get("worktree_path") or "").strip()
            if wt:
                p = Path(wt)
                if p.is_dir():
                    worktree_dirs.append(p)
            for art in reversed(_store().artifacts_for_step(str(step["step_id"]))):
                try:
                    files = json.loads(str(art.get("changed_files") or "[]"))
                except ValueError:
                    files = []
                if isinstance(files, list):
                    for item in files:
                        if isinstance(item, str) and item and item not in changed_files:
                            changed_files.append(item)

        if repo_dir is not None and repo_dir.is_dir():
            for rel in changed_files:
                candidate = (repo_dir / rel).resolve()
                try:
                    candidate.relative_to(repo_dir.resolve())
                except ValueError:
                    continue
                if candidate.exists():
                    return {
                        "folder": str(candidate.parent),
                        "file": str(candidate),
                        "repo_path": str(repo_dir),
                        "source": "repo",
                    }
        for wt_dir in worktree_dirs:
            for rel in changed_files:
                candidate = (wt_dir / rel).resolve()
                try:
                    candidate.relative_to(wt_dir.resolve())
                except ValueError:
                    continue
                if candidate.exists():
                    return {
                        "folder": str(candidate.parent),
                        "file": str(candidate),
                        "repo_path": repo,
                        "source": "worktree",
                    }
        if repo_dir is not None and repo_dir.is_dir():
            return {
                "folder": str(repo_dir),
                "file": "",
                "repo_path": str(repo_dir),
                "source": "repo",
            }
        if worktree_dirs:
            return {
                "folder": str(worktree_dirs[0]),
                "file": "",
                "repo_path": repo,
                "source": "worktree",
            }
        return {"folder": "", "file": "", "repo_path": repo, "source": ""}

    def _default_reveal_output(folder: str, file_path: str = "") -> None:
        if sys.platform == "darwin":
            if file_path and Path(file_path).exists():
                subprocess.Popen(["open", "-R", file_path])
            else:
                subprocess.Popen(["open", folder])
        elif os.name == "nt":
            os.startfile(folder)  # type: ignore[attr-defined]
        else:
            subprocess.Popen(["xdg-open", folder])

    if not hasattr(state, "reveal_output"):
        state.reveal_output = _default_reveal_output

    def _run_objective(run: dict[str, Any]) -> str:
        spec = _store().get_spec(str(run["spec_digest"]))
        if spec is None:
            return str(run["goal_id"])
        document = json.loads(str(spec["document"]))
        return str((document.get("spec_01_goal") or {}).get("objective") or run["goal_id"])

    def _step_counts(run_id: str) -> dict[str, int]:
        counts: dict[str, int] = {}
        for step in _store().list_steps(run_id):
            state_name = str(step["state"])
            counts[state_name] = counts.get(state_name, 0) + 1
        return dict(sorted(counts.items()))

    def _artifact_snapshot(row: dict[str, Any]) -> dict[str, Any]:
        try:
            document = json.loads(str(row["document"]))
        except ValueError:
            document = {}
        extra = document.get("extra", {}) if isinstance(document, dict) else {}
        return {
            "gated_tree": str(extra.get("gated_tree", "")),
            "diff_stat": str(extra.get("diff_stat", "")),
            "patch_bytes": len(str(extra.get("patch_preview", ""))),
            "patch_truncated": bool(extra.get("patch_truncated", False)),
            "inspection_receipts": safe_receipts(extra),
            "worker_summary": str(extra.get("worker_summary", "")),
            "node_id": str(extra.get("node_id", "")),
            "attempt": int(extra.get("attempt", 0) or 0),
        }

    def _isolation_for_run(run_id: str) -> dict[str, Any] | None:
        run = _store().get_run(run_id)
        if run is None:
            return None
        spec_events = _store().events_for_spec(str(run["goal_id"]))
        run_events = _store().events_for_execution(str(run["execution_id"]))
        for event in [*spec_events, *run_events]:
            if event.event_type == "RunStarted":
                recorded = event.payload.get("isolation")
                return dict(recorded) if isinstance(recorded, dict) else None
        return None

    def _public_gate_checks(evidence_json: Any) -> list[Any]:
        from daedalus.application.requirement_evidence import project_behavior_results

        checks = json.loads(str(evidence_json or "{}")).get("checks", [])
        for check in checks:
            project_behavior_results(check.get("evidence", {}))
        return checks

    def _step_view(step: dict[str, Any], commits: dict[str, str]) -> dict[str, Any]:
        step_id = str(step["step_id"])
        artifacts = [
            {
                "artifact_digest": str(row["artifact_digest"]),
                "status": str(row["status"]),
                "changed_files": json.loads(str(row["changed_files"] or "[]")),
                "model": str(row["model"]),
                "worker_id": str(row["worker_id"]),
                "parent_commit": str(row["parent_commit"] or ""),
                "patch_digest": str(row["patch_digest"] or ""),
                "code_base_digest": str(row["code_base_digest"] or ""),
                "toolchain_digest": str(row["toolchain_digest"] or ""),
                "dependency_digest": str(row["dependency_digest"] or ""),
                "input_artifact_digest": str(row["input_artifact_digest"] or ""),
                "execution_log_ref": str(row["execution_log_ref"] or ""),
                "snapshot": _artifact_snapshot(row),
                "sandbox_image": str(row["sandbox_image"] or ""),
                "created_at": str(row["created_at"]),
            }
            for row in _store().artifacts_for_step(step_id)
        ]
        result_commit = commits.get(str(step["node_id"]), "")
        return {
            **{
                k: step[k]
                for k in (
                    "step_id",
                    "node_id",
                    "state",
                    "attempt",
                    "max_attempts",
                    "timeout_sec",
                    "spec_digest",
                    "base_commit",
                    "last_failure",
                    "worktree_path",
                    "created_at",
                    "updated_at",
                    "granted_attempts",
                    "run_id",
                    "execution_id",
                )
            },
            "result_commit": result_commit,
            "execution_authorization_required": execution_authorization_required(_store(), step_id),
            "gates": [
                {
                    "tier": int(row["tier"]),
                    "decision": str(row["decision"]),
                    "confidence": row["confidence"],
                    "reasons": json.loads(str(row["reasons"] or "[]")),
                    "violations": json.loads(str(row["violations"] or "[]")),
                    "checks": (
                        _public_gate_checks(row["evidence"]) if int(row["tier"]) == 1 else []
                    ),
                }
                for row in _store().gate_results_for_step(step_id)
            ],
            "artifacts": artifacts,
            "approvals": _store().approvals_for_step(step_id),
        }

    def _audit_trail(run_id: str) -> list[dict[str, Any]]:
        """One flat, exportable row per fact: events, gates, approvals and commits."""
        run = _run_or_404(run_id)
        trail: list[dict[str, Any]] = []
        for event in _store().events_for_execution(str(run["execution_id"])):
            trail.append(
                {
                    "kind": "event",
                    "timestamp": event.timestamp,
                    "actor": event.actor,
                    "step_id": event.step_id,
                    "event_type": event.event_type,
                    "detail": json.dumps(
                        public_event_payload(event.event_type, dict(event.payload)),
                        sort_keys=True,
                    )[:2000],
                    "reference": event.event_id,
                }
            )
        for step in _store().list_steps(run_id):
            for gate in _store().gate_results_for_step(str(step["step_id"])):
                trail.append(
                    {
                        "kind": "gate",
                        "timestamp": str(gate["created_at"]),
                        "actor": "gatekeeper",
                        "step_id": str(step["node_id"]),
                        "event_type": f"tier{gate['tier']}:{gate['decision']}",
                        "detail": str(gate["reasons"])[:2000],
                        "reference": str(gate["gate_result_id"]),
                    }
                )
            for artifact in _store().artifacts_for_step(str(step["step_id"])):
                trail.append(
                    {
                        "kind": "artifact",
                        "timestamp": str(artifact["created_at"]),
                        "actor": str(artifact["worker_id"]),
                        "step_id": str(step["node_id"]),
                        "event_type": f"artifact:{artifact['status']}",
                        "detail": str(artifact["changed_files"])[:2000],
                        "reference": str(artifact["artifact_digest"]),
                    }
                )
        for approval in _store().approvals_for_run(run_id):
            trail.append(
                {
                    "kind": "approval",
                    "timestamp": str(approval["created_at"]),
                    "actor": str(approval["approved_by"]),
                    "step_id": str(approval["step_id"]),
                    "event_type": f"approval:{approval['decision']}",
                    "detail": str(approval["note"])[:2000],
                    "reference": str(approval["approval_id"]),
                }
            )
        trail.sort(key=lambda entry: entry["timestamp"])
        return trail

    @router.get("/api/runs")
    def list_runs(include_hidden: bool = False) -> dict[str, Any]:
        hidden = set() if include_hidden else _hidden_run_ids()
        runs = [r for r in _store().list_runs() if str(r["run_id"]) not in hidden]
        return {
            "runs": [
                {
                    **{
                        k: run[k]
                        for k in (
                            "run_id",
                            "goal_id",
                            "status",
                            "base_commit",
                            "branch",
                            "created_at",
                            "updated_at",
                        )
                    },
                    "spec_digest": str(run["spec_digest"])[:12],
                    "objective": _run_objective(run),
                    "repo_path": run_repo_path(_store(), str(run["run_id"])),
                    "active": state.dispatcher.is_active(str(run["run_id"])),
                    "steps": _step_counts(str(run["run_id"])),
                }
                for run in runs
            ]
        }

    @router.get("/api/runs/{run_id}")
    def get_run(run_id: str) -> dict[str, Any]:
        from daedalus.application.delivery_evidence import delivery_view

        run = _run_or_404(run_id)
        spec = _store().get_spec(str(run["spec_digest"]))
        commits = run_commits(_store(), run_id)
        output_location = _run_output_location(run_id)
        return {
            "run": {**run, "spec_digest": str(run["spec_digest"])},
            "repo_path": output_location["repo_path"],
            "output_location": output_location,
            "delivery": delivery_view(_store(), run),
            "spec": (
                {
                    "goal_id": str(spec["goal_id"]),
                    "risk_level": str(spec["risk_level"]),
                    "approved_at": spec["approved_at"],
                    "approved_by": spec["approved_by"],
                    "approval_verified": bool(int(spec.get("approval_verified") or 0)),
                    "approval_scheme": str(spec.get("approval_scheme") or ""),
                    "approval_role": str(spec.get("approval_role") or ""),
                    "approval_statement": state.spec_approvals.approval_view(
                        str(run["spec_digest"])
                    )["statement"],
                }
                if spec
                else None
            ),
            "steps": [_step_view(step, commits) for step in _store().list_steps(run_id)],
            "isolation": _isolation_for_run(run_id),
            "approvals": _store().approvals_for_run(run_id),
            "timeline": _store().timeline_for_run(run_id)[-200:],
            "active": state.dispatcher.is_active(run_id),
        }

    @router.get("/api/runs/{run_id}/trunk")
    def run_trunk(run_id: str) -> dict[str, Any]:
        """Recorded trunk evidence and isolated branch history, without running checks."""
        _run_or_404(run_id)
        return public_trunk(trunk_view(_store(), run_id))

    @router.get("/api/runs/{run_id}/plan")
    def plan_graph(run_id: str) -> dict[str, Any]:
        """The DAG with each node's live state, for the console's graph view."""
        from daedalus.application.requirement_evidence import public_criterion_preview

        bundle = _bundle_for(run_id)
        steps = {str(step["node_id"]): step for step in _store().list_steps(run_id)}
        trunk = public_trunk(trunk_view(_store(), run_id))
        expectations = {node["node_id"]: node for node in trunk["nodes"]}
        nodes = []
        for node in bundle.plan.nodes:
            step = steps.get(node.node_id)
            evidence = expectations.get(node.node_id, {})
            nodes.append(
                {
                    "node_id": node.node_id,
                    "objective": node.objective,
                    "intent": node.intent,
                    "deps": list(node.deps),
                    "expected_artifacts": list(node.expected_artifacts),
                    "acceptance_criteria": [
                        public_criterion_preview(criterion.to_dict())
                        for criterion in (
                            node.acceptance_criteria or bundle.goal.acceptance_criteria
                        )
                    ],
                    "retry_max_attempts": node.retry_policy.max_attempts,
                    "timeout_sec": node.timeout_sec,
                    "state": str(step["state"]) if step else "NOT_DECLARED",
                    "attempt": int(step["attempt"]) if step else 0,
                    "step_id": str(step["step_id"]) if step else "",
                    "expectation_status": evidence.get("status"),
                    "expectation_score": evidence.get("score"),
                    "expectations": evidence.get("expectations", []),
                    "expectation_commit": evidence.get("commit", ""),
                }
            )
        return {
            "goal_id": bundle.goal.goal_id,
            "objective": bundle.goal.objective,
            "risk_level": bundle.goal.risk_level.value,
            "topological_order": list(bundle.plan.topo_order()),
            "nodes": nodes,
            "trunk": trunk,
            "edges": [
                {"from": dep, "to": node.node_id}
                for node in bundle.plan.nodes
                for dep in node.deps
            ],
        }

    @router.get("/api/runs/{run_id}/route")
    def run_route(run_id: str) -> dict[str, Any]:
        """What the run actually did, attempt by attempt — the console's execution timeline."""
        from daedalus.application.route import build_route

        _run_or_404(run_id)
        return build_route(_store(), run_id).to_payload()

    @router.get("/api/runs/{run_id}/stream")
    def stream_run_events(
        run_id: str,
        request: Request,
        after_event_id: str = Query(default=""),
        poll_interval_ms: int = Query(default=150, ge=20, le=2000),
        max_wait_sec: float = Query(default=15.0, ge=0.1, le=300.0),
    ) -> StreamingResponse:
        """Server-Sent Events live stream of sanitized, egress-redacted run & step events."""
        from daedalus.infrastructure.redact import redact

        _run_or_404(run_id)
        terminal = {"COMPLETED", "PARTIAL_FAILURE", "FAILED", "CANCELLED", "AWAITING_APPROVAL"}
        cursor = (after_event_id or request.headers.get("last-event-id", "")).strip()
        private_keys = frozenset({"raw_prompt", "system_prompt", "raw_response"})

        def _sanitize_sse_payload(event_type: str, raw_payload: Any) -> Any:
            projected = public_event_payload(event_type, raw_payload)
            if isinstance(projected, dict):
                projected = {k: v for k, v in projected.items() if k not in private_keys}
            return redact(projected)

        def _collect_events() -> list[dict[str, Any]]:
            store = _store()
            steps = store.list_steps(run_id)
            aggregates = [
                f"run:{run_id}",
                f"goal:{run_id}",
                f"delivery:{run_id}",
                *(f"step:{row['step_id']}" for row in steps),
            ]
            items = []
            for agg in aggregates:
                for event in store.events_for(agg):
                    items.append(
                        {
                            "event_id": event.event_id,
                            "aggregate_id": event.aggregate_id,
                            "sequence": event.sequence,
                            "event_type": event.event_type,
                            "execution_id": event.execution_id,
                            "actor": event.actor,
                            "timestamp": event.timestamp,
                            "payload": _sanitize_sse_payload(event.event_type, event.payload),
                        }
                    )
            items.sort(key=lambda row: (row["timestamp"], row["aggregate_id"], row["sequence"]))
            return items

        def _generate():
            deadline = time.monotonic() + max_wait_sec
            seen: set[str] = set()
            skip_until = cursor
            found_cursor = not skip_until
            while True:
                events = _collect_events()
                for item in events:
                    eid = item["event_id"]
                    if not found_cursor:
                        if eid == skip_until:
                            found_cursor = True
                        seen.add(eid)
                        continue
                    if eid in seen:
                        continue
                    seen.add(eid)
                    yield (
                        f"id: {eid}\n"
                        f"event: {item['event_type']}\n"
                        f"data: {json.dumps(item, ensure_ascii=False)}\n\n"
                    )
                run_row = _store().get_run(run_id)
                status = str(run_row["status"]) if run_row else "UNKNOWN"
                if status in terminal or time.monotonic() >= deadline:
                    steps = _store().list_steps(run_id)
                    snapshot = {
                        "run_id": run_id,
                        "status": status,
                        "terminal": status in terminal,
                        "steps": [
                            {
                                "step_id": str(row["step_id"]),
                                "node_id": str(row["node_id"]),
                                "state": str(row["state"]),
                                "attempt": int(row["attempt"]),
                            }
                            for row in steps
                        ],
                    }
                    yield f"event: status\ndata: {json.dumps(snapshot, ensure_ascii=False)}\n\n"
                    break
                time.sleep(poll_interval_ms / 1000.0)

        return StreamingResponse(
            _generate(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @router.delete("/api/runs/{run_id}")
    def delete_run_conversation(run_id: str) -> dict[str, Any]:
        """Remove a finished task conversation from Chat history without deleting audit events."""
        _run_or_404(run_id)
        if state.dispatcher.is_active(run_id):
            raise HTTPException(status_code=409, detail="任务正在运行中，请等待结束后再删除对话")
        _hide_run_id(run_id)
        return {"deleted": True, "run_id": run_id, "audit_preserved": True}

    @router.post("/api/runs/{run_id}/open-output")
    def open_run_output(run_id: str) -> dict[str, Any]:
        """Open the local folder containing this run's output artifact in the OS file manager."""
        _run_or_404(run_id)
        loc = _run_output_location(run_id)
        folder = loc.get("folder", "")
        file_path = loc.get("file", "")
        if not folder or not Path(folder).is_dir():
            raise HTTPException(
                status_code=404,
                detail="找不到该任务对应的本地产出目录（仓库或工作区可能已移动或清理）",
            )
        try:
            state.reveal_output(folder, file_path)
        except OSError as error:
            raise HTTPException(
                status_code=500, detail=f"无法打开本地文件夹：{error}"
            ) from error
        return {
            "opened": True,
            "folder": folder,
            "file": file_path,
            "source": loc.get("source", ""),
        }

    @router.get("/api/runs/{run_id}/validations")
    def run_validations(run_id: str) -> dict[str, Any]:
        _run_or_404(run_id)
        return public_validation_view(_validation_service().view(run_id))

    @router.post("/api/runs/{run_id}/validations/evaluate")
    def evaluate_validation(run_id: str) -> dict[str, Any]:
        _run_or_404(run_id)
        return public_validation_report(_validation_service().evaluate(run_id))

    @router.post("/api/runs/{run_id}/validations/{validation_id}/attest")
    def attest_validation(
        run_id: str, validation_id: str, request: ValidationAttestationRequest
    ) -> dict[str, Any]:
        _run_or_404(run_id)
        return _validation_service().attest(
            run_id,
            validation_id,
            validator_id=request.validator_id,
            signature=request.signature,
            decision=request.decision,
            review_notes=request.review_notes,
            assessments=[row.model_dump() for row in request.natural_language_assessments],
        )

    @router.get("/api/runs/{run_id}/goal-audit")
    def run_goal_audit(run_id: str) -> dict[str, Any]:
        from daedalus.application.goal_audit import goal_audit_view

        _run_or_404(run_id)
        return public_goal_audit(goal_audit_view(_store(), run_id))

    @router.get("/api/runs/{run_id}/score")
    def run_score(run_id: str) -> dict[str, Any]:
        """The audit score: how much checkable evidence this run left behind."""
        from daedalus.application.scoring import score_run

        _run_or_404(run_id)
        return score_run(_store(), run_id).to_payload()

    @router.get("/api/runs/{run_id}/specs")
    def run_specs(run_id: str) -> dict[str, Any]:
        """The frozen contract as four specs with summaries and public previews."""
        from daedalus.application.requirement_evidence import project_behavior_previews

        run = _run_or_404(run_id)
        digest = str(run["spec_digest"])
        row = _store().get_spec(digest)
        if row is None:
            raise HTTPException(status_code=409, detail="this run records no registered spec")
        document = project_behavior_previews(json.loads(str(row["document"])))
        approval = state.spec_approvals.approval_view(digest)
        return {
            "spec_digest": digest,
            "risk_level": str(row["risk_level"]),
            "owner_id": str(row["owner_id"]),
            "spec_version": int(row["spec_version"]),
            "parent_spec_digest": str(row["parent_spec_digest"] or ""),
            "created_at": str(row["created_at"]),
            "approval": approval,
            "specs": build_spec_cards(document, approval),
        }

    @router.get("/api/runs/{run_id}/steps/{step_id}/log")
    def step_log(run_id: str, step_id: str) -> dict[str, Any]:
        """Resolve a step's `execution_log_ref` (Spec §14)."""
        from daedalus.application.execution_log import UnresolvableLogRef, resolve

        _run_or_404(run_id)
        resolved = _resolve_step_id(run_id, step_id)
        reference = execution_log_ref(run_id, resolved)
        try:
            entries = resolve(_store(), reference)
        except UnresolvableLogRef as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        return {"reference": reference, "step_id": resolved, "entries": entries}

    @router.get("/api/runs/{run_id}/steps/{step_id}/patch")
    def step_patch(run_id: str, step_id: str) -> dict[str, Any]:
        """The diff a step produced, so a reviewer can inspect the change directly."""
        _run_or_404(run_id)
        resolved = _resolve_step_id(run_id, step_id)
        artifacts = _store().artifacts_for_step(resolved)
        if not artifacts:
            raise HTTPException(status_code=404, detail="this step produced no artifact")
        latest = artifacts[-1]
        document = json.loads(str(latest["document"]))
        extra = document.get("extra", {}) if isinstance(document, dict) else {}
        return {
            "step_id": resolved,
            "artifact_digest": str(latest["artifact_digest"]),
            "status": str(latest["status"]),
            "changed_files": json.loads(str(latest["changed_files"] or "[]")),
            "diff_stat": extra.get("diff_stat", ""),
            "patch": extra.get("patch_preview", ""),
            "truncated": bool(extra.get("patch_truncated", False)),
        }

    @router.get("/api/specs/{spec_digest}")
    def spec_document(spec_digest: str) -> dict[str, Any]:
        """Public frozen contract summary and authoritative digest."""
        from daedalus.application.requirement_evidence import project_behavior_previews

        rows = _store().connection.execute("SELECT spec_digest FROM specs").fetchall()
        matches = [
            str(row["spec_digest"])
            for row in rows
            if str(row["spec_digest"]) == spec_digest
            or str(row["spec_digest"]).startswith(spec_digest)
        ]
        if not matches:
            raise HTTPException(status_code=404, detail=f"no spec matches {spec_digest}")
        if len(matches) > 1:
            raise HTTPException(status_code=409, detail="ambiguous spec digest prefix")
        row = _store().get_spec(matches[0])
        return {
            "spec_digest": matches[0],
            "risk_level": str(row["risk_level"]),
            "owner_id": str(row["owner_id"]),
            "approved_at": row["approved_at"],
            "approved_by": row["approved_by"],
            "document": project_behavior_previews(json.loads(str(row["document"]))),
            **state.spec_approvals.approval_view(matches[0]),
        }

    @router.get("/api/runs/{run_id}/export")
    def export_audit(run_id: str, fmt: str = "jsonl") -> Any:
        """Spec §25's audit export: the trail in a machine-readable form."""
        _run_or_404(run_id)
        trail = _audit_trail(run_id)
        if fmt == "csv":
            buffer = io.StringIO()
            writer = csv.writer(buffer)
            writer.writerow(
                ["kind", "timestamp", "actor", "step_id", "event_type", "detail", "reference"]
            )
            for entry in trail:
                writer.writerow(
                    [
                        entry["kind"],
                        entry["timestamp"],
                        entry["actor"],
                        entry["step_id"],
                        entry["event_type"],
                        entry["detail"],
                        entry["reference"],
                    ]
                )
            return Response(
                content=buffer.getvalue(),
                media_type="text/csv",
                headers={"Content-Disposition": f'attachment; filename="{run_id}-audit.csv"'},
            )
        body = "\n".join(json.dumps(entry, sort_keys=True) for entry in trail)
        return Response(
            content=body + "\n",
            media_type="application/x-ndjson",
            headers={"Content-Disposition": f'attachment; filename="{run_id}-audit.jsonl"'},
        )

    @router.get("/api/runs/{run_id}/timeline")
    def timeline(run_id: str, after: int = Query(default=0, ge=0)) -> dict[str, Any]:
        _run_or_404(run_id)
        rows = _store().timeline_for_run(run_id)
        return {"timeline": [row for row in rows if int(row["timeline_id"]) > after]}

    @router.get("/api/escalations")
    def escalations(run_id: str = "") -> dict[str, Any]:
        return {"escalations": state.approvals.pending_escalations(run_id)}

    @router.get("/api/specs")
    def specs() -> dict[str, Any]:
        rows = _store().connection.execute(
            """
            SELECT spec_digest, goal_id, spec_version, risk_level, owner_id, approved_at,
                   approved_by, created_at
            FROM specs ORDER BY created_at ASC
            """
        ).fetchall()
        return {"specs": [dict(row) for row in rows]}

    @router.get("/api/executions")
    def executions(run_id: str = "") -> dict[str, Any]:
        """Spec §19: one row per bounded execution, with its outcome."""
        rows = _store().list_executions(run_id)
        return {"executions": rows, "count": len(rows)}

    @router.get("/api/workers")
    def workers() -> dict[str, Any]:
        """Spec §19: who executed the work, and what they did."""
        rows = _store().workers_with_counts()
        return {"workers": rows, "count": len(rows)}

    @router.get("/api/owners")
    def owners() -> dict[str, Any]:
        """Spec §3.2: who may sign off, and whether verification is in force."""
        registry = state.identity
        return {
            **registry.describe(),
            "owners": [
                {
                    "owner_id": owner.owner_id,
                    "role": owner.role.value,
                    "display_name": owner.display_name,
                    "secret_env": owner.secret_env,
                    "key_fingerprint": owner.key_fingerprint,
                    "created_at": owner.created_at,
                    "revoked_at": owner.revoked_at,
                }
                for owner in registry.list(include_revoked=True)
            ],
        }

    @router.get("/api/metrics")
    def metrics() -> dict[str, Any]:
        return _store().metric_summary()

    @router.get("/api/runs/{run_id}/audit")
    def audit(run_id: str) -> dict[str, Any]:
        """The Spec §27 questions, answered from persisted evidence."""
        run = _run_or_404(run_id)
        spec = _store().get_spec(str(run["spec_digest"]))
        commits_by_node = run_commits(_store(), run_id)
        steps = []
        for step in _store().list_steps(run_id):
            view = _step_view(step, commits_by_node)
            steps.append(
                {
                    "node_id": view["node_id"],
                    "state": view["state"],
                    "attempt": view["attempt"],
                    "spec_digest": view["spec_digest"],
                    "gates": view["gates"],
                    "artifacts": view["artifacts"],
                    "approvals": view["approvals"],
                }
            )
        commit_events = [
            event.payload
            for event in _store().events_for_execution(str(run["execution_id"]))
            if event.event_type == "StepCommitted"
        ]
        from daedalus.application.goal_audit import goal_audit_view

        return {
            "run": {
                "run_id": run["run_id"],
                "goal_id": run["goal_id"],
                "status": run["status"],
                "base_commit": run["base_commit"],
                "branch": run["branch"],
                "correlation_id": run["correlation_id"],
                "created_at": run["created_at"],
            },
            "spec": (
                {
                    "digest": run["spec_digest"],
                    "risk_level": spec["risk_level"],
                    "owner_id": spec["owner_id"],
                    "approved_at": spec["approved_at"],
                    "approved_by": spec["approved_by"],
                    "signature": spec["signature"],
                }
                if spec
                else None
            ),
            "steps": steps,
            "goal_audit": public_goal_audit(goal_audit_view(_store(), run_id)),
            "independent_validation": public_validation_view(_validation_service().view(run_id)),
            "commits": commit_events,
            "approvals": _store().approvals_for_run(run_id),
        }

    @router.get("/api/backups")
    def backups() -> dict[str, Any]:
        return {"backups": list_backups(state.settings.workspace)}

    return router
