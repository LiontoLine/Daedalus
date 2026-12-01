"""Read-only access to historical realwork study receipts and exported artifacts.

This module intentionally has zero dependency on the optional realwork research
executor (`daedalus.application.realwork`) and never constructs model clients.
"""

from __future__ import annotations

import io
import json
import re
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, JSONResponse, Response

from daedalus.infrastructure.git_sandbox import _git
from daedalus.infrastructure.redact import redact_text

_PROJECT_ROOT = Path(__file__).resolve().parents[3]
_DEFAULT_DATA_DIR = _PROJECT_ROOT / "external_data/realwork_20261027"
_DEFAULT_CATALOG_PATH = _PROJECT_ROOT / "docs/realwork_validation_2026-10-27/qualified-cases.json"


def _default_catalog() -> list[dict[str, Any]]:
    if _DEFAULT_CATALOG_PATH.is_file():
        return json.loads(_DEFAULT_CATALOG_PATH.read_text())
    return []


def realwork_job_directory(root: Path, job_id: str) -> Path:
    if not re.fullmatch(r"realwork_[A-Za-z0-9_]+", job_id):
        raise HTTPException(404, "evaluation not found")
    return root / job_id


def read_realwork_receipt(root: Path, session_id: str, job_id: str) -> dict[str, Any]:
    target = realwork_job_directory(root, job_id)
    if not (target / "job.json").exists():
        raise HTTPException(404, "evaluation not found")
    row = json.loads((target / "job.json").read_text())
    if row["status"] in {"QUEUED", "RUNNING"} and row["session_id"] != session_id:
        row.update(status="INTERRUPTED", automatic_resume=False)
    for name in ("progress", "report", "series-usage"):
        path = target / "results" / (name + ".json")
        if path.exists():
            row[name] = json.loads(path.read_text())
    return row


def realwork_history_router(
    state: Any,
    *,
    catalog_provider: Callable[[], list[dict[str, Any]]] | None = None,
    data_provider: Callable[[], Path] | None = None,
) -> APIRouter:
    router = APIRouter()
    root = state.settings.workspace.root_path / "realwork-evaluations"
    load_catalog = catalog_provider or _default_catalog
    resolve_data = data_provider or (lambda: _DEFAULT_DATA_DIR)

    def directory(job_id: str) -> Path:
        return realwork_job_directory(root, job_id)

    def receipt(job_id: str) -> dict[str, Any]:
        return read_realwork_receipt(root, state.lifecycle.session_id, job_id)

    @router.get("/api/realwork-evaluations")
    def list_jobs():
        return {
            "cases": [{"case": r["case"], "targets": r["targets"]} for r in load_catalog()],
            "jobs": [json.loads(p.read_text()) for p in sorted(root.glob("realwork_*/job.json"))],
            "scope": (
                "native-host upstream issue adaptation; oracle-localized; "
                "no official SWE-bench score"
            ),
        }

    @router.get("/api/realwork-evaluations/{job_id}")
    def view(job_id: str):
        return receipt(job_id)

    @router.get("/api/realwork-evaluations/{job_id}/artifacts/{name}")
    def artifact(
        job_id: str,
        name: Literal[
            "report.json",
            "report.html",
            "trials.csv",
            "protocol.json",
            "series-usage.json",
            "evidence.zip",
            "provider-metrics.json",
        ],
    ):
        if name == "provider-metrics.json":
            row = receipt(job_id)
            if (
                row["status"] in {"QUEUED", "RUNNING"}
                or not row.get("started_at")
                or not row.get("finished_at")
            ):
                raise HTTPException(409, "provider export requires a stopped study interval")
            records = state.store.connection.execute(
                "SELECT name,value,unit,labels,recorded_at FROM metrics "
                "WHERE name LIKE 'provider_%' AND recorded_at>=? AND recorded_at<=? "
                "ORDER BY recorded_at,metric_id",
                (row["started_at"], row["finished_at"]),
            ).fetchall()
            output = []
            for record in records:
                labels = json.loads(record["labels"])
                output.append(
                    {
                        "name": record["name"],
                        "value": record["value"],
                        "unit": record["unit"],
                        "recorded_at": record["recorded_at"],
                        "labels": {
                            k: labels[k]
                            for k in [
                                "role",
                                "request_id",
                                "ok",
                                "error_code",
                                "inference_profile",
                                "http_status",
                            ]
                            if k in labels
                        },
                    }
                )
            return JSONResponse(output)
        if name == "evidence.zip":
            target = directory(job_id) / "results"
            row = receipt(job_id)
            if row["status"] in {"QUEUED", "RUNNING"}:
                raise HTTPException(409, "evidence export requires a stopped study")
            report = row.get("report", {})
            data_dir = resolve_data()
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
                for filename in [
                    "report.json",
                    "protocol.json",
                    "series-usage.json",
                    "progress.json",
                    "worker-control.py",
                ]:
                    path = target / filename
                    if path.is_file():
                        archive.writestr(filename, path.read_bytes())
                for path in (target / "model-calls").glob("call-*.json"):
                    archive.writestr("model-calls/" + path.name, path.read_bytes())
                for path in (target / "monetary-admissions").glob("request-*.json"):
                    archive.writestr("monetary-admissions/" + path.name, path.read_bytes())
                exported_tasks = set()
                for trial in report.get("trials", []):
                    relative = trial.get("artifact_root", "")
                    if not re.fullmatch(r"trial-01-[A-Za-z0-9_-]+", relative):
                        continue
                    folder = target / relative
                    if not folder.resolve().is_relative_to(target.resolve()):
                        continue
                    for filename in [
                        "result.json",
                        "single-loop.json",
                        "daedalus-events.json",
                        "error.json",
                    ]:
                        path = folder / filename
                        if path.is_file():
                            archive.writestr(relative + "/" + filename, path.read_bytes())
                    commit = trial.get("candidate_commit", "")
                    if re.fullmatch(r"[0-9a-f]{40,64}", commit) and (folder / "repo/.git").exists():
                        repo = folder / "repo"
                        base = _git(
                            repo, ["rev-list", "--max-parents=0", "HEAD"], check=True
                        ).stdout.strip()
                        patch = _git(repo, ["diff", base, commit, "--"], check=True).stdout
                        archive.writestr(relative + "/candidate.patch", redact_text(patch))
                    case = trial["case"]
                    if case not in exported_tasks and re.fullmatch(r"[A-Za-z0-9_-]+", case):
                        task = data_dir / "tasks" / case / "task.json"
                        if task.is_file():
                            archive.writestr("tasks/" + case + ".json", task.read_bytes())
                        upstream = data_dir / "tasks" / case / "upstream"
                        for license_path in upstream.glob("*/LICENSE*"):
                            if license_path.is_file():
                                archive.writestr(
                                    "licenses/" + case + "/" + license_path.name,
                                    license_path.read_bytes(),
                                )
                        exported_tasks.add(case)
            return Response(
                stream.getvalue(),
                media_type="application/zip",
                headers={"Content-Disposition": "attachment; filename=evidence.zip"},
            )
        path = directory(job_id) / "results" / name
        if not path.is_file():
            raise HTTPException(404, "artifact not ready")
        return FileResponse(path, filename=name)

    return router
