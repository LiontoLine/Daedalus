"""Shared mechanical job-receipt dispatch helper for bounded background study routes.

This module intentionally handles ONLY durable receipt persistence and admission-failure
recording (`QUEUED` -> `dispatcher.submit` -> `ADMISSION_FAILED` on `DaedalusError`).
Each study router retains its own explicit paid-call confirmation, sealing rules,
and budget enforcement.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from daedalus.domain.ids import utc_now
from daedalus.errors import DaedalusError
from daedalus.infrastructure.knowledge import atomic_json


def submit_job_receipt(
    dispatcher: Any,
    job_id: str,
    target: Path,
    row: dict[str, Any],
    execute: Callable[[], Any],
) -> dict[str, Any]:
    """Persist a queued job receipt, submit it, and record admission failure durably."""
    atomic_json(target / "job.json", row)
    response = dict(row)
    try:
        dispatcher.submit(job_id, str(target), execute)
    except DaedalusError:
        row.update(status="ADMISSION_FAILED", finished_at=utc_now())
        atomic_json(target / "job.json", row)
        raise
    return response
