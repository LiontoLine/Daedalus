"""Deterministic complexity- and step-aware budget policy and progress-gated retry rules.

Pure control-plane policy: zero model calls, strictly clamped by operator ceilings
(ResourceBounds / Quota). Models may never raise their own budget tier or unlock retries
without verifiable machine-checked progress.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from daedalus.domain.spec import RiskLevel

#: Minimum viable attempt cap so a tightened retry never collapses below one bounded turn.
MIN_ATTEMPT_TOKENS = 4096

#: Error codes that indicate zero substantive progress on a retry turn and must not burn
#: another full attempt under progress-gated retry policy.
NO_PROGRESS_RETRY_ERRORS = frozenset(
    {
        "invalid_edit_plan",
        "worker_no_change",
        "repeated_rejected_candidate",
        "worker_no_progress",
    }
)


@dataclass(frozen=True, slots=True)
class ComplexityBudget:
    """Auditable, deterministic budget allocation derived solely from static task signals."""

    tier: str
    step_tokens: int
    run_tokens: int
    max_attempts: int
    attempt_caps: tuple[int, ...]
    phase_caps: dict[str, int]
    progress_gated_retry: bool
    signals: dict[str, Any]

    def cap_for_attempt(self, attempt: int) -> int:
        """Return the decaying token cap for 1-based `attempt`, always <= step_tokens."""
        idx = max(0, min(attempt - 1, len(self.attempt_caps) - 1))
        return min(self.step_tokens, self.attempt_caps[idx])

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": 1,
            "tier": self.tier,
            "step_tokens": self.step_tokens,
            "run_tokens": self.run_tokens,
            "max_attempts": self.max_attempts,
            "attempt_caps": list(self.attempt_caps),
            "phase_caps": dict(self.phase_caps),
            "progress_gated_retry": self.progress_gated_retry,
            "signals": dict(self.signals),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ComplexityBudget":
        caps = tuple(int(v) for v in data["attempt_caps"])
        if not caps or any(v <= 0 for v in caps):
            raise ValueError("attempt_caps must contain positive integers")
        phase = {str(k): int(v) for k, v in dict(data["phase_caps"]).items()}
        return cls(
            tier=str(data["tier"]),
            step_tokens=int(data["step_tokens"]),
            run_tokens=int(data["run_tokens"]),
            max_attempts=int(data["max_attempts"]),
            attempt_caps=caps,
            phase_caps=phase,
            progress_gated_retry=bool(data.get("progress_gated_retry", True)),
            signals=dict(data.get("signals", {})),
        )


def _safe_target_bytes(target_paths: Sequence[str], repo_path: str | Path | None) -> int:
    """Sum regular-file byte sizes strictly inside `repo_path`; ignore missing or escaping paths."""
    if not repo_path:
        return 0
    root = Path(repo_path).resolve()
    total = 0
    for rel in target_paths:
        if not isinstance(rel, str) or not rel or rel.startswith("/") or ".." in Path(rel).parts:
            continue
        candidate = root / rel
        try:
            if candidate.is_symlink():
                continue
            resolved = candidate.resolve()
            if resolved.is_relative_to(root) and resolved.is_file():
                total += resolved.stat().st_size
        except OSError:
            continue
    return total


def estimate_complexity_budget(
    *,
    target_paths: Sequence[str],
    repo_path: str | Path | None = None,
    criteria_count: int = 1,
    step_count: int = 1,
    risk_level: RiskLevel = RiskLevel.NORMAL,
    max_tokens_per_step_ceiling: int = 100_000,
    max_tokens_per_run_ceiling: int = 200_000,
    review_headroom_tokens: int = 2048,
    progress_gated_retry: bool = True,
) -> ComplexityBudget:
    """Deterministically size step/run token caps, phase buckets, and retry decay from static inputs.

    Never reads secrets, never calls a model, and strictly clamps every number to operator ceilings.
    """
    steps = max(1, int(step_count))
    criteria = max(1, int(criteria_count))
    file_count = len(tuple(dict.fromkeys(p for p in target_paths if isinstance(p, str) and p)))
    source_bytes = _safe_target_bytes(target_paths, repo_path)
    step_ceiling = max(MIN_ATTEMPT_TOKENS, int(max_tokens_per_step_ceiling))
    run_ceiling = max(step_ceiling, int(max_tokens_per_run_ceiling))
    headroom = max(0, int(review_headroom_tokens))

    if (
        steps >= 2
        or file_count >= 4
        or risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL}
        or source_bytes >= 80_000
    ):
        tier = "L"
        raw_step = 40_000 if risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL} else 36_000
        audit_reserve = 8_000 * min(steps, 3)
        raw_run = raw_step * steps + audit_reserve
        max_attempts = 3
    elif file_count >= 2 or source_bytes >= 15_000 or criteria >= 3:
        tier = "M"
        raw_step = 30_000
        raw_run = 48_000
        max_attempts = 2
    else:
        tier = "S"
        raw_step = 16_000
        raw_run = 24_000
        max_attempts = 2

    run_tokens = min(run_ceiling, max(MIN_ATTEMPT_TOKENS, raw_run))
    step_tokens = min(step_ceiling, run_tokens, max(MIN_ATTEMPT_TOKENS, raw_step))

    # Decaying per-attempt caps: Attempt 1 gets 100%, Attempt 2 gets 60%, Attempt 3 gets 40%,
    # while guaranteeing a retry attempt still fits review_headroom_tokens + one inspect+edit turn
    # when headroom exceeds the default 2048 reserve.
    decay_ratios = (1.0, 0.60, 0.40)
    retry_floor = (
        min(step_tokens, headroom + 16_000)
        if headroom > 2048 and step_tokens > 16_000
        else MIN_ATTEMPT_TOKENS
    )
    attempt_caps = tuple(
        min(
            step_tokens,
            max(
                MIN_ATTEMPT_TOKENS if idx == 0 else retry_floor,
                int(round(step_tokens * ratio)),
            ),
        )
        for idx, ratio in enumerate(decay_ratios[:max_attempts])
    )

    # Single-step phase sub-buckets summing strictly to step_tokens.
    initial_retrieval = min(step_tokens // 4, max(0, int(step_tokens * 0.15)))
    primary_coding = max(MIN_ATTEMPT_TOKENS, int(step_tokens * 0.55))
    primary_coding = min(primary_coding, step_tokens - initial_retrieval)
    evidence_repair = max(0, step_tokens - initial_retrieval - primary_coding)
    phase_caps = {
        "initial_retrieval": initial_retrieval,
        "primary_coding": primary_coding,
        "evidence_repair": evidence_repair,
    }

    return ComplexityBudget(
        tier=tier,
        step_tokens=step_tokens,
        run_tokens=run_tokens,
        max_attempts=max_attempts,
        attempt_caps=attempt_caps,
        phase_caps=phase_caps,
        progress_gated_retry=bool(progress_gated_retry),
        signals={
            "target_file_count": file_count,
            "target_source_bytes": source_bytes,
            "criteria_count": criteria,
            "step_count": steps,
            "risk_level": risk_level.value,
        },
    )


def attempt_cap_for(
    policy: ComplexityBudget | Mapping[str, Any] | None,
    attempt: int,
    fallback_step_limit: int,
) -> int:
    """Compute the tightened token cap for `attempt` without ever exceeding `fallback_step_limit`."""
    limit = max(1, int(fallback_step_limit))
    if policy is None:
        return limit
    if isinstance(policy, ComplexityBudget):
        return min(limit, policy.cap_for_attempt(attempt))
    if isinstance(policy, Mapping) and policy.get("attempt_caps"):
        try:
            parsed = ComplexityBudget.from_dict(policy)
            return min(limit, parsed.cap_for_attempt(attempt))
        except (KeyError, ValueError, TypeError):
            return limit
    return limit


def _failure_metrics(record: Mapping[str, Any]) -> tuple[int, int, str, frozenset[str]]:
    passed = record.get("passed_criteria")
    failed = record.get("failed_criteria")
    passed_count = len(passed) if isinstance(passed, (list, tuple, set, frozenset)) else 0
    failed_count = len(failed) if isinstance(failed, (list, tuple, set, frozenset)) else 0
    tree = str(record.get("candidate_tree") or "")
    paths_raw = record.get("failed_behavior_paths")
    failed_paths = (
        frozenset(str(p) for p in paths_raw)
        if isinstance(paths_raw, (list, tuple, set, frozenset))
        else frozenset()
    )
    return passed_count, failed_count, tree, failed_paths


def should_allow_retry(
    *,
    attempt: int,
    max_attempts: int,
    error_code: str,
    prior_failures: Sequence[Mapping[str, Any]],
    current_failure: Mapping[str, Any],
    progress_gated: bool,
) -> tuple[bool, str]:
    """Decide whether another retry attempt is justified or should early-stop as no-progress.

    - Attempt 1 -> 2 is allowed whenever `max_attempts >= 2` (unless already non-retryable).
    - Under `progress_gated=True`, Attempt >= 2 -> next attempt requires verifiable positive
      progress over prior attempts (more passed criteria, fewer failed criteria, or a reduced
      set of failing behavior paths on a new distinct candidate tree) and immediately blocks
      format/no-op/repeat-rejection failures (`invalid_edit_plan`, `worker_no_change`, etc.).
    """
    if attempt >= max_attempts:
        return False, "attempt_limit_reached"
    if not progress_gated:
        return True, "unrestricted"
    if attempt < 2:
        return True, "initial_repair_attempt"
    if error_code in NO_PROGRESS_RETRY_ERRORS:
        return False, f"no_progress_retry_blocked:{error_code}"

    cur_passed, cur_failed, cur_tree, cur_paths = _failure_metrics(current_failure)
    if not prior_failures:
        return True, "no_prior_baseline"

    prior_trees = {str(row.get("candidate_tree") or "") for row in prior_failures} - {""}
    if cur_tree and cur_tree in prior_trees:
        return False, "no_progress_retry_blocked:repeated_tree"

    best_prior_passed = max(_failure_metrics(row)[0] for row in prior_failures)
    prior_failed_counts = [
        _failure_metrics(row)[1] for row in prior_failures if _failure_metrics(row)[1] > 0
    ]
    min_prior_failed = min(prior_failed_counts) if prior_failed_counts else None
    prior_path_sets = [
        _failure_metrics(row)[3] for row in prior_failures if _failure_metrics(row)[3]
    ]

    if cur_passed > best_prior_passed:
        return True, "progress_verified:more_criteria_passed"
    if min_prior_failed is not None and 0 < cur_failed < min_prior_failed:
        return True, "progress_verified:fewer_criteria_failed"
    if prior_path_sets and cur_paths and all(len(cur_paths) < len(prev) for prev in prior_path_sets):
        return True, "progress_verified:fewer_behavior_paths_failed"
    return False, "no_verifiable_progress_for_retry"
