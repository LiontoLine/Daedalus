"""Shared runtime construction policy for untrusted model coding workers."""

from __future__ import annotations

import time

from daedalus.application.coding_worker import ModelWorker
from daedalus.application.inspection import RepositoryInspector
from daedalus.application.worker_checks import DeclaredCheckRunner
from daedalus.errors import ModelBudgetExceeded, ModelError
from daedalus.model.base import TokenBudget, token_usage_details
from daedalus.model.tls import ModelTLSConfigurationError, ModelTLSVerificationError
from daedalus.security.outbound import SecretInPayload


class _RetrievalClient:
    """One retrieval's dispatch latch, including any derived retrieval profile."""

    def __init__(self, client, deadline):
        self._client = client
        self._deadline = deadline
        self._failure = None

    @property
    def name(self):
        return getattr(self._client, "name", "")

    @property
    def model(self):
        return getattr(self._client, "model", "")

    def for_retrieval(self):
        self.raise_failure()
        try:
            profile = getattr(self._client, "for_retrieval", None)
            if callable(profile):
                self._client = profile()
        except Exception as error:
            self._fail(error, dispatched=False)
        return self

    def raise_failure(self):
        if self._failure is not None:
            raise self._failure

    def complete(self, messages, **options):
        if self._failure is not None:
            # The first dispatch's usage belongs only to its original settlement.
            raise ModelError(
                "retrieval dispatch stopped after an earlier failure",
                stop_reason=self._failure.context["stop_reason"],
                request_not_dispatched=True,
            )
        if self._deadline and time.monotonic() >= self._deadline:
            self._failure = ModelError(
                "the shared worker deadline expired during retrieval",
                stop_reason="worker_deadline_exceeded", request_not_dispatched=True,
            )
            raise self._failure
        try:
            return self._client.complete(messages, **options)
        except Exception as error:
            self._fail(error, dispatched=True)

    def _fail(self, error, *, dispatched):
        original = getattr(error, "context", None)
        context = dict(original) if isinstance(original, dict) else {}
        if not dispatched:
            context["request_not_dispatched"] = True
            context.pop("usage", None)
        preserved = isinstance(error, (
            ModelBudgetExceeded, ModelTLSConfigurationError, ModelTLSVerificationError,
            SecretInPayload,
        ))
        usage = token_usage_details(context.get("usage"))
        unknown = (
            context.get("request_not_dispatched") is not True
            and not {"prompt_tokens", "completion_tokens"} <= usage.keys()
            and not preserved
        )
        context["stop_reason"] = "model_usage_unknown" if unknown else "model_call_failed"
        if preserved:
            error.context = context
            self._failure = error
            raise error
        self._failure = ModelError("retrieval model dispatch failed", **context)
        raise self._failure from error


def build_model_worker(
    client,
    *,
    budget=None,
    repo_path="",
    rag=None,
    reference_client=None,
    enable_inspection=True,
    enable_checks=True,
    initial_output_tokens=8192,
    review_headroom_tokens=2048,
):
    """Use common bounded tools without owning stores, clients or their lifecycle.

    Reference retrieval is optional and caller-owned: its events and knowledge must
    belong to the runtime workspace, never an implicit service or private store.
    """
    worker = ModelWorker(
        client=client,
        budget=budget if budget is not None else TokenBudget(),
        inspection_context=RepositoryInspector() if enable_inspection else None,
        check_context=DeclaredCheckRunner() if enable_checks else None,
        initial_output_tokens=initial_output_tokens,
        review_headroom_tokens=review_headroom_tokens,
    )
    if rag is not None and repo_path:
        reference_client = reference_client if reference_client is not None else client

        def retrieve(context, query, *, phase, mode="auto"):
            # Retrieval shares both accounting and admission with coding/review.
            # Hold review headroom in the shared review pool while RAG reserves output allowance.
            policy = context.node.extra.get("budget_policy") if isinstance(context.node.extra, dict) else None
            phase_caps = policy.get("phase_caps") if isinstance(policy, dict) else None
            initial_cap = (
                int(phase_caps["initial_retrieval"])
                if phase == "execution" and isinstance(phase_caps, dict)
                and isinstance(phase_caps.get("initial_retrieval"), int)
                else None
            )
            if initial_cap is not None and initial_cap <= 0:
                return ""
            guarded = _RetrievalClient(
                reference_client, getattr(context, "deadline_monotonic", 0),
            )
            try:
                if initial_cap is not None:
                    # Enforce Layer-2 initial retrieval bucket without ever loosening step/run caps.
                    with worker.budget.reservation(
                        0, headroom=worker.review_headroom_tokens, pool="review",
                    ):
                        status = worker.budget.describe()
                        rem_step = max(
                            0,
                            status["max_tokens_per_step"] - status["step_used"] - status["step_reserved"],
                        )
                        rem_run = max(
                            0,
                            status["max_tokens_per_run"] - status["run_used"] - status["run_reserved"],
                        )
                        effective_cap = min(initial_cap, rem_step, rem_run)
                        if effective_cap <= 0:
                            return ""
                        retrieval_budget = TokenBudget(
                            max_tokens_per_step=effective_cap,
                            max_tokens_per_run=effective_cap,
                            on_record=lambda completion: worker.budget.record(completion),
                        )
                        try:
                            return rag.context(
                                str(repo_path), query, phase=phase, mode=mode,
                                client=guarded, budget=retrieval_budget,
                                target_paths=context.node.expected_artifacts,
                                output_tokens=min(worker.desired_output_tokens(context), effective_cap),
                            )
                        except ModelBudgetExceeded:
                            # Phase retrieval cap reached without any transport/provider fault:
                            # stop retrieval cleanly so the remaining coding budget can proceed.
                            if guarded._failure is not None:
                                raise
                            return ""
                with worker.budget.reservation(
                    0, headroom=worker.review_headroom_tokens, pool="review",
                ):
                    return rag.context(
                        str(repo_path), query, phase=phase, mode=mode,
                        client=guarded, budget=worker.budget,
                        target_paths=context.node.expected_artifacts,
                        output_tokens=worker.desired_output_tokens(context),
                    )
            finally:
                # RAG may retain coarse citations after controller/reranking errors;
                # that fallback must not authorize another paid coding dispatch.
                guarded.raise_failure()

        worker.reference_context = lambda context: retrieve(
            context, context.node.objective + "\n" + context.revision_feedback,
            phase="regression" if context.revision_feedback else "execution",
        )
        worker.investigate_context = lambda context, query, gap: retrieve(
            context, query + "\nEvidence gap: " + gap,
            phase="investigation", mode="deep",
        )
    return worker
