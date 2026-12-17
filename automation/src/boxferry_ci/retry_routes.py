"""Protected same-job admission seam for PR failed-job decisions only."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime
from math import ceil, inf
from typing import Any

from . import eligibility as core
from . import recovery
from . import retry_accounting as accounting

_ATTEMPT_FIELDS = (
    "id",
    "run_attempt",
    "workflow_id",
    "check_suite_id",
    "event",
    "path",
    "head_sha",
    "status",
    "conclusion",
    "pull_requests",
    "referenced_workflows",
    "repository",
    "head_repository",
    "created_at",
)


def _require(condition: object, reason: str) -> None:
    if not condition:
        raise recovery.RecoveryRefused(reason)


def _digest(*values: object) -> str:
    raw = json.dumps(values, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def attempt_digest(run: dict[str, Any]) -> str:
    _require(
        all(field in run for field in _ATTEMPT_FIELDS)
        and all(
            type(run[field]) is int and run[field] > 0
            for field in ("id", "run_attempt", "workflow_id", "check_suite_id")
        )
        and (run["run_attempt"], run["event"], run["status"], run["conclusion"])
        == (1, "pull_request", "completed", "failure"),
        "original failed PR attempt does not have exact identity",
    )
    return _digest({key: run[key] for key in _ATTEMPT_FIELDS})


@dataclass(frozen=True)
class RequestMeter:
    """The qualified adapter uses this meter for each physical backend hop."""

    charge: Callable[[], float]
    check_deadline: Callable[[], None]
    require_headroom: Callable[[accounting.Cost], None] | None = None


def request_meter(api: core.GitHub, *, authorization_deadline: float | None = None) -> RequestMeter:
    """Meter one route against service, scheduled and optional authorization limits."""
    if authorization_deadline is not None and (
        type(authorization_deadline) not in (int, float) or not -inf < authorization_deadline < inf
    ):
        raise recovery.RecoveryRefused("invalid monotonic accounting authorization deadline")
    service_limit, service_deadline = api._receipt_service_budget or (
        api.request_limit,
        api.deadline,
    )

    def deadline() -> float:
        end = min(api.deadline, service_deadline - core.RECEIPT_SERVICE_SECONDS)
        if api._scheduled_work is not None:
            end = min(end, api._scheduled_work.deadline)
        return end if authorization_deadline is None else min(end, authorization_deadline)

    def request_ceiling() -> int:
        return min(api.request_limit, service_limit - core.RECEIPT_SERVICE_REQUESTS)

    def check_hop() -> None:
        api.check_scheduled_work()
        api.check_deadline()
        if core.time.monotonic() >= deadline():
            raise recovery.AccountingPreclaimDeferred("accounting metering window expired")

    def require_headroom(cost: accounting.Cost) -> None:
        _require(type(cost) is accounting.Cost, "invalid accounting headroom cost")
        api.check_scheduled_work(
            reserve_requests=cost.requests - 1, reserve_seconds=ceil(cost.seconds)
        )
        if (
            api.requests + cost.requests > request_ceiling()
            or core.time.monotonic() + cost.seconds >= deadline()
        ):
            raise recovery.AccountingPreclaimDeferred("accounting cannot leave required headroom")

    def charge_hop() -> float:
        check_hop()
        if api.requests >= request_ceiling():
            raise recovery.AccountingPreclaimDeferred("accounting metering request limit reached")
        remaining = min(api._timeout(), deadline() - core.time.monotonic())
        if remaining <= 0:
            raise recovery.AccountingPreclaimDeferred("accounting metering window expired")
        api._charge_request()
        remaining = min(remaining, deadline() - core.time.monotonic())
        if remaining <= 0:
            raise recovery.AccountingPreclaimDeferred("accounting metering window expired")
        return remaining

    return RequestMeter(charge_hop, check_hop, require_headroom)


@dataclass(frozen=True)
class RouteProof:
    scope: accounting.RunScope
    binding: accounting.Binding
    cutover: str
    original_attempt_digest: str


@dataclass(frozen=True)
class QualifiedAdmission:
    admission: accounting.Admission
    checkpoint: accounting.Checkpoint
    limits: accounting.Limits
    ledger: accounting.Ledger
    witness: accounting.Witness


@dataclass(frozen=True)
class RequiredAccounting:
    """Process-local result of protected selection, including unavailable admission.

    The protected loader must install this slot before any selected route can
    reach a legacy sender. It must not derive this object from state or flags.
    The admission port may qualify the route but must never submit a claim.
    It returns None only for known unavailable qualification, and refuses a
    binding or policy rejection explicitly.
    """

    cutover: str
    independent_admission: Callable[[RouteProof, RequestMeter], QualifiedAdmission | None] | None


def scope(
    api: core.GitHub, context: recovery.ServiceContext, actor: dict[str, Any], implementation: str
) -> accounting.RunScope:
    from .retry_selection import allows_generic_retry

    frontier, mode = context.frontier, context.retry_accounting
    _require(
        allows_generic_retry(api.repository, mode),
        "source does not authorize generic retry effects",
    )
    _require(
        mode is not None
        and context.can_effect
        and context.can_prepare
        and frontier.get("authority") is True
        and frontier.get("observation_only") is False
        and not frontier.get("fence")
        and not frontier.get("pending")
        and not frontier.get("cutover_terminal")
        and "observation_gaps" not in frontier
        and "observation_metadata_since" not in frontier
        and not frontier.get("observation_gap_overflow"),
        "protected accounting history is incomplete",
    )
    _require(
        mode is not None
        and isinstance(frontier.get("cutover"), str)
        and frontier["cutover"] == mode.cutover,
        "protected accounting mode does not match the live cutover",
    )
    repo = actor.get("repository")
    if not isinstance(repo, dict):
        raise recovery.RecoveryRefused("live accounting writer has no repository identity")
    _require(
        repo.get("full_name") == api.repository
        and type(repo.get("id")) is int
        and type(actor.get("workflow_id")) is int
        and type(actor.get("id")) is int
        and actor["id"] == context.run_id
        and type(actor.get("run_attempt")) is int
        and actor["run_attempt"] == context.attempt
        and core.service_revision(actor) == implementation,
        "live writer does not match the protected accounting actor",
    )
    return accounting.RunScope(
        api.repository,
        repo["id"],
        actor["path"],
        actor["workflow_id"],
        actor["head_sha"],
        implementation,
        actor["id"],
        actor["run_attempt"],
    )


def make_proof(
    api: core.GitHub,
    context: recovery.ServiceContext,
    actor: dict[str, Any],
    implementation: str,
    *,
    route: accounting.Route,
    branch: str,
    original_run: dict[str, Any],
    original: core.Candidate,
    live_base: str,
    live: core.Candidate | None,
    receipts: tuple[core.VerifiedCandidateReceipt, ...],
    protection: object,
    policy: str,
    preparation: dict[str, Any] | None = None,
) -> RouteProof:
    owner = scope(api, context, actor, implementation)
    old = accounting.Graph.from_candidate(original)
    current = None if live is None else accounting.Graph.from_candidate(live)
    graphs = (old,) if current is None else (old, current)
    bindings = []
    for graph, receipt in zip(graphs, receipts, strict=True):
        identity = receipt.artifact_identity
        _require(
            identity is not None
            and len(identity) == 3
            and isinstance(identity[2], str)
            and identity[2].startswith("sha256:")
            and len(identity[2]) == 71
            and all(x in "0123456789abcdef" for x in identity[2][7:])
            and receipt.run_id != owner.run,
            "accounting requires an earlier exact completed publisher and live archive digest",
        )
        bindings.append(
            accounting.ReceiptBinding.from_receipt(
                graph,
                implementation,
                receipt,
                _digest(
                    receipt.publisher_identity,
                    identity,
                    [
                        (
                            row.identifier,
                            row.context,
                            row.state,
                            row.target,
                            row.creator,
                            row.created_at.isoformat(),
                        )
                        for row in receipt.status_page or ()
                    ],
                ),
            )
        )
    original_identity = attempt_digest(original_run)
    cutover = context.frontier["cutover"]
    _require(context.checkpoint_run is not None, "accounting lacks a protected checkpoint")
    checkpoint = context.checkpoint_run or {}
    # Accounting continuation is witnessed separately. Keep the route binding
    # stable across its own debit rather than including a live journal tip.
    history = _digest(
        cutover,
        [
            checkpoint.get(key)
            for key in (
                "id",
                "run_attempt",
                "workflow_id",
                "head_sha",
                "run_number",
            )
        ],
    )
    binding = accounting.Binding(
        route,
        original_run["id"],
        original_run["run_attempt"],
        original_run["workflow_id"],
        old,
        live_base,
        branch,
        current,
        tuple(bindings),
        original_identity,
        _digest(asdict(original), None if live is None else asdict(live), live_base),
        policy,
        _digest(protection),
        history,
        None if preparation is None else _digest(preparation),
    )
    return RouteProof(owner, binding, cutover, original_identity)


def dispatch(
    api: core.GitHub,
    mode: RequiredAccounting,
    initial: RouteProof,
    final: Callable[[], RouteProof],
    record_charge: Callable[[], None],
    record_attempt: Callable[[], None],
) -> None:
    """Use only the original live winning session and a fixed failed-jobs request."""
    admit = mode.independent_admission
    _require(mode.cutover == initial.cutover, "accounting cutover changed before admission")
    if admit is None:
        raise recovery.AccountingPreclaimDeferred("independent retry admission is unavailable")

    try:
        meter = request_meter(api)
        meter.check_deadline()
        qualified = admit(initial, meter)
        meter.check_deadline()
    except (core.ServiceUnavailable, *core.PROOF_TIMEOUTS, core.ScheduledBudgetDeferred) as error:
        raise recovery.AccountingPreclaimDeferred(
            "independent retry admission is unavailable"
        ) from error
    if qualified is None:
        raise recovery.AccountingPreclaimDeferred("independent retry admission did not complete")
    if (
        type(qualified) is not QualifiedAdmission
        or type(qualified.admission) is not accounting.Admission
        or type(qualified.checkpoint) is not accounting.Checkpoint
        or type(qualified.limits) is not accounting.Limits
    ):
        raise recovery.RecoveryRefused("independent exact retry admission refused")
    admission = qualified.admission
    _require(
        admission.writer.scope == initial.scope and admission.binding == initial.binding,
        "independent retry admission differs from the selected route or writer",
    )
    # The final two provider hops are the fresh exact attempt and the one
    # failed-jobs request. The source of all time and upstream read bounds is
    # the qualified cold budget, never a fixture-specific timing constant.
    limits = qualified.limits
    _require(limits.before_effect.requests >= 2, "accounting effect tail is unbounded")

    def utc_now() -> datetime:
        return core.datetime.now(core.UTC)

    expiry = min(admission.deadline, admission.leaf_expires_at)
    service_deadline = api.deadline
    deadline = min(service_deadline, core.time.monotonic() + (expiry - utc_now()).total_seconds())

    def remaining() -> int:
        return api.request_limit - api.requests

    def reprove() -> accounting.Binding:
        refreshed = final()
        _require(
            type(refreshed) is RouteProof and refreshed == initial,
            "protected retry route changed after durable claim",
        )
        return refreshed.binding

    budget = accounting.Budget(deadline, core.time.monotonic, utc_now, remaining)
    # Reserve the full remaining qualified path conservatively before any
    # debit. Service capacity is separate from the live authorization lease.
    try:
        cost = limits.before_claim
        if (
            remaining() < cost.requests + core.RECEIPT_SERVICE_REQUESTS
            or service_deadline - core.time.monotonic()
            <= cost.seconds + core.RECEIPT_SERVICE_SECONDS
        ):
            raise accounting.Refused("accounting cannot leave the receipt service reserve")
        api.check_scheduled_work(
            reserve_requests=cost.requests - 1, reserve_seconds=ceil(cost.seconds)
        )
        budget.require(cost, expiry)
    except (accounting.Refused, core.ScheduledBudgetDeferred) as error:
        raise recovery.AccountingPreclaimDeferred(str(error)) from error

    with api.accounting_proof_window(deadline):
        session = accounting.ClaimSession(
            qualified.ledger,
            qualified.witness,
            admission,
            qualified.checkpoint,
            budget,
            limits,
            enabled=True,
        )
        try:
            session.claim()
            record_charge()
            session.consume(reprove)
        except (
            accounting.Refused,
            recovery.AccountingPreclaimDeferred,
            *core.PROOF_TIMEOUTS,
            core.ScheduledBudgetDeferred,
        ) as error:
            # From the call boundary onward an interrupted or timed-out
            # request may have committed even if local readback never armed.
            raise recovery.RecoveryRefused(str(error)) from error
        identifier = initial.binding.original_run
        latest = api.get(f"actions/runs/{identifier}")
        _require(
            attempt_digest(latest) == initial.original_attempt_digest,
            "original attempt changed after final independent confirmation",
        )
        _require(utc_now() < expiry, "accounting lease expired before the failed-jobs request")
        api.check_deadline()
        api.check_scheduled_work()
        record_attempt()
        api.post(f"actions/runs/{identifier}/rerun-failed-jobs", {})


def ordinary(
    api: core.GitHub,
    mode: RequiredAccounting,
    context: recovery.ServiceContext,
    actor: dict[str, Any],
    implementation: str,
    branch: str,
    candidate: core.Candidate,
    original_run: dict[str, Any],
    jobs: dict[str, Any],
    trusted: bytes,
    proposed: bytes,
    receipt: core.VerifiedCandidateReceipt,
    protection: tuple[list[dict[str, Any]], str],
    record_spend: Callable[[], None],
) -> None:
    _require(context.retry_accounting is mode, "live ordinary accounting selection changed")
    path = core.workflow_file(api.repository)
    policy = _digest(trusted.hex(), proposed.hex(), implementation, jobs)

    def bind(current: dict[str, Any], run: dict[str, Any], protection: object) -> RouteProof:
        return make_proof(
            api,
            context,
            current,
            implementation,
            route=accounting.Route.ORDINARY,
            branch=branch,
            original_run=run,
            original=candidate,
            live_base=candidate.base,
            live=None,
            receipts=(receipt,),
            protection=protection,
            policy=policy,
        )

    def final() -> RouteProof:
        _require(context.retry_accounting is mode, "live ordinary accounting selection changed")
        _require(
            core.pr_candidate(api, candidate.number, expected_target=branch) == candidate
            and core.file_bytes(api, path, branch) == trusted
            and core.file_bytes(api, path, candidate.head) == proposed,
            "ordinary PR or reviewed workflow changed after claim",
        )
        if proposed != trusted:
            _require(
                core.retry_ci_upgrade(api, candidate, trusted, proposed, implementation)
                or core.retry_hosted_runner_upgrade(
                    api, candidate, trusted, proposed, implementation
                ),
                "ordinary workflow transition changed after claim",
            )
        identifier = original_run["id"]
        latest_jobs = api.get(f"actions/runs/{identifier}/attempts/1/jobs?per_page=100")
        _require(
            latest_jobs == jobs
            and core.prove_ordinary_retry(
                api,
                original_run,
                candidate,
                latest_jobs["jobs"],
                implementation,
            ),
            "ordinary exact age-only failure changed after claim",
        )
        rules = recovery.active_queue_protection(api, branch)
        with api.receipt_budget():
            _require(
                core.live_candidate_receipts(api, receipt),
                "ordinary completed receipt changed after claim",
            )
        current = recovery.require_effect(api, context, implementation, branch)
        return bind(current, original_run, rules)

    try:
        initial = bind(actor, original_run, protection)
        dispatch(api, mode, initial, final, record_spend, record_spend)
    except accounting.Refused as error:
        raise recovery.RecoveryRefused(str(error)) from error


def retained(
    api: core.GitHub,
    mode: RequiredAccounting,
    context: recovery.ServiceContext,
    actor: dict[str, Any],
    branch: str,
    candidate: core.Candidate,
    original_run: dict[str, Any],
    reservation: dict[str, Any],
    protection: dict[str, Any],
    historical_receipt: core.VerifiedCandidateReceipt,
    retained_source: recovery.RetainedBinding | None,
    historical_candidate: core.Candidate | None,
    current_receipt: core.VerifiedCandidateReceipt | None,
    excluded_jobs: frozenset[str],
    record_charge: Callable[[], None],
    record_attempt: Callable[[], None],
) -> None:
    _require(context.retry_accounting is mode, "live retained accounting selection changed")
    implementation = core.revision(reservation["authority"])
    identifier = original_run["id"]
    key = hashlib.sha256(
        f"{api.repository}:{identifier}:{candidate.source_head}:{implementation}".encode()
    ).hexdigest()
    _require(
        recovery.prepared_in_prior_checkpoint(context, key, reservation),
        "accounting requires exact prepared recovery in a prior checkpoint",
    )
    preparation = reservation.copy()
    if retained_source is None:
        if historical_candidate is None or current_receipt is None:
            raise recovery.RecoveryRefused(
                "paired recovery lacks exact historical and current receipts"
            )
        original, live, target = historical_candidate, candidate, candidate.base
        receipts = (historical_receipt, current_receipt)
        route = accounting.Route.RETAINED_GRAPH
    else:
        _require(
            historical_candidate is None
            and current_receipt is None
            and retained_source.historical == candidate,
            "retained original has conflicting candidate roles",
        )
        original, live, target = candidate, None, retained_source.target
        receipts = (historical_receipt,)
        route = accounting.Route.RETAINED_ORIGINAL
    _require(
        reservation["kind"] == route.value and reservation["protection"] == protection,
        "protected policy no longer matches the preparation",
    )

    def bind(current: dict[str, Any], run: dict[str, Any], rules: object) -> RouteProof:
        return make_proof(
            api,
            context,
            current,
            implementation,
            route=route,
            branch=branch,
            original_run=run,
            original=original,
            live_base=target,
            live=live,
            receipts=receipts,
            protection=rules,
            policy=_digest(implementation, sorted(excluded_jobs)),
            preparation=preparation,
        )

    def final() -> RouteProof:
        _require(context.retry_accounting is mode, "live retained accounting selection changed")
        if retained_source is None:
            latest = core.pr_candidate(api, candidate.number, expected_target=branch)
            _require(
                latest == candidate
                and recovery.graph_proof(
                    api,
                    original_run,
                    candidate,
                    implementation,
                )
                == (original, route.value, implementation, excluded_jobs),
                "paired graph or approved reader changed after claim",
            )
            run = recovery.original_run(
                api,
                identifier,
                candidate,
                implementation,
                excluded_jobs=excluded_jobs,
                age_candidate=original,
            )
        else:
            from .fresh_binding import historical_event_selection

            fresh = recovery.retained_proof(api, candidate.number, implementation, branch)
            _require(fresh == retained_source, "retained original changed after claim")
            run = recovery.original_run(
                api,
                identifier,
                candidate,
                implementation,
                excluded_jobs=fresh.excluded_jobs,
                age_candidate=original,
                retained_original=True,
            )
            hint = recovery.candidate_hint(api, run, original)
            _require(
                (hint["candidate_sha"], hint["base_sha"]) == (original.head, original.base),
                "retained original hint changed after claim",
            )
            historical_event_selection(api, run, original)
        rules = recovery.protection(api, branch)
        with api.receipt_budget():
            _require(
                core.target_revision(api, branch) == target
                and core.live_candidate_receipts(api, *receipts),
                "retained target or completed receipts changed after claim",
            )
        current = recovery.require_effect(api, context, implementation, branch)
        return bind(current, run, rules)

    try:
        dispatch(
            api, mode, bind(actor, original_run, protection), final, record_charge, record_attempt
        )
    except accounting.Refused as error:
        raise recovery.RecoveryRefused(str(error)) from error
