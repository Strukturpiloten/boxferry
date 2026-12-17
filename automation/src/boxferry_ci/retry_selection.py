"""Private source-bound selection of the accounted BoxFerry PR routes."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Final, Protocol

from . import eligibility as core
from . import recovery, retry_cutover, retry_routes
from . import retry_accounting as accounting
from .eligibility_state import MAX_PENDING, accounting_digest, bound_accounting_pending

REPOSITORY = core.PRODUCER_REPOSITORY
PATH = ".github/dependency-retry-accounting.json"
_ENROLLED_SOURCE: Final[bool] = False


def uses_accounted_routes(repository: str) -> bool:
    """Select the immutable producer policy before inspecting enrollment evidence."""
    return _ENROLLED_SOURCE and repository == REPOSITORY


@dataclass(frozen=True)
class EnrollmentRead:
    """Fresh controller result for one protected record and actual listener slot."""

    writer: accounting.RunScope
    record: str
    enrollment: retry_cutover.AccountingEnrollment
    deadline: datetime
    predecessor: retry_cutover.PredecessorAccounting | None
    admit: (
        Callable[
            [
                retry_cutover.VerifiedPredecessorInterval,
                retry_routes.RouteProof,
                retry_routes.RequestMeter,
            ],
            retry_routes.QualifiedAdmission | None,
        ]
        | None
    )


class Controller(Protocol):
    def read(
        self, writer: accounting.RunScope, record: str, meter: retry_routes.RequestMeter
    ) -> EnrollmentRead | None:
        """Authenticate current registration, enrollment and deadline independently.

        Use the actual live invocation, independent ledger lineage and a complete
        enrolled scope inventory. Meter every external hop. Cached enrollment and
        caller credentials or arguments alone cannot supply this proof.
        """
        ...


def _controller() -> Controller | None:
    """The private producer ships without a qualified controller installation."""
    return None


@dataclass(frozen=True)
class _ActiveAccounting(retry_routes.RequiredAccounting):
    observation: dict[str, Any]


@dataclass(frozen=True)
class _ObservedLedger:
    ledger: accounting.Ledger
    observe: Callable[[accounting.ClaimRequest], None]

    def claim(self, request: accounting.ClaimRequest) -> accounting.ClaimAck | None:
        self.observe(request)
        return self.ledger.claim(request)

    def close_writer(self, scope: accounting.RunScope) -> accounting.CloseRecord | None:
        return self.ledger.close_writer(scope)


def observer_frontier(context: recovery.ServiceContext) -> dict[str, Any]:
    """Serialize reconciliation facts and any new refusal, without the live grant."""
    mode = context.retry_accounting
    if isinstance(mode, _ActiveAccounting):
        result: dict[str, Any] = {**context.frontier, "authority": False, "observation_only": True}
        if result.get("fence") is None:
            result["fence"] = mode.observation.get("fence")
        pairs: set[tuple[int, int]] = set()
        overflow: dict[object, object] | None = None
        for state in (mode.observation, result):
            rows: object = state.get("pending")
            if type(rows) is not list:
                raise recovery.RecoveryRefused("cannot archive malformed claim obligations")
            for row in rows:
                if type(row) is not dict:
                    raise recovery.RecoveryRefused("cannot archive malformed claim obligations")
                fields = dict(row.items())
                run_id, attempt = fields.get("run_id"), fields.get("run_attempt")
                if (
                    fields.keys() != {"run_id", "run_attempt"}
                    or type(run_id) is not int
                    or run_id <= 0
                    or type(attempt) is not int
                    or attempt <= 0
                ):
                    raise recovery.RecoveryRefused("cannot archive malformed claim obligations")
                pairs.add((run_id, attempt))
            if "pending_overflow" in state:
                raw: object = state["pending_overflow"]
                if type(raw) is not dict:
                    raise recovery.RecoveryRefused("cannot archive malformed claim overflow")
                summary = dict(raw.items())
                count = summary.get("count")
                if (
                    summary.keys() != {"count", "sha256"}
                    or type(count) is not int
                    or not MAX_PENDING < count <= 10_000
                    or not accounting_digest(summary.get("sha256"))
                    or (overflow is not None and overflow != summary)
                ):
                    raise recovery.RecoveryRefused(
                        "cannot archive malformed or conflicting claim overflow"
                    )
                overflow = summary
        if overflow is not None:
            history = core.ObservationHistory(overflow=True)
            history.record_gaps(
                set(result.get("observation_gaps", ()))
                | set(mode.observation.get("observation_gaps", ())),
                incomplete=True,
            )
            history.write_gaps(result)
            result["pending_overflow"] = overflow
            result["cutover_terminal"] = True
        bound_accounting_pending(result, pairs)
        return result
    return context.frontier


def _scope(
    api: core.GitHub, run: dict[str, Any], cutover: retry_cutover.Cutover, implementation: str
) -> accounting.RunScope:
    repo = run.get("repository")
    if (
        type(repo) is not dict
        or type(repo.get("full_name")) is not str
        or repo["full_name"] != api.repository
        or type(repo.get("id")) is not int
        or repo["id"] != cutover.repository_id
        or type(run.get("workflow_id")) is not int
        or run["workflow_id"] != cutover.workflow
        or type(run.get("path")) is not str
        or type(run.get("id")) is not int
        or type(run.get("run_attempt")) is not int
        or recovery.immutable_service_source(run) != implementation
    ):
        raise recovery.RecoveryRefused("accounting selection lacks exact listener registration")
    return accounting.RunScope(
        api.repository,
        repo["id"],
        run["path"],
        run["workflow_id"],
        core.revision(run.get("head_sha")),
        implementation,
        run["id"],
        run["run_attempt"],
    )


def _read_record(
    api: core.GitHub, writer: accounting.RunScope, cutover: retry_cutover.Cutover, branch: str
) -> str:
    if not accounting_digest(cutover.identity):
        raise recovery.RecoveryRefused("accounting selection has no protected cutover identity")
    expected = f'{{"schema":1,"cutover":"{cutover.identity}"}}\n'.encode()
    for head in dict.fromkeys((writer.caller_sha, core.target_revision(api, branch))):
        modes: dict[str, str] = {}
        tree = recovery.inventory(api, head, modes=modes)
        if modes.get(PATH) != "100644" or recovery.required_file(api, PATH, head, tree) != expected:
            raise recovery.RecoveryRefused("protected accounting selection record changed")
    return hashlib.sha256(expected).hexdigest()


def _now_before(expiry: datetime) -> bool:
    return type(expiry) is datetime and expiry.tzinfo is UTC and datetime.now(UTC) < expiry


def _read_enrollment(
    api: core.GitHub, writer: accounting.RunScope, record: str, cutover: retry_cutover.Cutover
) -> EnrollmentRead:
    controller = _controller()
    if controller is None:
        raise recovery.RecoveryRefused("qualified accounting controller is unavailable")

    def check() -> None:
        api.check_scheduled_work()
        api.check_deadline()

    def charge() -> float:
        check()
        api._charge_request()
        return api._timeout()

    check()
    result = controller.read(writer, record, retry_routes.RequestMeter(charge, check))
    check()
    if (
        type(result) is not EnrollmentRead
        or type(result.writer) is not accounting.RunScope
        or not _canonical_scope(result.writer)
        or result.writer != writer
        or not accounting_digest(result.record)
        or result.record != record
        or type(result.enrollment) is not retry_cutover.AccountingEnrollment
    ):
        raise recovery.RecoveryRefused("independent accounting enrollment is unavailable")
    slots = result.enrollment.verified_slots(api, cutover)
    if slots.get(writer.slot) != writer:
        raise recovery.RecoveryRefused("current listener is outside the protected enrollment")
    return result


def _canonical_scope(scope: accounting.RunScope) -> bool:
    return all(
        type(value) is str
        for value in (scope.repository, scope.workflow, scope.caller_sha, scope.implementation)
    ) and all(
        type(value) is int and value > 0
        for value in (scope.repository_id, scope.workflow_id, scope.run, scope.attempt)
    )


def _qualified_interval(
    api: core.GitHub,
    cutover: retry_cutover.Cutover,
    choice: EnrollmentRead,
    context: recovery.ServiceContext,
    captured: list[retry_cutover.VerifiedPredecessorInterval],
    current: dict[str, Any],
    history: core.ObservationHistory | None,
) -> retry_cutover.VerifiedPredecessorInterval | None:
    frontier, checkpoint = context.frontier, context.checkpoint_run
    if (
        len(captured) != 1
        or not _now_before(choice.deadline)
        or not callable(choice.admit)
        or checkpoint is None
        or checkpoint.get("status") != "completed"
        or checkpoint.get("conclusion") != "success"
        or type(checkpoint.get("run_number")) is not int
        or type(current.get("run_number")) is not int
        or history is None
        or history.unavailable is not None
        or history.gaps is not None
        or history.metadata_since is not None
        or history.overflow
        or frontier.get("authority") is not False
        or frontier.get("observation_only") is not True
        or type(frontier.get("pending")) is not list
        or frontier["pending"] != []
        or frontier.get("cutover_terminal") is not False
        or frontier.get("cutover_refused")
        or any(
            key in frontier
            for key in (
                "legacy_fence",
                "pending_overflow",
                "observation_gaps",
                "observation_metadata_since",
                "observation_gap_overflow",
            )
        )
    ):
        return None
    (interval,) = captured
    enrollment = choice.enrollment
    writer = choice.writer
    if (
        type(interval) is not retry_cutover.VerifiedPredecessorInterval
        or type(interval.writer) is not accounting.RunScope
        or type(interval.checkpoint) is not accounting.RunScope
        or not _canonical_scope(interval.writer)
        or not _canonical_scope(interval.checkpoint)
        or interval.writer != writer
        or interval.checkpoint != _scope(api, checkpoint, cutover, writer.implementation)
        or interval.checkpoint.attempt != 1
        or interval.checkpoint.run >= writer.run
        or type(interval.checkpoint_run_number) is not int
        or interval.checkpoint_run_number != checkpoint.get("run_number")
        or interval.checkpoint_run_number >= current["run_number"]
        or type(interval.interval) is not core.MetadataCoverage
        or type(interval.interval.since) is not datetime
        or type(interval.interval.through) is not datetime
        or interval.interval.since.tzinfo is not UTC
        or interval.interval.through.tzinfo is not UTC
        or interval.interval.since != core.utc(checkpoint.get("created_at"))
        or interval.interval.through != context.created_at
        or interval.interval.through != core.utc(current.get("created_at"))
        or interval.interval.since > interval.interval.through
        or not all(
            accounting_digest(item)
            for item in (interval.cutover, interval.generation, interval.lineage)
        )
        or (interval.cutover, interval.generation, interval.lineage)
        != (enrollment.cutover, enrollment.generation, enrollment.lineage)
        or context.run_id != writer.run
        or context.attempt != writer.attempt
        or frontier.get("cutover") != enrollment.cutover
        or frontier.get("predecessor_run_id") != checkpoint["id"]
    ):
        return None
    return interval


def disabled(context: recovery.ServiceContext, cutover: str = "") -> recovery.ServiceContext:
    """Keep this source in accounted mode even when its selection is unavailable."""
    context.retry_accounting = retry_routes.RequiredAccounting(cutover, None)
    context.can_prepare = context.can_effect = False
    prior = (context.previous or {}).get("recovery_frontier") or {}
    if not cutover and "accounting_observer" in prior:
        frontier = context.frontier
        for key in ("accounting_observer", "cutover", "pending_overflow"):
            if key in prior:
                frontier[key] = prior[key]
        frontier["authority"] = False
        frontier["observation_only"] = True
        if prior.get("cutover_terminal") is True:
            frontier["cutover_terminal"] = True
        if prior.get("observation_gap_overflow") is True:
            frontier["observation_gap_overflow"] = True
            frontier.setdefault("observation_gaps", prior.get("observation_gaps", []))
        bound_accounting_pending(
            frontier,
            {
                (item["run_id"], item["run_attempt"])
                for state in (prior, frontier)
                for item in state.get("pending", [])
            },
        )
    return context


def _unavailable(
    current: dict[str, Any],
    previous: dict[str, Any] | None,
    floor: datetime,
    cutover: retry_cutover.Cutover,
    observations: core.ObservationHistory | None,
) -> recovery.ServiceContext:
    created = core.utc(current.get("created_at"))
    prior = dict((previous or {}).get("recovery_frontier") or {})
    frontier = {
        **prior,
        "protocol": 1,
        "floor": floor.isoformat(),
        "service_created_at": created.isoformat(),
        "authority": False,
        "observation_only": True,
        "fence": prior.get("fence") or "protected retry accounting selection is unavailable",
        "pending": prior.get("pending", []),
        "predecessor_run_id": prior.get("predecessor_run_id"),
        "cutover": prior.get("cutover", cutover.identity),
    }
    # Re-encode under the current creation time. A prior explicit interval end
    # can become implicit, but loss of enrollment cannot discharge it.
    history = observations if observations is not None else core.ObservationHistory()
    for key in (
        "observation_gaps",
        "observation_gap_overflow",
        "observation_metadata_since",
        "observation_metadata_through",
        "observation_metadata_coverage",
    ):
        frontier.pop(key, None)
    if "observation_metadata_since" in prior:
        history.retain_metadata_interval(
            core.utc(prior["observation_metadata_since"]),
            core.utc(prior.get("observation_metadata_through", prior["service_created_at"])),
        )
    coverage = core.MetadataCoverage.from_frontier(prior)
    if coverage is not None:
        history.remember_metadata_coverage(coverage)
    history.overflow |= prior.get("observation_gap_overflow") is True
    history.record_gaps(
        set(history.gaps or ()) | history.retained_gaps | set(prior.get("observation_gaps", ())),
        incomplete=history.gaps is not None
        or history.unavailable is not None
        or history.unidentified_gap
        or "observation_gaps" in prior,
    )
    history.write_gaps(frontier)
    return disabled(
        recovery.ServiceContext(
            previous, frontier, created, current["id"], current["run_attempt"], False, False
        ),
        cutover.identity,
    )


def select(
    api: core.GitHub,
    current: dict[str, Any],
    previous: dict[str, Any] | None,
    implementation: str,
    branch: str,
    now: datetime,
    floor: datetime,
    cutover: retry_cutover.Cutover,
    *,
    observations: core.ObservationHistory | None,
) -> recovery.ServiceContext:
    """Run real reconciliation once with exact protected enrollment."""
    captured: list[retry_cutover.VerifiedPredecessorInterval] = []
    try:
        writer = _scope(api, current, cutover, implementation)
        if (
            writer.attempt != 1
            or current.get("status") != "in_progress"
            or "conclusion" not in current
            or current["conclusion"] is not None
        ):
            raise recovery.RecoveryRefused("accounting selection lacks an exact live first attempt")
        record = _read_record(api, writer, cutover, branch)
        choice = _read_enrollment(api, writer, record, cutover)

        def capture(result: retry_cutover.VerifiedPredecessorInterval) -> None:
            if len(captured) < 2:
                captured.append(result)

        context = retry_cutover.context(
            api,
            current,
            previous,
            implementation,
            branch,
            now,
            floor,
            cutover,
            observations=observations,
            accounting_enrollment=choice.enrollment,
            accounting_proof=choice.predecessor if _now_before(choice.deadline) else None,
            accounting_result=capture,
        )
    except (ValueError, OSError):
        return _unavailable(current, previous, floor, cutover, observations)

    disabled(context, cutover.identity)
    try:
        api.check_deadline()
        interval = _qualified_interval(
            api, cutover, choice, context, captured, current, observations
        )
    except ValueError:
        return context
    if interval is None or not callable(choice.admit):
        return context

    admit = choice.admit
    observation = context.frontier

    def admit_route(
        route: retry_routes.RouteProof, meter: retry_routes.RequestMeter
    ) -> retry_routes.QualifiedAdmission | None:
        if (
            not _now_before(choice.deadline)
            or route.scope != writer
            or route.cutover != cutover.identity
            or _read_record(api, writer, cutover, branch) != record
        ):
            raise recovery.RecoveryRefused("protected accounting selection changed before claim")
        # The controller binds the record and interval when it qualifies its
        # storage and witness handles. Their current-generation checks include
        # selection revocation at commit and at each final witness read.
        verdict = admit(interval, route, meter)
        if verdict is None:
            return None
        if (
            type(verdict) is not retry_routes.QualifiedAdmission
            or type(verdict.admission) is not accounting.Admission
            or type(verdict.checkpoint) is not accounting.Checkpoint
            or not accounting_digest(verdict.admission.generation)
            or verdict.admission.generation != interval.generation
            or not accounting_digest(verdict.checkpoint.lineage)
            or verdict.checkpoint.lineage != interval.lineage
            or not _now_before(choice.deadline)
            or type(verdict.admission.deadline) is not datetime
            or verdict.admission.deadline.tzinfo is not UTC
            or verdict.admission.deadline > choice.deadline
        ):
            raise recovery.RecoveryRefused("retry admission changed enrollment or expired")

        def observe(request: accounting.ClaimRequest) -> None:
            owner = observation.get("accounting_observer")
            if (
                type(request) is not accounting.ClaimRequest
                or type(owner) is not dict
                or owner.get("generation") != interval.generation
                or owner.get("lineage") != interval.lineage
                or request.writer.scope != writer
                or not accounting.matches_admission(request, verdict.admission)
            ):
                raise recovery.RecoveryRefused("cannot bind the claim to its archived enrollment")
            bound_accounting_pending(
                observation,
                {(item["run_id"], item["run_attempt"]) for item in observation["pending"]}
                | {(writer.run, writer.attempt)},
            )
            if observation.get("pending_overflow"):
                raise recovery.RecoveryRefused("cannot retain exact claim uncertainty in history")

        return replace(verdict, ledger=_ObservedLedger(verdict.ledger, observe))

    # This duplicate is only for the existing accounted-route guards. The original
    # reconciliation remained observation-only and remains so in the archive.
    context.retry_accounting = _ActiveAccounting(cutover.identity, admit_route, observation)
    context.frontier = {
        **context.frontier,
        "authority": True,
        "observation_only": False,
        "fence": None,
    }
    context.can_prepare = context.can_effect = True
    return context
