"""Private source-bound selection of the accounted BoxFerry PR routes."""

from __future__ import annotations

import hashlib
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Final, Protocol
from weakref import ReferenceType, ref

from . import eligibility as core
from . import recovery, retry_cutover, retry_routes
from . import retry_accounting as accounting
from .eligibility_state import MAX_PENDING, accounting_digest, bound_accounting_pending

REPOSITORY = core.PRODUCER_REPOSITORY
PATH = ".github/dependency-retry-accounting.json"


class ProducerPolicy(Enum):
    LEGACY = "legacy"
    CLEAN_ENROLLMENT = "clean-enrollment"
    SINGLE_ORIGINAL = "single-original"
    NATIVE_PREFIX = "native-prefix"


_PRODUCER_POLICY: Final[ProducerPolicy] = ProducerPolicy.NATIVE_PREFIX


def source_policy(repository: str) -> ProducerPolicy | None:
    """Resolve the immutable source policy. An invalid BoxFerry choice denies effects."""
    if repository != REPOSITORY:
        return ProducerPolicy.LEGACY
    return _PRODUCER_POLICY if type(_PRODUCER_POLICY) is ProducerPolicy else None


def allows_generic_retry(repository: str, mode: retry_routes.RequiredAccounting | None) -> bool:
    policy = source_policy(repository)
    return policy is ProducerPolicy.LEGACY or (
        policy is ProducerPolicy.CLEAN_ENROLLMENT
        and mode is not None
        and callable(mode.independent_admission)
    )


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
    subject: retry_cutover.SubjectAccounting | None = None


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
class _ClaimObserver:
    """Process-local receiver state, with no authority to admit or send."""

    writer: accounting.RunScope
    cutover: str
    generation: str
    lineage: str
    deadline: datetime
    frontier: dict[str, Any]
    subject_settlement: retry_cutover.SubjectSettlement | None = None
    visit: ReferenceType[recovery.ServiceContext] | None = None
    process: int = 0

    def stage(self, request: accounting.ClaimRequest, admitted: accounting.Admission) -> None:
        owner = self.frontier.get("accounting_observer")
        if (
            not _now_before(self.deadline)
            or not _now_before(admitted.deadline)
            or admitted.deadline > self.deadline
            or self.frontier.get("cutover") != self.cutover
            or type(owner) is not dict
            or owner != {"generation": self.generation, "lineage": self.lineage}
            or type(request) is not accounting.ClaimRequest
            or request.writer.scope != self.writer
            or request.generation != self.generation
            or not accounting.matches_admission(request, admitted)
        ):
            raise recovery.RecoveryRefused("cannot bind the claim to its archived enrollment")
        bound_accounting_pending(
            self.frontier,
            _pending_pairs(self.frontier) | {(self.writer.run, self.writer.attempt)},
        )
        if self.frontier.get("pending_overflow"):
            raise recovery.RecoveryRefused("cannot retain exact claim uncertainty in history")


def require_subject_settlement(
    context: recovery.ServiceContext,
    boundary: retry_cutover.SubjectBoundary,
    receiver: accounting.RunScope,
    *,
    prior: retry_cutover.SubjectSettlement | None = None,
) -> retry_cutover.SubjectSettlement:
    """Require the independently expected reconciliation before an admission can be sought."""
    observer = context.claim_observer
    if (
        type(observer) is not _ClaimObserver
        or type(boundary) is not retry_cutover.SubjectBoundary
        or type(receiver) is not accounting.RunScope
        or not _canonical_scope(receiver)
        or observer.visit is None
        or observer.visit() is not context
        or observer.process != os.getpid()
        or source_policy(receiver.repository) is not ProducerPolicy.SINGLE_ORIGINAL
        or observer.writer != receiver
        or (context.run_id, context.attempt) != (receiver.run, receiver.attempt)
        or context.can_effect is not False
        or context.can_prepare is not False
        or context.retry_accounting is not None
    ):
        raise recovery.RecoveryRefused("subject reconciliation lacks the exact live receiver")
    result = observer.subject_settlement
    if (
        type(result) is not retry_cutover.SubjectSettlement
        or (prior is not None and result is not prior)
        or result.receiver != receiver
        or result.boundary.digest() != boundary.digest()
        or (observer.cutover, observer.generation, observer.lineage)
        != (boundary.cutover, boundary.generation, boundary.minimum.lineage)
        or not _now_before(observer.deadline)
        or not _now_before(result.expires_at)
        or time.monotonic() >= result.visit_deadline
    ):
        raise recovery.RecoveryRefused("exact subject reconciliation is unavailable or expired")
    for frontier in (context.frontier, observer.frontier):
        if type(frontier) is not dict:
            raise recovery.RecoveryRefused("subject reconciliation frontier is malformed")
        _pending_pairs(frontier)
    previous = context.previous or {}
    mirror = retry_cutover._subject_mirror(previous, boundary)
    if (
        result.spent_aliases
        or mirror["reruns"]
        or mirror["ordinary_subjects"]
        or retry_cutover._subject_reservation(previous, boundary)
        or any(
            frontier.get("authority") is not False
            or frontier.get("observation_only") is not True
            or retry_cutover._subject_retention(context, frontier, receiver) != result.retained
            for frontier in (context.frontier, observer.frontier)
        )
    ):
        raise recovery.RecoveryRefused(
            "subject reconciliation retains a denial or changed restriction"
        )
    return result


def bind_scoped_claim(
    context: recovery.ServiceContext,
    route: retry_routes.RouteProof,
    qualified: retry_routes.QualifiedAdmission,
    *,
    enrollment_cutover: str,
    subject_record: str,
    subject_lineage: str,
) -> Callable[[accounting.ClaimRequest], None]:
    """Join independently verified subject facts to enrollment, without authorizing the claim."""
    observer = context.claim_observer
    if (
        type(observer) is not _ClaimObserver
        or type(route) is not retry_routes.RouteProof
        or type(route.binding) is not accounting.Binding
        or type(qualified) is not retry_routes.QualifiedAdmission
        or type(qualified.admission) is not accounting.Admission
        or type(qualified.admission.writer) is not accounting.Writer
        or type(qualified.checkpoint) is not accounting.Checkpoint
        or not all(
            accounting_digest(item)
            for item in (enrollment_cutover, subject_record, subject_lineage)
        )
        or enrollment_cutover != observer.cutover
        or subject_lineage != observer.lineage
        or route.cutover != subject_record
        or type(route.scope) is not accounting.RunScope
        or not _canonical_scope(route.scope)
        or route.scope != observer.writer
        or type(route.binding.route) is not accounting.Route
        or route.binding.route
        not in (accounting.Route.ORDINARY, accounting.Route.RETAINED_ORIGINAL)
        or type(qualified.admission.writer.scope) is not accounting.RunScope
        or not _canonical_scope(qualified.admission.writer.scope)
        or qualified.admission.writer.scope != observer.writer
        or type(qualified.admission.writer.job) is not int
        or qualified.admission.writer.job <= 0
        or not accounting_digest(qualified.admission.invocation)
        or not accounting_digest(qualified.admission.generation)
        or not accounting_digest(qualified.checkpoint.lineage)
        or qualified.admission.binding != route.binding
        or qualified.admission.generation != observer.generation
        or qualified.checkpoint.lineage != observer.lineage
        or not _now_before(observer.deadline)
        or not _now_before(qualified.admission.deadline)
        or qualified.admission.deadline > observer.deadline
    ):
        raise recovery.RecoveryRefused("scoped claim lacks exact observation enrollment")

    def require_scoped_context() -> None:
        if (
            source_policy(observer.writer.repository) is not ProducerPolicy.SINGLE_ORIGINAL
            or context.claim_observer is not observer
            or (context.run_id, context.attempt) != (observer.writer.run, observer.writer.attempt)
            or context.can_effect is not False
            or context.can_prepare is not False
            or context.retry_accounting is not None
            or context.frontier.get("authority") is not False
            or context.frontier.get("observation_only") is not True
        ):
            raise recovery.RecoveryRefused("scoped claim requires an observation-only receiver")

    require_scoped_context()

    def stage(request: accounting.ClaimRequest) -> None:
        require_scoped_context()
        observer.stage(request, qualified.admission)

    return stage


@dataclass(frozen=True)
class _ObservedLedger:
    ledger: accounting.Ledger
    observe: Callable[[accounting.ClaimRequest], None]

    def claim(self, request: accounting.ClaimRequest) -> accounting.ClaimAck | None:
        self.observe(request)
        return self.ledger.claim(request)

    def close_writer(self, scope: accounting.RunScope) -> accounting.CloseRecord | None:
        return self.ledger.close_writer(scope)


def _pending_pairs(state: dict[str, Any]) -> set[tuple[int, int]]:
    rows: object = state.get("pending")
    if type(rows) is not list:
        raise recovery.RecoveryRefused("cannot archive malformed claim obligations")
    pairs: set[tuple[int, int]] = set()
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
    return pairs


def observer_frontier(context: recovery.ServiceContext) -> dict[str, Any]:
    """Serialize reconciliation facts and any new refusal, without the live grant."""
    observer = context.claim_observer
    if observer is not None:
        result: dict[str, Any] = {**context.frontier, "authority": False, "observation_only": True}
        if result.get("fence") is None:
            result["fence"] = observer.frontier.get("fence")
        if result.get("legacy_fence") is None and observer.frontier.get("legacy_fence") is not None:
            result["legacy_fence"] = observer.frontier["legacy_fence"]
        for key in ("cutover_refused", "cutover_terminal"):
            if observer.frontier.get(key) is True:
                result[key] = True
        pairs: set[tuple[int, int]] = set()
        overflow: dict[object, object] | None = None
        for state in (observer.frontier, result):
            pairs.update(_pending_pairs(state))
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
                | set(observer.frontier.get("observation_gaps", ())),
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
    api: core.GitHub,
    writer: accounting.RunScope,
    cutover: retry_cutover.Cutover,
    branch: str,
    *,
    prefetch: bool = False,
) -> str:
    if not accounting_digest(cutover.identity):
        raise recovery.RecoveryRefused("accounting selection has no protected cutover identity")
    expected = f'{{"schema":1,"cutover":"{cutover.identity}"}}\n'.encode()
    target = core.target_revision(api, branch)
    objects = api._ordinary_objects
    for head in dict.fromkeys((writer.caller_sha, target)):
        modes: dict[str, str] = {}
        tree = recovery.inventory(api, head, modes=modes)
        if (
            prefetch
            and objects is not None
            and objects.blob_batches is not None
            and objects.selected_original is not None
            and objects.selected_original.base == head == target == writer.caller_sha
            and all(modes.get(path) == "100644" for path in (PATH, core.WORKFLOW_PATH))
        ):
            core._prefetch_ordinary_blobs(api, {(head, PATH), (head, core.WORKFLOW_PATH)})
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


def disabled(
    context: recovery.ServiceContext, policy: ProducerPolicy | None, cutover: str = ""
) -> recovery.ServiceContext:
    """Keep this source in accounted mode even when its selection is unavailable."""
    context.retry_accounting = (
        retry_routes.RequiredAccounting(cutover, None)
        if policy is ProducerPolicy.CLEAN_ENROLLMENT
        else None
    )
    context.claim_observer = None
    context.frontier["authority"] = False
    context.frontier["observation_only"] = True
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
            _pending_pairs(prior) | _pending_pairs(frontier),
        )
    return context


def _unavailable(
    current: dict[str, Any],
    previous: dict[str, Any] | None,
    floor: datetime,
    cutover: retry_cutover.Cutover,
    observations: core.ObservationHistory | None,
    policy: ProducerPolicy | None,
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
        policy,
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
    policy = source_policy(api.repository)
    if policy not in (ProducerPolicy.CLEAN_ENROLLMENT, ProducerPolicy.SINGLE_ORIGINAL):
        return _unavailable(current, previous, floor, cutover, observations, policy)
    captured: list[retry_cutover.VerifiedPredecessorInterval] = []
    limit, deadline = api.request_limit, api.deadline
    try:
        writer = _scope(api, current, cutover, implementation)
        if (
            writer.attempt != 1
            or current.get("status") != "in_progress"
            or "conclusion" not in current
            or current["conclusion"] is not None
        ):
            raise recovery.RecoveryRefused("accounting selection lacks an exact live first attempt")
        record = _read_record(api, writer, cutover, branch, prefetch=True)
        choice = _read_enrollment(api, writer, record, cutover)
        observation_deadline = (
            min(time.monotonic() + 180, deadline - 40)
            if policy is ProducerPolicy.SINGLE_ORIGINAL and choice.subject is not None
            else None
        )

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
            accounting_result=capture if policy is ProducerPolicy.CLEAN_ENROLLMENT else None,
        )
    except (ValueError, OSError):
        return _unavailable(current, previous, floor, cutover, observations, policy)

    disabled(context, policy, cutover.identity)
    subject_settlement = None
    if (
        observation_deadline is not None
        and type(choice.subject) is retry_cutover.SubjectAccounting
        and _now_before(choice.deadline)
        and _now_before(choice.subject.deadline)
        and choice.subject.deadline <= choice.deadline
    ):
        meter = retry_routes.request_meter(api, authorization_deadline=observation_deadline)
        api.request_limit = min(api.request_limit, limit - 32)
        api.deadline = min(api.deadline, observation_deadline)
        try:
            subject_settlement = retry_cutover._settle_subject(
                api,
                current,
                context,
                cutover,
                choice.enrollment,
                writer,
                choice.subject,
                meter=meter,
                branch=branch,
                now=now,
                observations=observations,
            )
        finally:
            api.request_limit, api.deadline = limit, deadline
    observer = _ClaimObserver(
        writer,
        cutover.identity,
        choice.enrollment.generation,
        choice.enrollment.lineage,
        choice.deadline,
        dict(context.frontier),
        subject_settlement,
        ref(context) if subject_settlement is not None else None,
        os.getpid() if subject_settlement is not None else 0,
    )
    if policy is ProducerPolicy.SINGLE_ORIGINAL:
        if _now_before(choice.deadline) and (
            choice.predecessor is None
            or (
                type(choice.predecessor) is retry_cutover.PredecessorAccounting
                and choice.predecessor.matches(choice.enrollment)
            )
        ):
            context.claim_observer = observer
        return context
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
            observer.stage(request, verdict.admission)

        return replace(verdict, ledger=_ObservedLedger(verdict.ledger, observe))

    # The live clean admission and the bounded observation have different jobs.
    context.claim_observer = observer
    context.retry_accounting = retry_routes.RequiredAccounting(cutover.identity, admit_route)
    context.frontier = {
        **context.frontier,
        "authority": True,
        "observation_only": False,
        "fence": None,
    }
    context.can_prepare = context.can_effect = True
    return context
