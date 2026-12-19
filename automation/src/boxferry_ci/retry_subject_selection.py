"""One BoxFerry subject in one live invocation, independent of global history.

No service installs this adapter. A trusted controller and the route's actual
provider, age, receipt and protection verification are external prerequisites.
"""

from __future__ import annotations

import math
import os
import secrets
import time
from collections.abc import Callable, Generator, Mapping
from contextlib import ExitStack, contextmanager, nullcontext
from contextvars import ContextVar, Token
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from threading import RLock
from typing import TYPE_CHECKING, Never, Protocol

from . import eligibility as core
from . import recovery, retry_cutover, retry_routes, retry_selection
from . import retry_accounting as accounting
from . import retry_subject as subject_proof

if TYPE_CHECKING:
    from . import retained_quote
    from .retry_ledger_scoped_bridge import InitiatingScopedClaimHost, ScopedLocalHostBridge
    from .scoped_preparation import WriterEvidence

_MAX_ANCESTRY = 50
_ROUTES = frozenset({accounting.Route.ORDINARY, accounting.Route.RETAINED_ORIGINAL})
RETAINED_LIMITS = accounting.Limits(
    accounting.Cost(195, 87.5),
    accounting.Cost(177, 68.5),
    accounting.Cost(174, 65),
    accounting.Cost(5, 8),
    accounting.Cost(2, 4.5),
)


ORDINARY_LIMITS = accounting.Limits(
    accounting.Cost(181, 87.5),
    accounting.Cost(163, 68.5),
    accounting.Cost(160, 65),
    accounting.Cost(5, 8),
    accounting.Cost(2, 4.5),
)
BOUNDED_ORDINARY_LIMITS = accounting.Limits(
    accounting.Cost(115, 87.5),  # Intent and debit: 18
    accounting.Cost(97, 68.5),  # First witness: 3
    accounting.Cost(94, 65),  # Stock final proof: 89, including both protected reads
    accounting.Cost(5, 8),  # Second witness: 3
    accounting.Cost(2, 4.5),  # Exact attempt GET and the precharged POST
)
_ORDINARY_SETUP = accounting.Cost(13, 14)
_ORDINARY_FINAL_REQUESTS = (
    ORDINARY_LIMITS.before_reproof.requests - ORDINARY_LIMITS.before_confirmation.requests
)
_ORDINARY_ENROLLED_ROUTES = (accounting.Route.ORDINARY, accounting.Route.RETAINED_ORIGINAL)


def _one_protected_hop[T](
    meter: retry_routes.RequestMeter,
    read: Callable[[retry_routes.RequestMeter], T],
    final: core._OrdinaryFinalMeter | None = None,
) -> T:
    attempts = 0
    paid = False
    active = True

    def check() -> None:
        _require(active, "ordinary protected meter is no longer active")
        if final is not None:
            final.check(final.api)
        meter.check_deadline()

    def reserve(cost: accounting.Cost) -> None:
        check()
        headroom = meter.require_headroom
        _require(headroom is not None, "ordinary protected meter lacks headroom")
        assert headroom is not None
        headroom(cost)

    def charge() -> float:
        nonlocal attempts, paid
        with final.protected_charge() if final is not None else nullcontext():
            check()
            attempts += 1
            _require(attempts == 1, "ordinary protected proof exceeded its one-hop read")
            timeout = meter.charge()
            paid = True
            return timeout

    try:
        with final.external() if final is not None else nullcontext():
            result = read(retry_routes.RequestMeter(charge, check, reserve))
    finally:
        active = False
    _require(attempts == 1 and paid, "ordinary protected proof lacks one exact paid read")
    return result


@dataclass(frozen=True, slots=True)
class ScopedSubjectRecord:
    """Independently current protected catalog and owner record digest."""

    catalog: subject_proof.ProtectedCatalog
    digest: str
    lineage: str
    routes: tuple[accounting.Route, ...]


@dataclass(frozen=True, slots=True)
class ScopedPreparationProof:
    """Earlier completed exact publisher and archive, qualified independently."""

    subject: subject_proof.Subject
    authority_record: str
    publisher: accounting.RunScope
    archive: str
    prepared: str
    prepared_at: datetime
    publisher_completed_at: datetime
    preparation_entry: accounting.Checkpoint | None = None


@dataclass(frozen=True, slots=True)
class VerifiedLiveSubject:
    record: str
    birth: subject_proof.VerifiedSubject
    writer: accounting.Writer
    invocation: str
    expires_at: datetime
    route: accounting.Route
    live_base: str
    # Freshly authenticated direct first-parent links, B down to P, only on the retained route.
    ancestry: tuple[tuple[str, str], ...]
    original_attempt: str
    failure_proof: str
    graph_proof: str
    policy_proof: str
    protection_proof: str
    preparation: ScopedPreparationProof | None
    original_created_at: datetime
    writer_created_at: datetime
    subject_boundary: retry_cutover.SubjectBoundary


class ScopedClaimHost(accounting.Ledger, accounting.Witness, Protocol):
    def admit(
        self, proof: retry_routes.RouteProof, meter: retry_routes.RequestMeter
    ) -> retry_routes.QualifiedAdmission | None: ...

    def observe_claim(
        self, request: accounting.ClaimRequest, meter: retry_routes.RequestMeter
    ) -> bool: ...


@dataclass(frozen=True)
class ScopedAdmissionQuote:
    setup: accounting.Cost
    before_claim: accounting.Cost


class ScopedSubjectController(Protocol):
    def read_record(
        self,
        subject: subject_proof.Subject,
        meter: retry_routes.RequestMeter,
        deadline: float,
    ) -> ScopedSubjectRecord | None:
        """Authenticate current owner-approved record bytes, generation and ledger lineage."""
        ...

    def read_live(
        self,
        record: ScopedSubjectRecord,
        challenge: str,
        route: accounting.Route,
        live_base: str,
        meter: retry_routes.RequestMeter,
        deadline: float,
    ) -> VerifiedLiveSubject | None:
        """Authenticate the complete current snapshot with the fresh challenge.

        Apply the birth witness contract to the original O/P/H, original
        registration, reader, jobs and Checks. Authenticate the live listener
        and its sending job, invocation, lease, actual candidate ownership,
        immutable reader/source, effective protection, context roles, the exact
        authenticated subject observation boundary and current restrictions.
        Ordinary requires the exact original graph
        still current. Retained requires authenticated O with P,H parents,
        actual live B and Git parent objects, retained source/catalog/policy
        qualification and explicit bypass protection at B. Verify the earlier
        completed exact preparation artifact independently of its payload.
        Obey the passed deadline and meter every physical backend hop.
        """
        ...


@dataclass(frozen=True, slots=True)
class ScopedSubjectGrant:
    birth: subject_proof.SubjectExclusion
    authority_record: str
    history_proof: str
    lineage: str
    writer: accounting.Writer
    invocation: str
    expires_at: datetime
    deadline: float
    monotonic_expiry: float = field(compare=False)
    route: accounting.Route
    live_base: str
    original_workflow_id: int
    original_reader: str
    original_attempt: str
    failure_proof: str
    graph_proof: str
    policy_proof: str
    protection_proof: str
    preparation: ScopedPreparationProof | None
    original_created_at: datetime
    writer_created_at: datetime
    subject_boundary: retry_cutover.SubjectBoundary
    settlement: retry_cutover.SubjectSettlement

    def __reduce__(self) -> Never:
        raise subject_proof.Refused("scoped subject grant cannot be persisted")


def _require(condition: object, reason: str) -> None:
    if not condition:
        raise subject_proof.Refused(reason)


def _scope(scope: accounting.RunScope, birth: subject_proof.Subject) -> bool:
    return (
        type(scope) is accounting.RunScope
        and type(scope.repository) is str
        and scope.repository == birth.repository
        and subject_proof._id(scope.repository_id)
        and scope.repository_id == birth.repository_id
        and type(scope.workflow) is str
        and scope.workflow == core.WORKFLOW_PATH
        and subject_proof._id(scope.workflow_id)
        and subject_proof._sha(scope.caller_sha)
        and subject_proof._sha(scope.implementation)
        and subject_proof._id(scope.run)
        and subject_proof._id(scope.attempt)
        and scope.attempt == 1
    )


def _live_route(
    live: VerifiedLiveSubject, catalog: subject_proof.ProtectedCatalog, record: str, lineage: str
) -> None:
    birth = catalog.subject
    writer = live.writer.scope
    _require(type(live.ancestry) is tuple, "noncanonical live ancestry")
    if live.route is accounting.Route.ORDINARY:
        _require(
            live.live_base == birth.base and not live.ancestry and live.preparation is None,
            "ordinary route requires O/P to remain current",
        )
        return

    _require(
        live.live_base not in (birth.base, birth.head, birth.tested)
        and 0 < len(live.ancestry) <= _MAX_ANCESTRY,
        "retained route requires bounded live B ancestry distinct from birth",
    )
    child = live.live_base
    seen = {birth.head, birth.tested}
    for edge in live.ancestry:
        _require(
            type(edge) is tuple
            and len(edge) == 2
            and subject_proof._sha(edge[0])
            and subject_proof._sha(edge[1])
            and edge[0] == child
            and child not in seen,
            "retained first-parent ancestry is incomplete or ambiguous",
        )
        seen.add(child)
        child = edge[1]
    _require(child == birth.base and child not in seen, "live B does not reach original P")

    preparation = live.preparation
    if type(preparation) is not ScopedPreparationProof:
        raise subject_proof.Refused("retained route requires a completed scoped preparation")
    publisher = preparation.publisher
    _require(
        type(preparation.subject) is subject_proof.Subject
        and preparation.subject == birth
        and subject_proof._sha(preparation.authority_record, 64)
        and preparation.authority_record == record
        and _scope(publisher, birth)
        and publisher.workflow_id == writer.workflow_id
        and publisher.implementation == catalog.ordinary.reader
        and publisher.run < writer.run
        and subject_proof._sha(preparation.archive, 64)
        and subject_proof._sha(preparation.prepared, 64)
        and type(preparation.preparation_entry) is accounting.Checkpoint
        and preparation.preparation_entry.lineage == lineage
        and preparation.preparation_entry.sequence > 0
        and subject_proof._utc(preparation.prepared_at)
        and subject_proof._utc(preparation.publisher_completed_at)
        and live.original_created_at
        <= preparation.prepared_at
        <= preparation.publisher_completed_at
        < live.writer_created_at,
        "retained preparation does not bind the exact earlier protected publisher",
    )


def _history_proof(
    record: ScopedSubjectRecord,
    live: VerifiedLiveSubject,
    excluded: tuple[str, ...],
    settlement: retry_cutover.SubjectSettlement,
) -> str:
    restrictions = sorted(
        (
            row.key,
            row.kind.value,
            sorted((alias.kind.value, alias.value) for alias in row.aliases),
            row.selector_inventory,
        )
        for row in live.birth.restrictions
    )
    prepared = live.preparation
    # Stable across the charge. The independent witness owns moving ledger tips.
    return retry_routes._digest(
        "boxferry-prospective-subject-v1",
        record.digest,
        record.catalog.revision,
        record.catalog.writer_inventory,
        record.catalog.route_baseline,
        record.catalog.generation,
        record.lineage,
        restrictions,
        excluded,
        live.route.value,
        live.live_base,
        live.ancestry,
        live.subject_boundary.digest(),
        settlement.commitment,
        None
        if prepared is None
        else (prepared.publisher.slot, prepared.archive, prepared.prepared),
    )


@dataclass(slots=True)
class _OrdinaryAdmission:
    bridge: ScopedLocalHostBridge
    grant: ScopedSubjectGrant
    proof: retry_routes.RouteProof
    meter: retry_routes.RequestMeter
    owner: tuple[int, int, object | None]
    limits: accounting.Limits
    revalidate: Callable[[], None] | None
    token: Token[_OrdinaryAdmission | None] | None = None
    attempted: bool = False


_ORDINARY_ADMISSION: ContextVar[_OrdinaryAdmission | None] = ContextVar(
    "ordinary_admission", default=None
)


@contextmanager
def _ordinary_admission(
    bridge: ScopedLocalHostBridge,
    grant: ScopedSubjectGrant,
    proof: retry_routes.RouteProof,
    meter: retry_routes.RequestMeter,
    limits: accounting.Limits,
    revalidate: Callable[[], None] | None,
) -> Generator[None]:
    from .retry_ledger_scoped_bridge import _visit_owner

    _require(_ORDINARY_ADMISSION.get() is None, "ordinary reservation cannot be nested")
    admission = _OrdinaryAdmission(bridge, grant, proof, meter, _visit_owner(), limits, revalidate)
    admission.token = _ORDINARY_ADMISSION.set(admission)
    try:
        yield
    finally:
        token = admission.token
        admission.token = None
        assert token is not None
        _ORDINARY_ADMISSION.reset(token)


def _require_ordinary_admission(
    bridge: ScopedLocalHostBridge,
    grant: ScopedSubjectGrant,
    proof: retry_routes.RouteProof,
    *,
    meter: retry_routes.RequestMeter | None = None,
) -> _OrdinaryAdmission:
    from .retry_ledger_scoped_bridge import _visit_owner

    visit = _ORDINARY_ADMISSION.get()
    message = "ordinary reservation requires the verified live admission scope"
    _require(
        visit is not None
        and visit.token is not None
        and visit.owner == _visit_owner()
        and visit.bridge is bridge
        and visit.grant is grant
        and visit.proof is proof,
        message,
    )
    assert visit is not None and visit.token is not None
    # A copied Context carries the value, but cannot reset the original token.
    try:
        _ORDINARY_ADMISSION.reset(visit.token)
    except ValueError as error:
        raise subject_proof.Refused(message) from error
    visit.token = _ORDINARY_ADMISSION.set(visit)
    _require(not visit.attempted, "ordinary reservation host already attempted")
    if meter is not None:
        _require(meter is visit.meter, "ordinary reservation host meter changed")
        visit.attempted = True
    if visit.revalidate is not None:
        visit.revalidate()
    return visit


def live_deadline(grant: ScopedSubjectGrant) -> float:
    _require(
        type(grant.deadline) in {int, float}
        and math.isfinite(grant.deadline)
        and type(grant.monotonic_expiry) is float
        and math.isfinite(grant.monotonic_expiry)
        and subject_proof._utc(grant.expires_at),
        "scoped authorization deadline is invalid",
    )
    now = time.monotonic()
    deadline = min(grant.deadline, grant.monotonic_expiry)
    _require(
        now < deadline and datetime.now(UTC) < grant.expires_at,
        "scoped authorization deadline expired",
    )
    return float(deadline)


class ScopedSubjectSelection:
    """One local issue and attempt; a copied or archived grant is unusable."""

    def __init__(
        self,
        controller: ScopedSubjectController,
        *,
        proof_cost: accounting.Cost,
        bridge: ScopedLocalHostBridge | None = None,
    ) -> None:
        _require(type(proof_cost) is accounting.Cost, "scoped subject proof lacks a qualified cost")
        self._controller = controller
        self._proof_cost = proof_cost
        self._bridge = bridge
        self._issued_for_route = False
        self._issued = False
        self._used = False
        self._grant: ScopedSubjectGrant | None = None
        self._pid = os.getpid()
        self._lock = RLock()

    def __copy__(self) -> ScopedSubjectSelection:
        raise subject_proof.Refused("scoped selection cannot be copied")

    def __deepcopy__(self, _memo: dict[int, object]) -> ScopedSubjectSelection:
        raise subject_proof.Refused("scoped selection cannot be copied")

    def __reduce__(self) -> Never:
        raise subject_proof.Refused("scoped selection cannot be persisted")

    def _protected_bridge(self) -> ScopedLocalHostBridge:
        from .retry_ledger_scoped_bridge import ScopedLocalHostBridge

        bridge = self._bridge
        if type(bridge) is not ScopedLocalHostBridge:
            raise subject_proof.Refused(
                "scoped retry requires the protected local initiation bridge"
            )
        return bridge

    def _bind_retained_receiver(
        self,
        api: core.GitHub,
        context: recovery.ServiceContext,
        current: Mapping[str, object],
        implementation: str,
        branch: str,
        /,
    ) -> None:
        if self._bridge is not None:
            try:
                self._protected_bridge()._bind_retained_receiver(
                    api, context, current, implementation, branch
                )
            except (accounting.Refused, subject_proof.Refused) as error:
                raise recovery.RecoveryRefused(str(error)) from error

    def _release_retained_receiver(self, api: core.GitHub, /) -> None:
        if self._bridge is None:
            return
        try:
            bridge = self._protected_bridge()
        except subject_proof.Refused:
            return
        bridge._release_retained_receiver(api)

    def prepare_retained_successor(
        self, api: core.GitHub, context: recovery.ServiceContext, live_base: str, /
    ) -> None:
        self._protected_bridge().prepare_retained_successor(api, context, live_base)

    def issue_for_route(
        self,
        subject: subject_proof.Subject,
        route: accounting.Route,
        live_base: str,
        meter: retry_routes.RequestMeter,
        *,
        context: recovery.ServiceContext,
    ) -> ScopedSubjectGrant:
        bridge = self._protected_bridge()
        bridge.require_priced_route(route)
        deadline = bridge.route_issue_deadline(route)
        _require(
            type(deadline) is float and math.isfinite(deadline) and time.monotonic() < deadline,
            "scoped retry lacks the original authenticated issue deadline",
        )
        return self._issue(
            subject, route, live_base, meter, deadline, context=context, for_route=True
        )

    def issue(
        self,
        subject: subject_proof.Subject,
        route: accounting.Route,
        live_base: str,
        meter: retry_routes.RequestMeter,
        deadline: float,
        *,
        context: recovery.ServiceContext,
    ) -> ScopedSubjectGrant:
        """Issue independent proof for comparison, without a dispatch capability."""
        return self._issue(
            subject, route, live_base, meter, deadline, context=context, for_route=False
        )

    def _issue(
        self,
        subject: subject_proof.Subject,
        route: accounting.Route,
        live_base: str,
        meter: retry_routes.RequestMeter,
        deadline: float,
        *,
        context: recovery.ServiceContext,
        for_route: bool,
    ) -> ScopedSubjectGrant:
        if self._bridge is not None and self._bridge.uses_ordinary_pricing(route):
            _require(
                self._proof_cost.requests == 2,
                "ordinary reservation requires exactly two protected proof requests",
            )
        with self._lock:
            _require(os.getpid() == self._pid and not self._issued, "scoped selection already used")
            self._issued = True
        grant = self._prove(subject, route, live_base, meter, deadline, context=context)
        if for_route:
            self._protected_bridge().require_route_grant(grant)
        with self._lock:
            self._grant = grant
            self._issued_for_route = for_route
        return grant

    def _prove(
        self,
        birth: subject_proof.Subject,
        route: accounting.Route,
        live_base: str,
        meter: retry_routes.RequestMeter,
        deadline: float,
        *,
        context: recovery.ServiceContext,
        prior: retry_cutover.SubjectSettlement | None = None,
        read_bound: float | None = None,
        cold: retained_quote.ColdProof | None = None,
        final: core._OrdinaryFinalMeter | None = None,
    ) -> ScopedSubjectGrant:
        _require(
            type(birth) is subject_proof.Subject
            and birth.repository == subject_proof.REPOSITORY
            and type(route) is accounting.Route
            and route in _ROUTES
            and subject_proof._sha(live_base)
            and type(deadline) in {int, float}
            and math.isfinite(deadline),
            "unsupported scoped subject or route",
        )
        _require(
            context.claim_observer is not None
            and context.can_effect is False
            and context.can_prepare is False
            and context.retry_accounting is None
            and retry_selection.source_policy(birth.repository)
            is retry_selection.ProducerPolicy.SINGLE_ORIGINAL,
            "scoped proof lacks authenticated observation enrollment",
        )
        if self._bridge is not None:
            self._bridge.require_route_receiver(route, context)
        observer = context.claim_observer
        assert observer is not None
        observation = observer.subject_settlement
        if type(observation) is not retry_cutover.SubjectSettlement:
            raise recovery.RecoveryRefused("exact subject reconciliation is unavailable")
        until = min(
            deadline, observation.visit_deadline, time.monotonic() + subject_proof.MAX_READ_SECONDS
        )
        if read_bound is not None:
            until = min(until, read_bound)
        parent = meter
        headroom = parent.require_headroom
        if headroom is None:
            raise subject_proof.Refused("scoped proof lacks shared admission headroom")

        def check() -> None:
            parent.check_deadline()
            _require(time.monotonic() < until, "scoped proof deadline expired")

        def reserve(cost: accounting.Cost) -> None:
            headroom(cost)
            _require(
                time.monotonic() + cost.seconds < until,
                "scoped proof deadline cannot cover the independently bounded read",
            )

        def charge() -> float:
            check()
            seconds = min(parent.charge(), until - time.monotonic())
            _require(seconds > 0, "scoped proof deadline expired during charge")
            return seconds

        meter = retry_routes.RequestMeter(charge, check, reserve)
        reserve(self._proof_cost)
        check()
        ordinary = self._bridge is not None and self._bridge.uses_ordinary_pricing(route)

        def read[T](operation: Callable[[retry_routes.RequestMeter], T]) -> T:
            return _one_protected_hop(meter, operation, final) if ordinary else operation(meter)

        try:
            with cold.port() if cold is not None else nullcontext():
                record = read(lambda hop: self._controller.read_record(birth, hop, until))
        except OSError as error:
            raise recovery.AccountingPreclaimDeferred(
                "protected subject record read unavailable"
            ) from error
        if type(record) is not ScopedSubjectRecord:
            raise subject_proof.Refused("protected subject selection is unavailable")
        catalog = record.catalog
        _require(
            type(catalog) is subject_proof.ProtectedCatalog
            and type(catalog.subject) is subject_proof.Subject
            and catalog.subject == birth
            and subject_proof._sha(record.digest, 64)
            and subject_proof._sha(record.lineage, 64)
            and type(record.routes) is tuple
            and 0 < len(record.routes) <= len(_ROUTES)
            and all(type(item) is accounting.Route and item in _ROUTES for item in record.routes)
            and len(set(record.routes)) == len(record.routes)
            and route in record.routes,
            "protected subject selection differs from the original birth",
        )
        if ordinary:
            _require(
                route is accounting.Route.ORDINARY and record.routes == _ORDINARY_ENROLLED_ROUTES,
                "ordinary reservation requires the exact enrolled route tuple",
            )
        subject_proof._validate_catalog(catalog)
        _require(time.monotonic() < until, "scoped proof deadline expired")
        challenge = secrets.token_hex(32)
        try:
            with cold.port() if cold is not None else nullcontext():
                live = read(
                    lambda hop: self._controller.read_live(
                        record, challenge, route, live_base, hop, until
                    )
                )
        except OSError as error:
            raise recovery.AccountingPreclaimDeferred(
                "protected live subject read unavailable"
            ) from error
        if type(live) is not VerifiedLiveSubject:
            raise subject_proof.Refused(
                "fresh independently verified scoped subject is unavailable"
            )
        _require(
            subject_proof._sha(live.record, 64)
            and live.record == record.digest
            and live.route is route
            and subject_proof._sha(live.live_base)
            and live.live_base == live_base
            and type(live.writer) is accounting.Writer
            and subject_proof._id(live.writer.job)
            and _scope(live.writer.scope, birth)
            and live.writer.scope.run != birth.run
            and live.writer.scope.implementation == catalog.ordinary.reader
            and subject_proof._sha(live.invocation, 64)
            and subject_proof._utc(live.expires_at)
            and datetime.now(UTC) < live.expires_at
            and subject_proof._utc(live.original_created_at)
            and subject_proof._utc(live.writer_created_at)
            and live.original_created_at <= live.writer_created_at
            and all(
                subject_proof._sha(value, 64)
                for value in (
                    live.original_attempt,
                    live.failure_proof,
                    live.graph_proof,
                    live.policy_proof,
                    live.protection_proof,
                )
            ),
            "scoped live target, writer, authority or verified evidence differs",
        )
        exclusion = subject_proof.verify_subject_snapshot(
            catalog,
            live.birth,
            challenge,
            extra_base=live_base if route is accounting.Route.RETAINED_ORIGINAL else None,
        )
        _require(
            live.birth.opened_at <= live.original_created_at,
            "original attempt predates authenticated subject opening",
        )
        _live_route(live, catalog, record.digest, record.lineage)
        boundary = live.subject_boundary
        observer = context.claim_observer
        assert observer is not None
        _require(
            type(boundary) is retry_cutover.SubjectBoundary
            and boundary.cutover == observer.cutover
            and boundary.record == record.digest
            and boundary.generation == catalog.generation
            and boundary.minimum.lineage == record.lineage
            and boundary.original
            == accounting.Graph(birth.pr, birth.head, birth.tested, birth.base)
            and boundary.original_run == birth.run
            and boundary.original_workflow == catalog.ordinary.registration
            and boundary.original_attempt == birth.attempt
            and boundary.branch == "main",
            "protected subject observation boundary differs",
        )
        settlement = retry_selection.require_subject_settlement(
            context, boundary, live.writer.scope, prior=prior
        )
        _require(
            not {
                f"run:{birth.run}",
                f"tested:{birth.tested}",
                f"subject:{accounting.ordinary_subject(birth.pr, birth.head)}",
            }.intersection(settlement.spent_aliases),
            "scoped subject allowance was already charged",
        )
        meter.check_deadline()
        _require(time.monotonic() < until, "scoped proof deadline expired")
        expires_at = min(live.expires_at, settlement.expires_at, observer.deadline)
        _require(datetime.now(UTC) < expires_at, "scoped settlement or writer expired")
        return ScopedSubjectGrant(
            exclusion,
            record.digest,
            _history_proof(record, live, exclusion.excluded_restrictions, settlement),
            record.lineage,
            live.writer,
            live.invocation,
            expires_at,
            deadline,
            min(
                settlement.visit_deadline,
                time.monotonic() + (expires_at - datetime.now(UTC)).total_seconds(),
            ),
            route,
            live_base,
            catalog.ordinary.registration,
            catalog.ordinary.reader,
            live.original_attempt,
            live.failure_proof,
            live.graph_proof,
            live.policy_proof,
            live.protection_proof,
            live.preparation,
            live.original_created_at,
            live.writer_created_at,
            boundary,
            settlement,
        )

    def dispatch(
        self,
        grant: ScopedSubjectGrant,
        api: core.GitHub,
        initial: retry_routes.RouteProof,
        final: Callable[[], retry_routes.RouteProof],
        record_charge: Callable[[], None],
        record_attempt: Callable[[], None],
        *,
        context: recovery.ServiceContext,
        retained_evidence: WriterEvidence | None = None,
        retained_cost: accounting.Cost | None = None,
        cold_proof: retained_quote.ColdProof | None = None,
    ) -> None:
        from . import retry_ledger_scoped_bridge

        with self._lock:
            _require(
                os.getpid() == self._pid
                and self._grant is not None
                and grant is self._grant
                and not self._used,
                "dispatch lacks this live one-use scoped grant",
            )
            _require(self._issued_for_route, "scoped proof-only grant cannot dispatch")
            self._used = True
        bridge = self._protected_bridge()
        bridge.require_priced_route(grant.route)
        _require(
            grant.deadline == bridge.route_issue_deadline(grant.route),
            "protected issue deadline changed",
        )
        birth = grant.birth.subject
        _require(api.repository == birth.repository, "scoped grant belongs to another repository")
        if grant.route is accounting.Route.RETAINED_ORIGINAL:
            from .scoped_preparation import WriterEvidence

            prep = grant.preparation
            _require(
                type(retained_evidence) is WriterEvidence
                and type(retained_cost) is accounting.Cost
                and retained_cost.requests == RETAINED_LIMITS.before_claim.requests
                and retained_cost.seconds >= RETAINED_LIMITS.before_claim.seconds
                and type(prep) is ScopedPreparationProof
                and retained_evidence.writer == grant.writer.scope
                and retained_evidence.commitment.digest == prep.prepared
                and type(initial) is retry_routes.RouteProof
                and subject_proof._utc(retained_evidence.historical_archive_expires_at)
                and initial.retained_archive_expires_at
                == retained_evidence.historical_archive_expires_at,
                "retained scoped dispatch requires typed S/R evidence",
            )
        else:
            _require(
                retained_evidence is None and retained_cost is None and cold_proof is None,
                "ordinary scoped dispatch cannot use retained evidence",
            )
        _check_route(grant, initial)
        observer = context.claim_observer
        _require(
            observer is not None
            and observer.writer == initial.scope
            and observer.lineage == grant.lineage
            and observer.generation == grant.birth.generation
            and retry_selection.source_policy(api.repository)
            is retry_selection.ProducerPolicy.SINGLE_ORIGINAL
            and context.can_effect is False
            and context.can_prepare is False
            and context.retry_accounting is None,
            "scoped route lacks authenticated observation enrollment",
        )
        assert observer is not None
        ordinary = bridge.uses_ordinary_pricing(grant.route)
        objects = api._ordinary_objects
        digests = api._retained_reader_digests

        def require_ordinary_reader() -> None:
            if not ordinary:
                return
            _require(
                objects is not None
                and api._ordinary_objects is objects
                and objects.verified_scoped_reader == grant.original_reader
                and objects.selected_original is not None
                and accounting.Graph.from_candidate(objects.selected_original)
                == initial.binding.original
                and digests is not None
                and api._retained_reader_digests is digests
                and len(digests) == len(recovery.READER_CLOSURE)
                and {key[2] for key in digests} == set(recovery.READER_CLOSURE)
                and all(
                    key[:2] == (core.PRODUCER_REPOSITORY, grant.original_reader)
                    and key[3] == "100644"
                    and subject_proof._sha(key[4])
                    and type(digest) is bytes
                    and len(digest) == 32
                    for key, digest in digests.items()
                ),
                "ordinary reservation requires the exact same-visit scoped and common readers",
            )

        require_ordinary_reader()
        from .scoped_retry import _live_stock_visit, _OrdinaryProof

        stock = _live_stock_visit(api) if ordinary and bridge.bounded_ordinary else None
        ordinary_limits = BOUNDED_ORDINARY_LIMITS if stock is not None else ORDINARY_LIMITS

        def require_claim_context() -> None:
            if stock is not None and stock.objects.blob_batches is not None:
                stock.objects.blob_batches.require_consumer(api)
            require_settlement()

        def require_price() -> None:
            if stock is not None:
                if stock.objects.blob_batches is not None:
                    stock.objects.blob_batches.require_consumer(api)
                stock.require_reader()
                _require(
                    type(final) is _OrdinaryProof
                    and stock.proof is final
                    and stock.initial is initial
                    and stock.api is api
                    and stock.receiver is context
                    and final.grant is grant
                    and final.scoped.selection is self,
                    "bounded ordinary offer is not this exact stock proof",
                )

        def require_settlement() -> None:
            require_price()
            bridge.require_route_receiver(grant.route, context)
            bridge.require_route_transport(grant.route, api)
            retry_selection.require_subject_settlement(
                context, grant.subject_boundary, grant.writer.scope, prior=grant.settlement
            )

        require_settlement()
        deadline = live_deadline(grant)
        cold_module = None
        if cold_proof is not None:
            _require(
                api._scoped_reader_revision is not None
                and api._scoped_reader_revision == initial.scope.implementation,
                "cold retained source has not been verified",
            )
            from . import retained_quote as cold_module

        def prove(
            meter: retry_routes.RequestMeter,
            cold: retained_quote.ColdProof | None = None,
            window: core._OrdinaryFinalMeter | None = None,
        ) -> None:
            _require(
                self._prove(
                    birth,
                    grant.route,
                    grant.live_base,
                    meter,
                    grant.deadline,
                    context=context,
                    prior=grant.settlement,
                    read_bound=min(api.deadline, live_deadline(grant)),
                    cold=cold,
                    final=window,
                )
                == grant,
                "protected scoped subject changed",
            )

        qualified: retry_routes.QualifiedAdmission | None = None
        admitted_host: InitiatingScopedClaimHost | None = None
        active_cold: retained_quote.ColdProof | None = None
        cold_quote = getattr(bridge, "cold_retained_quote", None)
        cold_host = getattr(bridge, "cold_retained_host", None)
        cold_scope = getattr(bridge, "cold_retained_visit", None)
        visit_type = getattr(retry_ledger_scoped_bridge, "ColdRetainedVisit", None)

        def admit(
            proof: retry_routes.RouteProof, meter: retry_routes.RequestMeter
        ) -> retry_routes.QualifiedAdmission | None:
            nonlocal active_cold
            prove(meter)
            require_settlement()
            require_ordinary_reader()
            if ordinary:
                with _ordinary_admission(
                    bridge,
                    grant,
                    proof,
                    meter,
                    ordinary_limits,
                    require_settlement if stock is not None else None,
                ):
                    return admit_selected(proof, meter, None)
            with ExitStack() as ports:
                offer = None
                if (
                    cold_module is not None
                    and type(cold_proof) is cold_module.ColdProof
                    and cold_proof.api is api
                    and cold_proof.matches(initial, grant)
                    and self._proof_cost.requests == 2
                    and callable(cold_quote)
                    and callable(cold_host)
                    and callable(cold_scope)
                    and callable(visit_type)
                ):

                    def revalidate() -> bool:
                        return cold_proof.matches(initial, grant)

                    issue_deadline = bridge.route_issue_deadline(grant.route)
                    visit = visit_type(grant, proof, meter, issue_deadline, revalidate)
                    ports.enter_context(
                        cold_module._enrollment(
                            visit, cold_proof, grant, proof, meter, issue_deadline
                        )
                    )
                    ports.enter_context(cold_scope(visit))
                    try:
                        offer = cold_quote(grant, proof, cold_module.LIMITS)
                    except OSError as error:
                        raise recovery.AccountingPreclaimDeferred(
                            "cold retained admission quote unavailable"
                        ) from error
                    if offer is None:
                        ports.close()
                    else:
                        _require(
                            type(offer) is ScopedAdmissionQuote
                            and type(offer.setup) is accounting.Cost
                            and type(offer.before_claim) is accounting.Cost
                            and offer
                            == ScopedAdmissionQuote(
                                cold_module.SETUP, cold_module.LIMITS.before_claim
                            ),
                            "cold retained bridge returned different qualified limits",
                        )
                        active_cold = cold_proof
                return admit_selected(proof, meter, offer)

        def admit_selected(
            proof: retry_routes.RouteProof,
            meter: retry_routes.RequestMeter,
            offer: ScopedAdmissionQuote | None,
        ) -> retry_routes.QualifiedAdmission | None:
            nonlocal qualified, admitted_host
            try:
                quote = bridge.admission_quote(grant, proof) if offer is None else offer
            except OSError as error:
                raise recovery.AccountingPreclaimDeferred(
                    "scoped admission quote unavailable"
                ) from error
            _require(
                type(quote) is ScopedAdmissionQuote
                and type(quote.setup) is accounting.Cost
                and type(quote.before_claim) is accounting.Cost
                and (
                    retained_cost is None
                    or active_cold is not None
                    or quote.before_claim == retained_cost
                )
                and (
                    ordinary
                    or objects is None
                    or objects.verified_scoped_reader is None
                    or quote.before_claim.requests >= RETAINED_LIMITS.before_claim.requests
                )
                and (
                    not ordinary
                    or quote == ScopedAdmissionQuote(_ORDINARY_SETUP, ordinary_limits.before_claim)
                )
                and (
                    grant.route is not accounting.Route.ORDINARY
                    or ordinary
                    or quote.before_claim.requests >= ORDINARY_LIMITS.before_claim.requests
                )
                and meter.require_headroom is not None,
                "scoped setup and claim lack an exact bounded quote",
            )
            assert meter.require_headroom is not None
            try:
                meter.require_headroom(
                    accounting.Cost(
                        quote.setup.requests + quote.before_claim.requests,
                        quote.setup.seconds + quote.before_claim.seconds,
                    )
                )
            except recovery.AccountingPreclaimDeferred as error:
                raise recovery.AccountingPreclaimDeferred(
                    "accounting cannot leave the receipt service reserve for enrollment and claim"
                ) from error
            require_settlement()
            try:
                if active_cold is None:
                    host = bridge.host(grant, proof, deadline, meter)
                else:
                    _require(
                        active_cold.matches(initial, grant), "cold retained working set changed"
                    )
                    assert callable(cold_host) and cold_module is not None
                    host = cold_host(grant, proof, deadline, meter, cold_module.LIMITS)
                if host is None:
                    return None
                _require(
                    callable(getattr(host, "consume_initiation", None)),
                    "qualified scoped host lacks local request initiation",
                )
                require_settlement()
                verdict = host.admit(proof, meter)
            except OSError as error:
                raise recovery.AccountingPreclaimDeferred(
                    "scoped enrollment or admission reply unavailable"
                ) from error
            require_settlement()
            if verdict is None:
                return None
            _require(
                type(verdict) is retry_routes.QualifiedAdmission
                and verdict.ledger is host
                and verdict.witness is host
                and type(verdict.admission) is accounting.Admission
                and type(verdict.checkpoint) is accounting.Checkpoint
                and type(verdict.limits) is accounting.Limits
                and verdict.limits.before_claim == quote.before_claim
                and (not ordinary or verdict.limits == ordinary_limits)
                and type(verdict.admission.writer) is accounting.Writer
                and subject_proof._id(verdict.admission.writer.job)
                and _scope(verdict.admission.writer.scope, birth)
                and verdict.admission.writer == grant.writer
                and subject_proof._sha(verdict.admission.invocation, 64)
                and verdict.admission.invocation == grant.invocation
                and subject_proof._sha(verdict.admission.generation, 64)
                and verdict.admission.generation == grant.birth.generation
                and subject_proof._utc(verdict.admission.deadline)
                and verdict.admission.deadline <= grant.expires_at
                and subject_proof._sha(verdict.checkpoint.lineage, 64)
                and verdict.checkpoint.covers(grant.subject_boundary.minimum),
                "independent scoped admission changed writer, lineage or generation",
            )
            if retained_cost is not None:
                _require(
                    (
                        _retained_limits(verdict.limits)
                        if active_cold is None
                        else cold_module is not None and verdict.limits == cold_module.LIMITS
                    ),
                    "retained host limits do not cover the protected claim and reproof phases",
                )
            stage = retry_selection.bind_scoped_claim(
                context,
                proof,
                verdict,
                enrollment_cutover=observer.cutover,
                subject_record=grant.authority_record,
                subject_lineage=grant.lineage,
            )
            qualified = verdict
            admitted_host = host
            guarded = _ObservedHost(host, stage, meter, require_claim_context)
            return replace(verdict, ledger=guarded, witness=guarded)

        def reprove() -> retry_routes.RouteProof:
            require_ordinary_reader()
            previous = api.request_limit
            window = None
            if stock is not None:
                require_price()
                final_requests = (
                    ordinary_limits.before_reproof.requests
                    - ordinary_limits.before_confirmation.requests
                )
                window = core._OrdinaryFinalMeter(stock, final_requests)
            elif ordinary:
                api.request_limit = min(previous, api.requests + _ORDINARY_FINAL_REQUESTS)
            try:
                with (
                    window.activate() if window is not None else nullcontext(),
                    active_cold.reproof() if active_cold is not None else nullcontext(),
                ):
                    updated = final()
                    _check_route(grant, updated)
                    prove(final_meter, active_cold, window)
                require_ordinary_reader()
                require_settlement()
                assert qualified is not None
                retry_selection.bind_scoped_claim(
                    context,
                    updated,
                    qualified,
                    enrollment_cutover=observer.cutover,
                    subject_record=grant.authority_record,
                    subject_lineage=grant.lineage,
                )
                return updated
            finally:
                api.request_limit = previous

        def attempt() -> None:
            record_attempt()
            require_settlement()

        def initiate(proof: retry_routes.RouteProof) -> None:
            require_claim_context()
            if admitted_host is None:
                raise recovery.RecoveryRefused("scoped request lacks its admitted initiation host")
            admitted_host.consume_initiation(proof)

        def initiation_deadline() -> float:
            if admitted_host is None:
                raise recovery.RecoveryRefused(
                    "scoped request lacks its admitted initiation deadline"
                )
            return admitted_host.initiation_deadline

        try:
            final_meter = retry_routes.request_meter(api, authorization_deadline=deadline)
            retry_routes._dispatch(
                api,
                admit,
                initial,
                reprove,
                record_charge,
                attempt,
                authorization_deadline=deadline,
                consume_initiation=initiate,
                initiation_deadline=initiation_deadline,
            )
        except subject_proof.Refused as error:
            raise accounting.Refused(str(error)) from error


def _retained_limits(limits: accounting.Limits) -> bool:
    def phases(value: accounting.Limits) -> tuple[accounting.Cost, ...]:
        return (
            value.before_claim,
            value.after_claim,
            value.before_reproof,
            value.before_confirmation,
            value.before_effect,
        )

    return all(
        actual.requests >= minimum.requests and actual.seconds >= minimum.seconds
        for actual, minimum in zip(phases(limits), phases(RETAINED_LIMITS), strict=True)
    ) and (
        limits.before_reproof.requests - limits.before_confirmation.requests >= 169
        and limits.before_reproof.seconds - limits.before_confirmation.seconds >= 57
    )


@dataclass(frozen=True)
class _ObservedHost:
    host: ScopedClaimHost
    stage: Callable[[accounting.ClaimRequest], None]
    meter: retry_routes.RequestMeter
    verify_settlement: Callable[[], None]

    def claim(self, request: accounting.ClaimRequest) -> accounting.ClaimAck | None:
        # Keep uncertainty independently of whether a successful service
        # observer ever receives a commit reply or can persist its own archive.
        self.meter.check_deadline()
        self.verify_settlement()
        self.stage(request)
        self.verify_settlement()
        try:
            intent = self.host.observe_claim(request, self.meter)
        except OSError as error:
            raise accounting.Refused("scoped intent outcome is unavailable") from error
        _require(intent is True, "scoped claim intent is not durable")
        self.meter.check_deadline()
        _require(
            datetime.now(UTC) < request.deadline, "scoped claim expired after pending recording"
        )
        self.verify_settlement()
        try:
            return self.host.claim(request)
        except OSError as error:
            raise accounting.Refused("scoped debit outcome is unavailable") from error

    def verify_claim(
        self, ack: accounting.ClaimAck, minimum: accounting.Checkpoint, challenge: str
    ) -> accounting.VerifiedClaim | None:
        self.verify_settlement()
        try:
            proof = self.host.verify_claim(ack, minimum, challenge)
        except OSError as error:
            raise accounting.Refused("scoped claim witness unavailable") from error
        self.verify_settlement()
        return proof

    def verify_closed(
        self, close: accounting.CloseRecord, minimum: accounting.Checkpoint, challenge: str
    ) -> accounting.VerifiedClosed | None:
        return self.host.verify_closed(close, minimum, challenge)

    def close_writer(self, scope: accounting.RunScope) -> accounting.CloseRecord | None:
        return self.host.close_writer(scope)


def _check_route(grant: ScopedSubjectGrant, proof: retry_routes.RouteProof) -> None:
    _require(type(proof) is retry_routes.RouteProof, "scoped dispatch lacks an exact route proof")
    birth, binding = grant.birth.subject, proof.binding
    prepared = None if grant.preparation is None else grant.preparation.prepared
    _require(
        type(binding) is accounting.Binding
        and _scope(proof.scope, birth)
        and proof.scope == grant.writer.scope
        and subject_proof._sha(proof.cutover, 64)
        and subject_proof._sha(proof.original_attempt_digest, 64)
        and proof.original_attempt_digest == binding.failure_proof
        and all(
            subject_proof._id(value)
            for value in (
                binding.original_run,
                binding.original_attempt,
                binding.original_workflow_id,
            )
        )
        and all(
            subject_proof._sha(value, 64)
            for value in (
                binding.failure_proof,
                binding.graph_proof,
                binding.policy_proof,
                binding.protection_proof,
                binding.history_proof,
            )
        )
        and (binding.preparation is None or subject_proof._sha(binding.preparation, 64))
        and type(binding.original) is accounting.Graph
        and subject_proof._id(binding.original.pr)
        and all(
            subject_proof._sha(value)
            for value in (binding.original.source, binding.original.tested, binding.original.base)
        )
        and type(binding.target_branch) is str
        and subject_proof._sha(binding.live_base)
        and proof.cutover == grant.authority_record
        and proof.original_attempt_digest == grant.original_attempt
        and binding.route is grant.route
        and binding.original_run == birth.run
        and binding.original_attempt == birth.attempt
        and binding.original_workflow_id == grant.original_workflow_id
        and binding.original == accounting.Graph(birth.pr, birth.head, birth.tested, birth.base)
        and binding.target_branch == "main"
        and binding.live_base == grant.live_base
        and binding.live is None
        and type(binding.receipts) is tuple
        and len(binding.receipts) == 1
        and type(binding.receipts[0]) is accounting.ReceiptBinding
        and subject_proof._sha(binding.receipts[0].reader)
        and binding.receipts[0].reader == grant.original_reader
        and subject_proof._id(binding.receipts[0].publisher_run)
        and binding.receipts[0].publisher_run < grant.writer.scope.run
        and binding.failure_proof == grant.failure_proof
        and binding.graph_proof == grant.graph_proof
        and binding.policy_proof == grant.policy_proof
        and binding.protection_proof == grant.protection_proof
        and binding.history_proof == grant.history_proof
        and binding.preparation == prepared,
        "scoped route proof differs from protected birth, current graph or role",
    )
