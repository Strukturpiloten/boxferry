"""Inactive bridge from an independently approved scoped route to local custody."""

from __future__ import annotations

import math
import os
import secrets
import sqlite3
import time
from asyncio import current_task
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from hmac import compare_digest, digest
from pathlib import Path
from threading import Lock, RLock, get_ident
from typing import TYPE_CHECKING, Never, Protocol
from weakref import ReferenceType, ref

from . import recovery, retry_cutover, retry_selection
from . import retry_accounting as ledger
from . import retry_ledger_local_custody as local
from . import retry_ledger_sqlite as disk
from . import retry_subject as birth_proof
from . import retry_subject_selection as subject
from .retry_ledger_records import Policy, require
from .retry_ledger_scoped import Bound, LiveScopedHost, Selection
from .retry_routes import QualifiedAdmission, RequestMeter, RouteProof

if TYPE_CHECKING:
    from . import eligibility as core


@dataclass(frozen=True)
class ApprovedSelection:
    """Independently authenticated route, including the receiver's exact settlement.

    The expected grant and full receipt-bearing Selection come from the trusted
    source and may use a directly authenticated receiver result. Their source
    must never take either expected value from the dispatch request.
    """

    grant: subject.ScopedSubjectGrant
    selection: Selection
    record: subject.ScopedSubjectRecord
    live: subject.VerifiedLiveSubject


class AuthenticateSelection(Protocol):
    def __call__(self, challenge: str, meter: RequestMeter, /) -> ApprovedSelection | None:
        """Read current approval for this lifetime, charging each protected hop."""
        ...


@dataclass(frozen=True)
class BridgePorts:
    authorize_new: Callable[[disk.Placement, Path, float, RequestMeter], bool]
    authenticate: AuthenticateSelection
    authority: disk.ControllerAuthority
    covers_senders: Callable[
        [ledger.RunScope, tuple[ledger.Writer, str] | None, RequestMeter], bool
    ]


@dataclass(frozen=True)
class ApprovedOrdinaryTransport:
    """Independent owner appointment for a dedicated stock transport invocation.

    The owner must use its own approved client, receiver and adapters and
    exclude other work and out-of-band I/O in this process. This accessor is
    local and performs no I/O. The challenge only binds its current reply.
    """

    challenge: str
    execution: LocalExecution
    principal: Principal
    api: core.GitHub
    receiver: recovery.ServiceContext
    provider: subject.ScopedSubjectController
    ports: BridgePorts
    implementation: str


@dataclass(frozen=True, slots=True)
class OrdinaryBlobReader:
    """The protected owner's pre-service appointment for exactly one read client."""

    execution: LocalExecution
    principal: Principal
    api: core.GitHub = field(repr=False)
    _key: bytes = field(repr=False)
    _credential: bytes = field(repr=False)

    @classmethod
    def for_client(cls, execution: LocalExecution, api: core.GitHub, /) -> OrdinaryBlobReader:
        key = secrets.token_bytes(32)
        return cls(
            execution, execution.principal, api, key, digest(key, api.token.encode(), "sha256")
        )

    def matches(self, execution: LocalExecution, api: core.GitHub, /) -> bool:
        return (
            self.execution is execution
            and self.principal is execution.principal
            and self.api is api
            and compare_digest(digest(self._key, api.token.encode(), "sha256"), self._credential)
        )


@dataclass(frozen=True)
class _AppointedExecution:
    execution: LocalExecution
    receiver: Callable[[], recovery.ServiceContext | None]


COLD_RETAINED_LIMITS = ledger.Limits(
    ledger.Cost(152, 87.5),
    ledger.Cost(134, 68.5),
    ledger.Cost(131, 65),
    ledger.Cost(5, 8),
    ledger.Cost(2, 4.5),
)
_COLD_RETAINED_SETUP = ledger.Cost(13, 14)


@dataclass(frozen=True)
class _OrdinaryPredecessor:
    lifetime: local.ScopedLifetime
    admission: ledger.Admission
    client: ReferenceType[core.GitHub]
    receiver: ReferenceType[recovery.ServiceContext]
    credential_key: bytes = field(repr=False)
    credential: bytes = field(repr=False)


@dataclass(frozen=True)
class _RetainedSuccessor:
    appointment: _AppointedExecution
    expectation: _RetainedExpectation
    context: recovery.ServiceContext
    observer: retry_selection._ClaimObserver
    settlement: retry_cutover.SubjectSettlement


@dataclass(frozen=True, slots=True)
class ColdRetainedVisit:
    """The trusted route's exact same-visit class proof and its pure drift check.

    Revalidate the proved request shape, bounded ports and cache working set
    without I/O. The route still enforces the class at every paid reproof hop.
    The bridge can accept this evidence only under a separately opted-in owner.
    """

    grant: subject.ScopedSubjectGrant
    proof: RouteProof
    meter: RequestMeter
    issue_deadline: float
    revalidate: Callable[[], bool]


def _visit_owner() -> tuple[int, int, object | None]:
    try:
        task = current_task()
    except RuntimeError:
        task = None
    return os.getpid(), get_ident(), task


@dataclass
class _ColdWindow:
    visit: ColdRetainedVisit
    owner: tuple[int, int, object | None]
    # This token binds the actual lexical Context. ContextVar values alone
    # would also be visible to a synchronously copied Context.
    token: Token[_ColdWindow | None] | None = None
    attempted: bool = False


class InitiatingScopedClaimHost(subject.ScopedClaimHost, Protocol):
    @property
    def initiation_deadline(self) -> float: ...

    def consume_initiation(self, final_proof: RouteProof, /) -> None:
        """Consume at the entry to the single prepared transport request."""
        ...


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass
class _RequestedSelection:
    grant: subject.ScopedSubjectGrant
    proof: RouteProof
    until: float
    expiry: datetime
    revalidate_price: Callable[[], None] | None = None

    def tighten_expiry(self, expiry: datetime) -> None:
        monotonic = time.monotonic()
        self.expiry = min(self.expiry, expiry)
        projected = monotonic + (self.expiry - _utc_now()).total_seconds()
        self.until = min(self.until, projected)


def _plus(bound: Bound, cost: ledger.Cost) -> ledger.Cost:
    return ledger.Cost(bound.requests + cost.requests, bound.seconds + cost.seconds)


@dataclass
class _Setup:
    """Price remaining setup and preserve its tail at every hop."""

    parent: RequestMeter
    bound: Bound
    tail: ledger.Cost
    deadline: float

    def meter(self) -> RequestMeter:
        until = time.monotonic() + self.bound.seconds
        left = self.bound.requests

        def check() -> None:
            self.parent.check_deadline()
            now = time.monotonic()
            require(now < until and now + self.tail.seconds < self.deadline, "scoped setup expired")

        def reserve(cost: ledger.Cost) -> None:
            check()
            headroom = self.parent.require_headroom
            require(headroom is not None, "scoped setup lacks protected headroom")
            assert headroom is not None
            seconds = max(cost.seconds, until - time.monotonic() + self.tail.seconds)
            require(
                time.monotonic() + seconds < self.deadline,
                "scoped setup cannot cover its remaining bounded path",
            )
            headroom(ledger.Cost(max(cost.requests, left + self.tail.requests), seconds))

        def charge() -> float:
            nonlocal left
            require(left > 0, "scoped setup hop limit exceeded")
            reserve(ledger.Cost(1, self.tail.seconds))
            paid = self.parent.charge()
            left -= 1
            check()
            return min(paid, until - time.monotonic())

        return RequestMeter(charge, check, reserve)


class _LiveHost:
    """One real sender. Keep its exact internal meter from admission to confirmation."""

    def __init__(
        self,
        sender: LiveScopedHost,
        parent: RequestMeter,
        meter: RequestMeter,
        setup: _Setup,
        selected: Selection,
        owner: local.ScopedLifetime,
        appointed: _AppointedExecution | None = None,
    ) -> None:
        self._sender, self._parent = sender, parent
        self._started = False
        self._ready = False
        self._setup = setup
        self._meter = RequestMeter(self._charge, meter.check_deadline, self._reserve)
        self._live = meter
        self._admission_meter: RequestMeter | None = None
        self._owner = owner
        self._appointed = appointed
        self._initiation = local._Initiation(selected)
        self._evidence_lock = Lock()
        self._ack: ledger.ClaimAck | None = None
        self._first: ledger.VerifiedClaim | None = None
        self._final: ledger.VerifiedClaim | None = None
        self._reads = 0

    def _charge(self) -> float:
        return (self._admission_meter or self._live).charge()

    @property
    def initiation_deadline(self) -> float:
        return self._setup.deadline

    def _reserve(self, cost: ledger.Cost) -> None:
        meter = self._admission_meter or self._live
        assert meter.require_headroom is not None
        meter.require_headroom(cost)

    def admit(self, proof: RouteProof, meter: RequestMeter) -> QualifiedAdmission:
        require(meter is self._parent and not self._started, "scoped host is single-use")
        self._started = True
        self._require_appointment()
        setup = self._setup.meter()
        self._admission_meter = setup
        try:
            verdict = self._sender.admit(proof, self._meter)
            setup.check_deadline()
            self._ready = True
            return replace(verdict, ledger=self, witness=self)
        finally:
            self._admission_meter = None

    def observe_claim(self, request: ledger.ClaimRequest, meter: RequestMeter) -> bool:
        require(
            self._ready and meter is self._parent,
            "scoped host lacks confirmed admission or its route meter",
        )
        self._require_appointment()
        return self._sender.observe_claim(request, self._meter)

    def _require_appointment(self) -> None:
        if self._appointed is not None:
            self._appointed.execution.check(
                self._initiation.selection.admission, self._appointed.receiver()
            )

    def claim(self, request: ledger.ClaimRequest) -> ledger.ClaimAck | None:
        if not self._ready:
            return None
        self._require_appointment()
        ack = self._sender.claim(request)
        if ack is not None:
            with self._evidence_lock:
                self._ack = ack
        return ack

    def verify_claim(
        self, ack: ledger.ClaimAck, minimum: ledger.Checkpoint, challenge: str
    ) -> ledger.VerifiedClaim | None:
        with self._evidence_lock:
            self._final = None
            self._reads += 1
            result = self._sender.verify_claim(ack, minimum, challenge)
            if result is not None and ack is self._ack:
                if self._reads == 1:
                    self._first = result
                elif (
                    self._reads == 2
                    and self._first is not None
                    and minimum == self._first.checkpoint
                    and challenge != self._first.challenge
                ):
                    self._final = result
        if result is not None and self._appointed is not None:
            self._appointed.execution.witness(
                self._initiation, ack, minimum, challenge, result, self._appointed.receiver()
            )
        return result

    def consume_initiation(self, final_proof: RouteProof, /) -> None:
        with self._evidence_lock:
            require(not self._initiation.consumed, "local request initiation already consumed")
            witness, ack = self._final, self._ack
            require(
                type(final_proof) is RouteProof
                and final_proof == self._initiation.selection.proof
                and witness is not None
                and ack is not None
                and witness.charge == ack.charge,
                "local initiation lacks this live final proof and debit",
            )
            assert witness is not None
            if self._appointed is None:
                self._owner.consume_initiation(self._initiation, witness, self._meter)
                return
        from . import eligibility as core

        appointed = self._appointed
        window = core._RETAINED_RETRY_WINDOW.get()
        blobs = core._ORDINARY_BLOB_VISIT.get()
        receiver = appointed.receiver()
        require(
            window is not None and receiver is not None,
            "local execution requires its live receiver and precharged transport window",
        )
        assert window is not None and receiver is not None
        appointed.execution.cutoff(
            self._initiation, witness, receiver, self._meter, window.client, blobs=blobs
        )
        appointed.execution.take_sink(appointed.receiver())

    def close_writer(self, scope: ledger.RunScope) -> None:
        return None

    def verify_closed(
        self, close: ledger.CloseRecord, minimum: ledger.Checkpoint, challenge: str
    ) -> None:
        return None


class ScopedLocalHostBridge:
    """Owner-only bridge. Forward only its quote and host methods to the route."""

    def __init__(
        self,
        placement: disk.Placement,
        anchor_path: Path,
        deadline: float,
        ports: BridgePorts,
        bounds: local.LocalBounds,
        policy: Policy,
        limits: ledger.Limits,
        maintenance: RequestMeter,
        *,
        issue_deadline: float,
        allow_cold_retained: bool = False,
        approve_cold_retained: Callable[[ColdRetainedVisit], bool] | None = None,
        allow_bounded_ordinary: bool = False,
        allow_immutable_blob_batches: bool = False,
        allow_retained_successor: bool = False,
        retained_successor_authority: RetainedSuccessorAuthority | None = None,
    ) -> None:
        require(
            type(issue_deadline) is float
            and math.isfinite(issue_deadline)
            and time.monotonic() < issue_deadline <= deadline,
            "independent issue deadline must fit the local lifetime",
        )
        require(
            limits.before_effect.seconds > bounds.scoped.selection.seconds,
            "final effect reserve omits local initiation time",
        )
        self._issue_deadline = issue_deadline
        self._auth = ports.authenticate
        require(
            type(limits) is ledger.Limits and limits != subject.BOUNDED_ORDINARY_LIMITS,
            "bounded ordinary limits cannot be installed directly",
        )
        self._bounds, self._limits = bounds, limits
        require(
            not allow_bounded_ordinary or self.ordinary_only,
            "bounded ordinary pricing requires the existing ordinary controller",
        )
        self._bounded_ordinary = allow_bounded_ordinary is True
        require(
            not allow_immutable_blob_batches or self._bounded_ordinary,
            "immutable blob batches require bounded ordinary pricing",
        )
        self._immutable_blob_batches = allow_immutable_blob_batches is True
        require(
            (
                allow_retained_successor is True
                and self._bounded_ordinary
                and type(retained_successor_authority) is RetainedSuccessorAuthority
            )
            or (allow_retained_successor is False and retained_successor_authority is None),
            "retained succession requires its protected host and optimized ordinary predecessor",
        )
        self._retained_successor_enabled = allow_retained_successor is True
        self._successor_authority = retained_successor_authority
        self._lifetime_deadline = deadline
        self._retained_selected = False
        self._retained_poisoned = False
        self._retained_successor: _RetainedSuccessor | None = None
        self._predecessor: _OrdinaryPredecessor | None = None
        self._predecessor_close: ledger.VerifiedClosed | None = None
        self._ports = ports
        self._entry = bounds.selection_authority + bounds.scoped.live_write
        setup = self._entry + bounds.scoped.admission
        self._quote = subject.ScopedAdmissionQuote(
            ledger.Cost(setup.requests, setup.seconds), limits.before_claim
        )
        if self.ordinary_only:
            require(
                bounds.selection_authority.requests == 1
                and self._quote.setup == subject._ORDINARY_SETUP,
                "ordinary reservation requires the exact paid bridge setup",
            )
        self._cold_enabled = (
            allow_cold_retained is True
            and callable(approve_cold_retained)
            and limits == subject.RETAINED_LIMITS
            and self._quote.setup == _COLD_RETAINED_SETUP
        )
        self._approve_cold_retained = approve_cold_retained
        self._cold_scope: ContextVar[_ColdWindow | None] = ContextVar(
            "scoped_bridge_cold_retained", default=None
        )
        self._lock = Lock()
        self._request: _RequestedSelection | None = None
        self._selection_started = False
        self._blob_visit_started = False
        self._local_selected = False
        self._appointed: _AppointedExecution | None = None
        if retained_successor_authority is not None:
            retained_successor_authority._bind(self)
        self.owner = local.open_scoped_lifetime(
            placement,
            anchor_path,
            deadline,
            local.LocalPorts(
                ports.authorize_new, self._authenticate, ports.authority, ports.covers_senders
            ),
            bounds,
            maintenance,
        )
        self._minimum = self.owner.controller.set_policy(policy, self.owner.meter(maintenance))
        self._generation = policy.generation

    def execution_ports(self) -> ExecutionPorts:
        """Return the exact read and custody handles for a protected launcher."""
        return ExecutionPorts(self._auth, self.owner)

    def appoint_local_execution(
        self,
        execution: LocalExecution | None,
        receiver: Callable[[], recovery.ServiceContext | None],
        /,
    ) -> None:
        """Select one externally appointed invocation permanently on this bridge.

        The receiver accessor must be pure and return the actual stock receiver.
        Once selected, even a missing or rejected appointment leaves stock-only
        admission unavailable on this bridge.
        """
        require(self._lock.acquire(blocking=False), "scoped bridge selection is busy")
        try:
            require(not self._local_selected, "local execution was already selected on this bridge")
            require(
                not self._selection_started,
                "local execution must be selected before the first scoped selection",
            )
            self._local_selected = True
            require(
                type(execution) is LocalExecution
                and execution.uses(self._auth, self.owner)
                and execution.scope.boundary.minimum == self.minimum
                and execution.scope.boundary.generation == self._generation
                and execution.scope.deadline == self.issue_deadline
                and callable(receiver),
                "local execution lacks the exact bridge, boot minimum, generation or deadline",
            )
            assert execution is not None
            self._appointed = _AppointedExecution(execution, receiver)
        finally:
            self._lock.release()

    def read_retained_predecessor(
        self,
        close: ledger.CloseRecord,
        minimum: ledger.Checkpoint,
        challenge: str,
        meter: RequestMeter,
        /,
    ) -> ledger.VerifiedClosed | None:
        """Observe the predecessor through the stock paid closure port."""
        require(self._lock.acquire(blocking=False), "scoped bridge selection is busy")
        try:
            predecessor = self._predecessor
            require(
                self._retained_successor_enabled
                and predecessor is not None
                and predecessor.lifetime is self.owner
                and minimum == self.minimum,
                "retained successor lacks its optimized predecessor or original minimum",
            )
            assert predecessor is not None
            is_predecessor = close.scope == predecessor.admission.writer.scope
            result = self.owner.controller.read_closed(
                close, minimum, challenge, meter, require_settled=is_predecessor
            )
            if result is not None and is_predecessor:
                prior = self._predecessor_close
                require(
                    result.complete_senders is True
                    and all(
                        ledger.matches_admission(charge.request, predecessor.admission)
                        for charge in result.charges
                    )
                    and (
                        prior is None
                        or (result.close, result.charges) == (prior.close, prior.charges)
                    ),
                    "retained predecessor closure or sender coverage changed",
                )
                self._predecessor_close = result
            return result
        finally:
            self._lock.release()

    def _bind_retained_receiver(
        self,
        api: core.GitHub,
        context: recovery.ServiceContext,
        current: Mapping[str, object],
        implementation: str,
        branch: str,
        /,
    ) -> None:
        authority = self._successor_authority
        if authority is None:
            return

        from . import eligibility as core

        stock = core._RECONCILED_RETAINED_RECEIVER.get()
        require(
            stock is not None and stock[0] is api and stock[1] is context,
            "retained receiver must come from stock reconciliation",
        )
        if not self._lock.acquire(blocking=False):
            self._retained_poisoned = True
            raise ledger.Refused("retained successor receiver reentered the bridge")
        try:
            expected = authority._for_receiver(self)
            first, predecessor, closed = self._appointed, self._predecessor, self._predecessor_close
            require(
                first is not None
                and predecessor is not None
                and closed is not None
                and predecessor.lifetime is self.owner,
                "retained successor lacks the exact covered custody",
            )
            assert first is not None and predecessor is not None and closed is not None
            expected.require_client(api)
            scope = expected.principal.scope
            writer = scope.proposer.scope
            original = first.execution.scope
            require(
                expected.owner is not first.execution.owner
                and expected.approval_source is not getattr(self._auth, "__self__", None)
                and expected.principal.invocation != first.execution.invocation
                and scope.boundary == original.boundary
                and type(scope.retained) is RetainedScope
                and scope.proposer.scope.slot != predecessor.admission.writer.scope.slot
                and time.monotonic() < scope.deadline <= self._lifetime_deadline
                and expected.live_base == writer.caller_sha == current.get("head_sha")
                and writer.run == context.run_id == current.get("id")
                and writer.attempt == context.attempt == current.get("run_attempt")
                and writer.implementation == implementation
                and scope.boundary.branch == branch
                and api is not predecessor.client()
                and not compare_digest(
                    digest(predecessor.credential_key, api.token.encode(), "sha256"),
                    predecessor.credential,
                ),
                "retained successor lacks an independent writer, route, or deadline",
            )
            observer = context.claim_observer
            settled = None if observer is None else observer.subject_settlement
            require(
                type(context) is recovery.ServiceContext
                and context is not predecessor.receiver()
                and context.can_effect is False
                and context.can_prepare is False
                and context.retry_accounting is None
                and type(observer) is retry_selection._ClaimObserver
                and observer.visit is not None
                and observer.visit() is context
                and observer.process == os.getpid()
                and observer.writer == writer
                and (observer.cutover, observer.generation, observer.lineage)
                == (scope.boundary.cutover, scope.boundary.generation, self.minimum.lineage)
                and type(settled) is retry_cutover.SubjectSettlement
                and settled.receiver == writer
                and settled.boundary == scope.boundary
                and datetime.now(UTC) < min(observer.deadline, settled.expires_at)
                and time.monotonic() < settled.visit_deadline,
                "retained successor lacks the exact reconciled receiver",
            )
            assert observer is not None and settled is not None
            retired = tuple(
                item
                for item in settled.retirements
                if item.close.scope == predecessor.admission.writer.scope
            )
            require(
                len(retired) == 1
                and retired[0].close == closed.close
                and retired[0].charges == closed.charges,
                "retained successor lacks the exact ordered predecessor closure",
            )
            require(not self._retained_poisoned, "retained successor receiver was fenced")
            authority._publish_receiver(
                self, expected, _RetainedReceiver(context, observer, settled)
            )
        finally:
            self._lock.release()

    def _release_retained_receiver(self, api: core.GitHub, /) -> None:
        authority = self._successor_authority
        if authority is not None:
            authority._release(api)

    def prepare_retained_successor(
        self, api: core.GitHub, context: recovery.ServiceContext, live_base: str, /
    ) -> None:
        """Select the stock-bound W once, before issuing its retained grant."""
        authority = self._successor_authority
        if authority is None:
            return
        if not self._lock.acquire(blocking=False):
            self._retained_poisoned = True
            raise ledger.Refused("retained successor appointment reentered the bridge")
        try:
            if self._retained_selected:
                self._retained_poisoned = True
                raise ledger.Refused("retained successor appointment is unavailable")
            self._retained_selected = True
            expected, binding = authority._claim(self, context)
            expected.require_transport(api)
            require(expected.live_base == live_base, "retained successor live target changed")
            ports = ExecutionPorts(expected.read, self.owner)
            execution = LocalExecution(expected.owner, expected.principal, ports, retained=expected)
            execution.require_current()
            require(
                not self._retained_poisoned and authority.receiver() is context,
                "retained successor changed during appointment",
            )
            self._retained_successor = _RetainedSuccessor(
                _AppointedExecution(execution, authority.receiver),
                expected,
                context,
                binding.observer,
                binding.settlement,
            )
        finally:
            self._lock.release()

    def require_route_receiver(
        self, route: ledger.Route, context: recovery.ServiceContext, /
    ) -> None:
        successor = self._successor_for(route)
        if successor is not None:
            observer = context.claim_observer
            require(
                not self._retained_poisoned
                and successor.appointment.execution.uses(successor.expectation.read, self.owner)
                and successor.context is context
                and successor.appointment.receiver() is context
                and observer is successor.observer
                and successor.observer.subject_settlement is successor.settlement,
                "retained successor receiver or reconciliation changed",
            )
            successor.appointment.execution.require_current()
            require(not self._retained_poisoned, "retained successor appointment was fenced")

    def require_route_transport(self, route: ledger.Route, api: core.GitHub, /) -> None:
        successor = self._successor_for(route)
        if successor is None:
            return
        successor.expectation.require_transport(api)

        from . import eligibility as core
        from .scoped_retry import _STOCK_ORDINARY

        predecessor = self._predecessor
        require(
            predecessor is not None
            and api is not predecessor.client()
            and api._ordinary_stock is None
            and api._ordinary_objects is None
            and core._ORDINARY_BLOB_VISIT.get() is None
            and _STOCK_ORDINARY.get() is None,
            "retained successor requires transport independent of the ordinary visit",
        )

    def _require_retained_grant(
        self, successor: _RetainedSuccessor, grant: subject.ScopedSubjectGrant, /
    ) -> None:
        execution = successor.appointment.execution
        require(
            grant.writer == execution.scope.proposer
            and grant.invocation == execution.invocation
            and grant.deadline == execution.scope.deadline
            and grant.live_base == successor.expectation.live_base
            and grant.preparation is not None
            and grant.preparation.publisher == successor.expectation.preparation
            and grant.settlement is successor.settlement,
            "retained grant differs from its independent appointment",
        )
        self.require_route_receiver(grant.route, successor.context)

    def require_route_grant(self, grant: subject.ScopedSubjectGrant, /) -> None:
        successor = self._successor_for(grant.route)
        if successor is not None:
            self._require_retained_grant(successor, grant)

    def _successor_for(self, route: ledger.Route) -> _RetainedSuccessor | None:
        return self._retained_successor if route is ledger.Route.RETAINED_ORIGINAL else None

    def route_issue_deadline(self, route: ledger.Route) -> float:
        successor = self._successor_for(route)
        if successor is not None:
            return successor.appointment.execution.scope.deadline
        return self.issue_deadline

    def uses_ordinary_pricing(self, route: ledger.Route) -> bool:
        return self.ordinary_only and self._successor_for(route) is None

    @property
    def minimum(self) -> ledger.Checkpoint:
        return self._minimum

    @property
    def issue_deadline(self) -> float:
        """The independent original monotonic deadline passed unchanged to issue."""
        return self._issue_deadline

    @property
    def ordinary_only(self) -> bool:
        return type(self._limits) is ledger.Limits and self._limits == subject.ORDINARY_LIMITS

    @property
    def bounded_ordinary(self) -> bool:
        appointed = self._appointed
        return (
            self._bounded_ordinary
            and appointed is not None
            and appointed.execution.supports_stock_transport()
        )

    @contextmanager
    def ordinary_blob_visit(self, api: core.GitHub, /) -> Generator[None]:
        """Appoint read-only acquisition for the protected caller's exact client."""
        from . import admission_job, fresh_binding
        from . import eligibility as core

        active = core._ORDINARY_BLOB_VISIT.get()
        if active is not None:
            active.invalidate()
            raise recovery.RecoveryRefused("immutable blob visit cannot be nested")
        appointed = self._appointed
        require(
            self._immutable_blob_batches
            and self.bounded_ordinary
            and appointed is not None
            and type(api) is core.GitHub
            and api.repository == core.PRODUCER_REPOSITORY,
            "immutable blobs lack the protected ordinary transport appointment",
        )
        assert appointed is not None
        execution = appointed.execution
        principal = execution.principal
        scope, writer = principal.scope, principal.scope.proposer.scope
        edge = scope.boundary
        numeric = fresh_binding.IDENTITIES[core.PRODUCER_REPOSITORY][0]
        require(
            execution.uses(self._auth, self.owner)
            and scope.retained is None
            and scope.deadline == self.issue_deadline
            and edge.minimum == self.minimum
            and edge.generation == self._generation
            and edge.branch == "main"
            and writer.repository == api.repository
            and writer.repository_id == numeric
            and writer.workflow == core.WORKFLOW_PATH
            and writer.workflow_id == admission_job.LISTENER_ID
            and writer.attempt == 1,
            "immutable blobs differ from the protected ordinary scope",
        )
        require(self._lock.acquire(blocking=False), "scoped bridge selection is busy")
        try:
            require(
                not self._selection_started and not self._blob_visit_started,
                "immutable blob visit was already appointed",
            )
            self._blob_visit_started = True
        finally:
            self._lock.release()
        # The owner chooses from its pre-service appointment without seeing the proposed client.
        try:
            reader = execution.ordinary_blob_reader()
        except ledger.Refused as error:
            raise recovery.RecoveryRefused(
                "immutable blob reader appointment is unavailable"
            ) from error
        owner = _visit_owner()

        def require_binding() -> None:
            if (
                _visit_owner() != owner
                or self._appointed is not appointed
                or execution.principal is not principal
                or not execution.uses(self._auth, self.owner)
                or api.repository != writer.repository
                or datetime.now(UTC) >= scope.expires
                or not reader.matches(execution, api)
            ):
                raise recovery.RecoveryRefused("immutable blobs lost the protected ordinary owner")

        def require_owner() -> None:
            try:
                execution.ordinary_blob_reader(expected=reader)
            except ledger.Refused as error:
                raise recovery.RecoveryRefused("immutable blob owner is unavailable") from error

        original = edge.original
        batches = core._OrdinaryBlobBatches(
            api,
            self,
            numeric,
            (
                writer.run,
                writer.attempt,
                writer.workflow_id,
                writer.caller_sha,
                writer.implementation,
            ),
            core.Candidate(
                original.base,
                original.tested,
                original.pr,
                original.source,
                "renovate[bot]",
                "Bot",
                "pull_request",
            ),
            (edge.original_run, edge.original_attempt),
            min(
                scope.deadline,
                time.monotonic() + (scope.expires - datetime.now(UTC)).total_seconds(),
            ),
            require_binding,
            require_owner,
            reader,
        )
        with core._ordinary_blob_visit(batches):
            yield

    def require_ordinary_transport(
        self,
        api: core.GitHub,
        receiver: recovery.ServiceContext,
        provider: subject.ScopedSubjectController,
        implementation: str,
    ) -> LocalExecution:
        appointed = self._appointed
        require(
            self.bounded_ordinary
            and appointed is not None
            and appointed.execution.uses(self._auth, self.owner)
            and appointed.receiver() is receiver,
            "bounded ordinary transport lacks the protected local appointment",
        )
        assert appointed is not None
        execution = appointed.execution
        principal = execution.principal
        scope = principal.scope
        require(
            scope.retained is None
            and scope.proposer.scope.implementation == implementation
            and scope.boundary.minimum == self.minimum
            and scope.boundary.generation == self._generation
            and scope.deadline == self.issue_deadline,
            "bounded ordinary transport differs from the protected owner scope",
        )
        settlement = retry_selection.require_subject_settlement(
            receiver, scope.boundary, scope.proposer.scope
        )
        challenge = secrets.token_hex(32)
        approved = execution.approve_stock_transport(challenge)
        require(
            type(approved) is ApprovedOrdinaryTransport
            and approved.challenge == challenge
            and approved.execution is execution
            and approved.principal is principal
            and execution.principal is principal
            and execution.uses(self._auth, self.owner)
            and appointed.receiver() is receiver
            and approved.api is api
            and approved.receiver is receiver
            and approved.provider is provider
            and approved.ports is self._ports
            and approved.implementation == implementation,
            "bounded ordinary transport lacks exact independent owner approval",
        )
        retry_selection.require_subject_settlement(
            receiver, scope.boundary, scope.proposer.scope, prior=settlement
        )
        return execution

    def require_priced_route(self, route: ledger.Route) -> None:
        if self.uses_ordinary_pricing(route):
            require(
                route is ledger.Route.ORDINARY, "ordinary reservation cannot price a retained route"
            )
        elif route is ledger.Route.ORDINARY:
            require(
                self._limits.before_claim.requests >= subject.ORDINARY_LIMITS.before_claim.requests
                and self._limits.before_reproof.requests - self._limits.before_confirmation.requests
                >= subject._ORDINARY_FINAL_REQUESTS,
                "generic ordinary reservation requires full price",
            )

    def _require_stock_price(
        self, grant: subject.ScopedSubjectGrant, proof: RouteProof
    ) -> core.GitHub:
        from .scoped_retry import _STOCK_ORDINARY, _OrdinaryProof

        visit = _STOCK_ORDINARY.get()
        appointed = self._appointed
        require(
            self.bounded_ordinary
            and appointed is not None
            and visit is not None
            and visit.approved
            and visit.execution is appointed.execution
            and visit.scoped.selection._bridge is self
            and type(visit.proof) is _OrdinaryProof
            and visit.proof.grant is grant
            and visit.initial is proof
            and appointed.execution.scope.proposer == grant.writer
            and appointed.execution.invocation == grant.invocation
            and appointed.execution.uses(self._auth, self.owner)
            and appointed.receiver() is visit.receiver,
            "bounded ordinary price lacks this independently approved stock proof",
        )
        assert visit is not None and appointed is not None
        appointed.execution.require_current()
        visit.require_reader()
        return visit.api

    def admission_quote(
        self, grant: subject.ScopedSubjectGrant, proof: RouteProof
    ) -> subject.ScopedAdmissionQuote:
        self.require_priced_route(grant.route)
        successor = self._successor_for(grant.route)
        if successor is not None:
            self._require_retained_grant(successor, grant)
            subject._check_route(grant, proof)
            return subject.ScopedAdmissionQuote(
                self._quote.setup, subject.RETAINED_LIMITS.before_claim
            )
        if self.ordinary_only:
            visit = subject._require_ordinary_admission(self, grant, proof)
            subject._check_route(grant, proof)
            if visit.limits == subject.BOUNDED_ORDINARY_LIMITS:
                self._require_stock_price(grant, proof)
            require(
                visit.limits == self._limits
                or (
                    self.bounded_ordinary
                    and visit.limits == subject.BOUNDED_ORDINARY_LIMITS
                    and visit.revalidate is not None
                ),
                "ordinary bridge received a different quote profile",
            )
            return subject.ScopedAdmissionQuote(self._quote.setup, visit.limits.before_claim)
        return self._quote

    @contextmanager
    def cold_retained_visit(self, visit: ColdRetainedVisit, /) -> Generator[None]:
        """Scope the optional pure quote and exactly one host attempt to this visit."""
        successor = self._retained_successor
        if not self._cold_enabled and (
            successor is None or successor.expectation.approve_cold is None
        ):
            yield
            return
        require(self._cold_scope.get() is None, "nested cold retained pricing is unavailable")
        require(type(visit) is ColdRetainedVisit, "cold retained pricing lacks an exact visit")
        window = _ColdWindow(visit, _visit_owner())
        window.token = self._cold_scope.set(window)
        try:
            yield
        finally:
            token = window.token
            window.token = None
            assert token is not None
            self._cold_scope.reset(token)

    def _active_cold_window(self) -> _ColdWindow | None:
        window = self._cold_scope.get()
        if window is None or window.owner != _visit_owner() or window.token is None:
            return None
        try:
            self._cold_scope.reset(window.token)
        except ValueError:
            return None
        # Restore the same binding immediately. This rotates only the private
        # context token, without recording a quote or changing any approval.
        window.token = self._cold_scope.set(window)
        return window

    def _matches_cold_visit(
        self,
        visit: ColdRetainedVisit,
        grant: subject.ScopedSubjectGrant,
        proof: RouteProof,
        limits: ledger.Limits,
    ) -> bool:
        if not (
            type(grant) is subject.ScopedSubjectGrant
            and type(proof) is RouteProof
            and type(limits) is ledger.Limits
            and limits == COLD_RETAINED_LIMITS
            and visit.grant is grant
            and visit.proof is proof
            and type(visit.meter) is RequestMeter
            and type(visit.issue_deadline) is float
            and type(grant.deadline) is float
            and visit.issue_deadline == grant.deadline == self.route_issue_deadline(grant.route)
            and grant.route is ledger.Route.RETAINED_ORIGINAL
            and grant.subject_boundary.minimum == self.minimum
        ):
            return False
        expiry = proof.retained_archive_expires_at
        if type(expiry) is not datetime or expiry.tzinfo is not UTC or expiry <= _utc_now():
            return False
        try:
            subject.live_deadline(grant)
            subject._check_route(grant, proof)
        except birth_proof.Refused:
            return False
        successor = self._successor_for(grant.route)
        if successor is None:
            approve = self._approve_cold_retained
        else:
            self._require_retained_grant(successor, grant)
            approve = successor.expectation.approve_cold
        if approve is None or approve(visit) is not True:
            return False
        if successor is not None:
            self._require_retained_grant(successor, grant)
        return callable(visit.revalidate) and visit.revalidate() is True

    def cold_retained_quote(
        self, grant: subject.ScopedSubjectGrant, proof: RouteProof, limits: ledger.Limits, /
    ) -> subject.ScopedAdmissionQuote | None:
        window = self._active_cold_window()
        if (
            window is None
            or window.attempted
            or not self._matches_cold_visit(window.visit, grant, proof, limits)
        ):
            return None
        return subject.ScopedAdmissionQuote(_COLD_RETAINED_SETUP, COLD_RETAINED_LIMITS.before_claim)

    def cold_retained_host(
        self,
        grant: subject.ScopedSubjectGrant,
        proof: RouteProof,
        deadline: float,
        meter: RequestMeter,
        limits: ledger.Limits,
        /,
    ) -> InitiatingScopedClaimHost | None:
        window = self._active_cold_window()
        require(
            window is not None and not window.attempted, "cold retained host lacks its unused visit"
        )
        assert window is not None
        window.attempted = True

        def revalidate() -> None:
            require(
                self._active_cold_window() is window
                and meter is window.visit.meter
                and self._matches_cold_visit(window.visit, grant, proof, limits),
                "cold retained price differs from the current exact visit",
            )

        revalidate()
        return self._host(grant, proof, deadline, meter, COLD_RETAINED_LIMITS, revalidate)

    def _authenticate(self, meter: RequestMeter) -> Selection | None:
        requested = self._request
        require(requested is not None, "scoped bridge has no pending route comparison")
        assert requested is not None
        grant, proof = requested.grant, requested.proof
        challenge = secrets.token_hex(32)
        successor = self._successor_for(grant.route)
        appointed = self._appointed if successor is None else successor.appointment
        receiver = None
        if self._local_selected:
            require(
                appointed is not None
                and (
                    appointed.execution.uses(self._auth, self.owner)
                    if successor is None
                    else appointed.execution.uses(successor.expectation.read, self.owner)
                ),
                "scoped bridge has no appointed local execution on its exact lifetime",
            )
            assert appointed is not None
            receiver = appointed.receiver()
            require(receiver is not None, "local execution lacks the exact live receiver")
            assert receiver is not None
            self.require_route_receiver(grant.route, receiver)
            retry_selection.require_subject_settlement(
                receiver, grant.subject_boundary, proof.scope, prior=grant.settlement
            )
            approval = appointed.execution.read_approval(
                challenge, receiver, meter, live_receiver=appointed.receiver
            )
        else:
            approval = self._auth(challenge, meter)
        if approval is None:
            return None
        require(type(approval) is ApprovedSelection, "protected selection approval is malformed")
        expected, selected = approval.grant, approval.selection
        require(
            type(expected) is subject.ScopedSubjectGrant
            and expected == grant
            and type(selected) is Selection
            and type(selected.proof) is RouteProof
            and selected.proof == proof
            and type(selected.deadline) is float
            and selected.deadline == expected.deadline == self.route_issue_deadline(grant.route)
            and selected.lineage == expected.lineage == self.minimum.lineage
            and expected.subject_boundary.minimum == self.minimum
            and expected.settlement.boundary == expected.subject_boundary
            and expected.settlement.receiver == proof.scope,
            "protected selection differs from the exact grant, minimum, writer or deadline",
        )
        expiry = selected.proof.retained_archive_expires_at
        if expected.route is ledger.Route.RETAINED_ORIGINAL:
            require(
                type(expiry) is datetime and expiry.tzinfo is UTC,
                "protected retained archive expiry is not exact UTC",
            )
        record, live = approval.record, approval.live
        require(
            type(record) is subject.ScopedSubjectRecord
            and type(live) is subject.VerifiedLiveSubject
            and type(record.catalog) is birth_proof.ProtectedCatalog
            and type(record.catalog.ordinary) is birth_proof.Route
            and record.digest == expected.authority_record == live.record
            and record.lineage == expected.lineage
            and record.catalog.generation == expected.birth.generation
            and record.catalog.revision == expected.birth.catalog_revision
            and record.catalog.subject == expected.birth.subject
            and record.catalog.ordinary.registration == expected.original_workflow_id
            and record.catalog.ordinary.reader == expected.original_reader
            and type(record.routes) is tuple
            and 0 < len(record.routes) <= len(subject._ROUTES)
            and all(
                type(route) is ledger.Route and route in subject._ROUTES for route in record.routes
            )
            and len(set(record.routes)) == len(record.routes)
            and expected.route in record.routes
            and (
                not self.uses_ordinary_pricing(expected.route)
                or record.routes == subject._ORDINARY_ENROLLED_ROUTES
            )
            and live.subject_boundary == expected.subject_boundary
            and live.route is expected.route
            and live.live_base == expected.live_base
            and live.writer == expected.writer
            and live.invocation == expected.invocation
            and live.original_attempt == expected.original_attempt
            and live.failure_proof == expected.failure_proof
            and live.graph_proof == expected.graph_proof
            and live.policy_proof == expected.policy_proof
            and live.protection_proof == expected.protection_proof
            and live.preparation == expected.preparation
            and birth_proof._utc(live.original_created_at)
            and live.original_created_at == expected.original_created_at
            and birth_proof._utc(live.writer_created_at)
            and live.writer_created_at == expected.writer_created_at
            and birth_proof._utc(live.expires_at)
            and subject._history_proof(
                record,
                live,
                expected.birth.excluded_restrictions,
                expected.settlement,
            )
            == expected.history_proof
            == proof.binding.history_proof,
            "protected history differs from the exact subject settlement",
        )
        exclusion = birth_proof.verify_subject_snapshot(
            record.catalog,
            live.birth,
            challenge,
            extra_base=live.live_base if live.route is ledger.Route.RETAINED_ORIGINAL else None,
        )
        require(
            exclusion == expected.birth, "protected birth exclusion differs from the exact grant"
        )
        subject._live_route(live, record.catalog, record.digest, record.lineage)
        admission = selected.admission
        require(
            type(admission) is ledger.Admission
            and admission.binding == proof.binding
            and admission.writer == expected.writer
            and admission.invocation == expected.invocation
            and admission.generation == expected.birth.generation
            and admission.deadline <= min(expected.expires_at, approval.live.expires_at)
            and not set(admission.binding.allowance_keys).intersection(
                expected.settlement.spent_aliases
            ),
            "protected admission differs from the writer, receipt or unspent aliases",
        )
        requested.until = min(requested.until, subject.live_deadline(expected))
        requested.tighten_expiry(
            min(live.expires_at, admission.deadline, admission.leaf_expires_at)
        )
        if requested.revalidate_price is not None:
            requested.revalidate_price()
        if appointed is not None:
            require(
                receiver is not None and appointed.receiver() is receiver,
                "local execution lacks the exact live receiver",
            )
            assert receiver is not None
            appointed.execution.authorize(approval, receiver, challenge)
        return selected

    def host(
        self,
        grant: subject.ScopedSubjectGrant,
        proof: RouteProof,
        deadline: float,
        meter: RequestMeter,
    ) -> InitiatingScopedClaimHost | None:
        require(
            self._cold_scope.get() is None,
            "full scoped host requires leaving cold retained pricing",
        )
        if self.ordinary_only:
            require(type(grant) is subject.ScopedSubjectGrant, "scoped bridge lacks an exact grant")
            self.require_priced_route(grant.route)
            if self._successor_for(grant.route) is not None:
                return self._host(grant, proof, deadline, meter, subject.RETAINED_LIMITS, None)
            visit = subject._require_ordinary_admission(self, grant, proof)
            return self._host(grant, proof, deadline, meter, visit.limits, visit.revalidate)
        return self._host(grant, proof, deadline, meter, self._limits, None)

    def _host(
        self,
        grant: subject.ScopedSubjectGrant,
        proof: RouteProof,
        deadline: float,
        meter: RequestMeter,
        limits: ledger.Limits,
        revalidate_price: Callable[[], None] | None,
    ) -> InitiatingScopedClaimHost | None:
        require(type(grant) is subject.ScopedSubjectGrant, "scoped bridge lacks an exact grant")
        self.require_priced_route(grant.route)
        successor = self._successor_for(grant.route)
        ordinary_client = None
        if successor is not None:
            require(
                (limits == subject.RETAINED_LIMITS and revalidate_price is None)
                or (
                    limits == COLD_RETAINED_LIMITS
                    and revalidate_price is not None
                    and self._active_cold_window() is not None
                ),
                "retained successor lacks its full price or stock cold enrollment",
            )
            self._require_retained_grant(successor, grant)
        elif self.ordinary_only:
            visit = subject._require_ordinary_admission(self, grant, proof, meter=meter)
            if limits == subject.BOUNDED_ORDINARY_LIMITS:
                ordinary_client = self._require_stock_price(grant, proof)
            require(
                visit.limits == limits
                and visit.revalidate is revalidate_price
                and (
                    limits == self._limits
                    or (
                        self.bounded_ordinary
                        and limits == subject.BOUNDED_ORDINARY_LIMITS
                        and revalidate_price is not None
                    )
                ),
                "ordinary host differs from its quoted profile",
            )
        subject._check_route(grant, proof)
        require(
            type(deadline) is float
            and deadline == subject.live_deadline(grant)
            and grant.deadline == self.route_issue_deadline(grant.route)
            and grant.subject_boundary.minimum == self.minimum,
            "scoped bridge lacks the exact original deadline or authenticated minimum",
        )
        expiry = proof.retained_archive_expires_at
        if grant.route is ledger.Route.RETAINED_ORIGINAL:
            if type(expiry) is not datetime or expiry.tzinfo is not UTC:
                raise ledger.Refused("retained archive expiry is unavailable")
        else:
            require(expiry is None, "ordinary scoped proof contains a retained expiry")
        requested = _RequestedSelection(
            grant,
            proof,
            deadline,
            min(grant.expires_at, expiry or grant.expires_at),
            revalidate_price,
        )
        requested.tighten_expiry(requested.expiry)
        owner_meter = self.owner.meter(meter)
        owner_reserve = owner_meter.require_headroom
        assert owner_reserve is not None

        def remaining() -> float:
            owner_meter.check_deadline()
            left = min(
                requested.until - time.monotonic(),
                (requested.expiry - _utc_now()).total_seconds(),
            )
            require(left > 0, "scoped bridge authorization expired")
            return left

        def check() -> None:
            remaining()

        def charge() -> float:
            remaining()
            return min(owner_meter.charge(), remaining())

        def reserve(cost: ledger.Cost) -> None:
            require(
                remaining() > cost.seconds, "scoped bridge authorization cannot cover its quote"
            )
            owner_reserve(cost)

        live_meter = RequestMeter(charge, check, reserve)
        cost = self._quote
        reserve(
            ledger.Cost(
                cost.setup.requests + limits.before_claim.requests,
                cost.setup.seconds + limits.before_claim.seconds,
            )
        )
        tail = _plus(self._bounds.scoped.admission, limits.before_claim)
        setup = _Setup(live_meter, self._entry, tail, deadline).meter()
        require(self._lock.acquire(blocking=False), "scoped bridge selection is busy")
        appointed = self._appointed if successor is None else successor.appointment
        try:
            self._selection_started = True
            self._request = requested
            try:
                selected = self.owner.refresh_selection(setup)
            finally:
                self._request = None
            if selected is None:
                return None
            sender = self.owner.controller.route(selected, limits)
            if revalidate_price is not None:
                revalidate_price()
            receiver = None
            if appointed is not None:
                receiver = appointed.receiver()
                appointed.execution.check(selected.admission, receiver)
                setup.check_deadline()
                require(
                    appointed.receiver() is receiver,
                    "local execution lacks the exact live receiver",
                )
            self.owner.controller.enroll(selected, setup)
            setup.check_deadline()
            if self._retained_successor_enabled and ordinary_client is not None:
                require(
                    self._predecessor is None and type(receiver) is recovery.ServiceContext,
                    "optimized predecessor lacks its original receiver or is already recorded",
                )
                assert receiver is not None
                key = secrets.token_bytes(32)
                self._predecessor = _OrdinaryPredecessor(
                    self.owner,
                    selected.admission,
                    ref(ordinary_client),
                    ref(receiver),
                    key,
                    digest(key, ordinary_client.token.encode(), "sha256"),
                )
        except sqlite3.Error as error:
            if appointed is not None:
                appointed.execution.fence()
            raise OSError("protected scoped enrollment reply is unavailable") from error
        except BaseException:
            if appointed is not None:
                appointed.execution.fence()
            raise
        finally:
            self._lock.release()
        return _LiveHost(
            sender,
            meter,
            live_meter,
            _Setup(
                live_meter,
                self._bounds.scoped.admission,
                limits.before_claim,
                requested.until,
            ),
            selected,
            self.owner,
            appointed,
        )


@dataclass(frozen=True)
class RetainedScope:
    preparation: str
    publisher: ledger.RunScope
    artifact: int
    archive_expires_at: datetime


@dataclass(frozen=True)
class LocalScope:
    proposer: ledger.Writer
    boundary: retry_cutover.SubjectBoundary
    expires: datetime
    deadline: float
    retained: RetainedScope | None = None

    @property
    def slot(self) -> str:
        # Keep the canonical original's slot across writer, path and lineage changes.
        return f"{self.proposer.scope.repository_id}-{self.boundary.original_run}"


@dataclass(frozen=True)
class Principal:
    scope: LocalScope
    boot: bytes
    invocation: str


@dataclass(frozen=True)
class Reply:
    challenge: str
    proof: bytes


@dataclass(frozen=True)
class Visit:
    selection: Selection
    receiver: recovery.ServiceContext
    observer: object
    settlement: retry_cutover.SubjectSettlement
    bridge_challenge: str

    def require_receiver(self) -> None:
        observer = self.receiver.claim_observer
        require(
            observer is not None
            and observer is self.observer
            and observer.subject_settlement is self.settlement
            and (self.receiver.run_id, self.receiver.attempt)
            == (self.settlement.receiver.run, self.settlement.receiver.attempt)
            and datetime.now(UTC)
            < min(observer.deadline, self.settlement.expires_at, self.selection.admission.deadline)
            and time.monotonic() < self.settlement.visit_deadline
            and self.receiver.can_effect is False
            and self.receiver.can_prepare is False,
            "local assignment no longer has the exact receiver and admission",
        )
        retry_selection.require_subject_settlement(
            self.receiver, self.settlement.boundary, self.settlement.receiver, prior=self.settlement
        )


def bind_visit(
    principal: Principal,
    approved: ApprovedSelection,
    receiver: recovery.ServiceContext,
    bridge_challenge: str,
) -> Visit:
    require(type(approved) is ApprovedSelection, "local protected approval is malformed")
    grant, selected = approved.grant, approved.selection
    admitted, boundary = selected.admission, principal.scope.boundary
    require(
        grant.writer == admitted.writer == principal.scope.proposer
        and selected.proof.scope == principal.scope.proposer.scope
        and grant.invocation == admitted.invocation == principal.invocation,
        "local assignment proposer or invocation differs",
    )
    require(
        grant.subject_boundary == boundary
        and approved.record.digest == selected.proof.cutover == boundary.record
        and admitted.generation == boundary.generation
        and selected.lineage == boundary.minimum.lineage
        and selected.deadline == grant.deadline == principal.scope.deadline
        and datetime.now(UTC)
        < admitted.deadline
        <= admitted.leaf_expires_at
        <= principal.scope.expires,
        "local assignment boot floor, generation or lease differs",
    )
    retained = principal.scope.retained
    route = ledger.Route.ORDINARY if retained is None else ledger.Route.RETAINED_ORIGINAL
    require(
        admitted.binding == selected.proof.binding
        and admitted.binding.route is grant.route is route
        and admitted.binding.original == boundary.original
        and admitted.binding.original_run == boundary.original_run
        and admitted.binding.original_attempt == boundary.original_attempt
        and admitted.binding.original_workflow_id == boundary.original_workflow
        and admitted.binding.target_branch == boundary.branch
        and approved.live.birth.challenge == bridge_challenge,
        "local assignment original, route or protected challenge differs",
    )
    if retained is not None:
        (receipt,) = admitted.binding.receipts
        # Stock R verification pins the repository and registered workflow to
        # this exact W scope. The receipt and retained target identify R itself.
        publisher = replace(
            admitted.writer.scope,
            caller_sha=admitted.binding.live_base,
            implementation=receipt.reader,
            run=receipt.publisher_run,
            attempt=receipt.publisher_attempt,
        )
        require(
            grant.preparation is not None
            and grant.preparation.prepared
            == admitted.binding.preparation
            == receipt.proof
            == retained.preparation
            and publisher == retained.publisher
            and receipt.artifact == retained.artifact
            and selected.proof.retained_archive_expires_at == retained.archive_expires_at
            and datetime.now(UTC) < retained.archive_expires_at,
            "local assignment retained preparation, receipt or archive lease differs",
        )
    settlement = retry_selection.require_subject_settlement(
        receiver, boundary, admitted.writer.scope, prior=grant.settlement
    )
    observer = receiver.claim_observer
    assert observer is not None
    return Visit(selected, receiver, observer, settlement, bridge_challenge)


class ExecutionOwner(Protocol):
    """Trusted, in-process channel. All operations must be bounded and I/O-free.

    The owner authenticates the launcher, boot, current exclusive allocation,
    proposer, scope, and fresh challenge independently. It refuses revoked or
    stale evidence, and verifies the whole immutable visit and exact live
    receiver against its independently retained expected view. The reply is
    opaque here; only this installed owner can authenticate it.
    """

    def require_current(self, execution: LocalExecution, /) -> Principal: ...

    def challenge(self, execution: LocalExecution, visit: Visit, /) -> str:
        """Bind an independent nonce to this authenticated stock read."""
        ...

    def answer(self, execution: LocalExecution, challenge: str, visit: Visit, /) -> Reply: ...

    def verify(
        self, execution: LocalExecution, reply: Reply, challenge: str, visit: Visit, /
    ) -> Reply: ...


class RetainedExecutionOwner(ExecutionOwner, Protocol):
    """Use the staged slot's allocation as the retained invocation's withdrawal state."""

    def retained_allocation(self, principal: Principal, /) -> RetainedOwnerAllocation | None:
        """Return the allocation already held for this exact principal, without I/O."""
        ...


class StockTransportOwner(ExecutionOwner, Protocol):
    """Optional independent appointment evidence for the dedicated stock transport."""

    def approve_stock_transport(
        self, execution: LocalExecution, challenge: str, /
    ) -> ApprovedOrdinaryTransport | None:
        """Independently attest the exact dedicated host, transport and adapters."""
        ...

    def ordinary_blob_reader(self, execution: LocalExecution, /) -> OrdinaryBlobReader | None:
        """Return the pre-established reader. This and require_current perform no I/O."""
        ...


@dataclass(frozen=True)
class ExecutionPorts:
    """Only trusted host code may bind these handles from the same stock bridge."""

    read: AuthenticateSelection
    lifetime: local.ScopedLifetime


@dataclass(frozen=True)
class _RetainedExpectation:
    """One protected host's staged W and its independent approval source."""

    authority: RetainedSuccessorAuthority
    approval_source: object
    owner: ExecutionOwner
    principal: Principal
    api: core.GitHub
    live_base: str
    preparation: ledger.RunScope
    read: AuthenticateSelection
    approve_cold: Callable[[ColdRetainedVisit], bool] | None
    process: tuple[int, int, object | None]
    key: bytes = field(repr=False)
    credential: bytes = field(repr=False)

    def matches_bearer(self, value: str) -> bool:
        return compare_digest(digest(self.key, value.encode(), "sha256"), self.credential)

    def require_client(self, api: core.GitHub, /) -> None:
        from . import eligibility as core

        require(
            self.process == _visit_owner()
            and type(api) is core.GitHub
            and api is self.api
            and api.repository == self.principal.scope.proposer.scope.repository
            and self.matches_bearer(f"Bearer {api.token}"),
            "retained successor lost its independently appointed transport",
        )

    def require_transport(self, api: core.GitHub, /) -> None:
        self.authority._require_current(self)
        self.require_client(api)


@dataclass(frozen=True)
class _RetainedReceiver:
    context: recovery.ServiceContext
    observer: retry_selection._ClaimObserver
    settlement: retry_cutover.SubjectSettlement

    def matches(self) -> bool:
        return (
            self.context.claim_observer is self.observer
            and self.observer.subject_settlement is self.settlement
            and self.observer.visit is not None
            and self.observer.visit() is self.context
            and (self.context.run_id, self.context.attempt)
            == (self.settlement.receiver.run, self.settlement.receiver.attempt)
            and self.context.can_effect is False
            and self.context.can_prepare is False
            and self.context.retry_accounting is None
        )

    def lease(self, scope: LocalScope) -> tuple[float, datetime]:
        retained = scope.retained
        assert retained is not None
        return (
            min(scope.deadline, self.settlement.visit_deadline),
            min(
                scope.expires,
                retained.archive_expires_at,
                self.observer.deadline,
                self.settlement.expires_at,
            ),
        )

    def is_current(self, scope: LocalScope) -> bool:
        deadline, expires = self.lease(scope)
        return self.matches() and _utc_now() < expires and time.monotonic() < deadline


@dataclass(frozen=True, eq=False, slots=True)
class RetainedOwnerAllocation:
    """The host owner's withdrawal capability for one retained slot."""

    _authority: RetainedSuccessorAuthority = field(repr=False)

    def is_current(self) -> bool:
        return os.getpid() == self._authority._process and not self._authority._revoked

    def withdraw(self) -> None:
        self._authority.revoke()


class RetainedSuccessorAuthority:
    """One owner-held staging slot, installed before dispatch and unavailable to routes."""

    def __init__(self) -> None:
        self._process = os.getpid()
        self._lock = RLock()
        self._bridge: ScopedLocalHostBridge | None = None
        self._expected: _RetainedExpectation | None = None
        self._claimed: _RetainedExpectation | None = None
        self._receiver: _RetainedReceiver | None = None
        self._used = False
        self._revoked = False
        self._send_started = False
        self._send_committed = False
        self._owner_allocation = RetainedOwnerAllocation(self)

    @property
    def owner_allocation(self) -> RetainedOwnerAllocation:
        return self._owner_allocation

    @contextmanager
    def _ordered(self) -> Generator[None]:
        require(self._lock.acquire(blocking=False), "retained authority staging is busy")
        try:
            yield
        finally:
            self._lock.release()

    def _bind(self, bridge: ScopedLocalHostBridge, /) -> None:
        with self._ordered():
            require(
                os.getpid() == self._process and self._bridge is None,
                "retained authority already bound",
            )
            self._bridge = bridge

    def _stage(
        self, expected: _RetainedExpectation, allocation: RetainedOwnerAllocation | None, /
    ) -> None:
        with self._ordered():
            require(
                allocation is self._owner_allocation,
                "retained owner lacks the slot's ordered withdrawal allocation",
            )
            require(
                os.getpid() == self._process
                and self._bridge is not None
                and not self._used
                and not self._revoked
                and self._expected is None
                and type(expected) is _RetainedExpectation
                and expected.authority is self,
                "retained authority staging is unavailable",
            )
            self._expected = expected

    def _for_receiver(self, bridge: ScopedLocalHostBridge, /) -> _RetainedExpectation:
        with self._ordered():
            require(
                os.getpid() == self._process and self._bridge is bridge and not self._revoked,
                "retained authority belongs to a different or revoked bridge",
            )
            if self._receiver is not None:
                self.revoke()
                raise ledger.Refused("retained successor receiver cannot be replaced")
            expected = self._expected
            require(
                not self._used and expected is not None,
                "retained successor lacks the protected host expectation",
            )
            assert expected is not None
            return expected

    def _publish_receiver(
        self,
        bridge: ScopedLocalHostBridge,
        expected: _RetainedExpectation,
        binding: _RetainedReceiver,
        /,
    ) -> None:
        with self._ordered():
            require(
                self._bridge is bridge
                and not self._revoked
                and not self._used
                and self._expected is expected
                and self._receiver is None
                and binding.is_current(expected.principal.scope)
                and not self._revoked,
                "retained successor receiver changed before binding",
            )
            self._receiver = binding

    def receiver(self) -> recovery.ServiceContext | None:
        """Read the slot as the protected approval's pure receiver accessor."""
        expected = self._claimed or self._expected
        binding = self._receiver
        if (
            not self._revoked
            and expected is not None
            and expected.process == _visit_owner()
            and binding is not None
        ):
            if binding.is_current(expected.principal.scope) and not self._revoked:
                return binding.context
            self.revoke()
        return None

    def revoke(self) -> None:
        """Order withdrawal against the local send without retracting a committed send."""
        require(os.getpid() == self._process, "retained authority revocation is process-owned")
        # A foreign thread waits only for local state, never for a provider or
        # owner callback. Reentrant withdrawal can mark the decision immediately.
        with self._lock:
            self._revoked = True
            self._receiver = None

    def _commit_send(
        self,
        expected: _RetainedExpectation,
        execution: LocalExecution,
        window: core._RetryPostWindow,
        bearer: str,
        /,
    ) -> float:
        from . import eligibility as core

        # No owner, opener or protected read runs inside this ordering.
        with self._ordered():
            if self._send_started:
                if not self._send_committed:
                    self.revoke()
                raise ledger.Refused("retained send was already attempted")
            self._send_started = True
            bridge, binding, selected = self._bridge, self._receiver, execution.selected
            require(
                not self._revoked
                and self._claimed is expected
                and bridge is not None
                and not bridge._retained_poisoned
                and binding is not None
                and execution.principal is expected.principal
                and execution._retained is expected
                and execution.uses(expected.read, bridge.owner)
                and selected is not None
                and selected.proof.binding.route is ledger.Route.RETAINED_ORIGINAL
                and core._RETAINED_RETRY_WINDOW.get() is window
                and execution.consumed_stock_cutoff(window, selected.proof, binding.context, None),
                "retained send lacks the exact live consumed cutoff",
            )
            assert bridge is not None and binding is not None
            api = window.client
            expected.require_client(api)
            require(
                expected.matches_bearer(bearer) and binding.matches(),
                "retained send lost its appointed credential or receiver",
            )
            deadline, expires = binding.lease(expected.principal.scope)
            work = api._scheduled_work
            if work is not None:
                require(
                    not work.deferred and api.requests < work.request_limit,
                    "retained send lost its scheduled work budget",
                )
                deadline = min(deadline, work.deadline)
            expires = min(expires, window.expires_at)
            deadline = min(deadline, api.deadline, window.deadline)
            # Project the UTC limit from the earlier monotonic sample so
            # time spent sampling or pausing is never added to the lease.
            sampled = time.monotonic()
            deadline = min(deadline, sampled + (expires - _utc_now()).total_seconds())
            timeout = min(core.MAX_API_SOCKET_SECONDS, deadline - time.monotonic())
            require(
                not self._revoked and self._receiver is binding and not bridge._retained_poisoned,
                "retained receiver was revoked before send commitment",
            )
            require(0 < timeout, "retained retry authorization expired before send commitment")
            self._send_committed = True
            return timeout

    def _release(self, api: core.GitHub, /) -> None:
        expected = self._claimed or self._expected
        if expected is not None and expected.api is api:
            self.revoke()

    def _claim(
        self, bridge: ScopedLocalHostBridge, context: recovery.ServiceContext, /
    ) -> tuple[_RetainedExpectation, _RetainedReceiver]:
        with self._ordered():
            require(
                os.getpid() == self._process and self._bridge is bridge and not self._used,
                "retained authority belongs to a different or consumed bridge",
            )
            self._used = True
            expected, binding = self._expected, self._receiver
            require(
                expected is not None and binding is not None and self.receiver() is context,
                "retained successor lacks the live stock receiver",
            )
            assert expected is not None and binding is not None
            self._claimed = expected
            self._expected = None
            return expected, binding

    def _require_current(self, expected: _RetainedExpectation, /) -> None:
        bridge = self._bridge
        require(
            os.getpid() == self._process
            and self._claimed is expected
            and self.receiver() is not None
            and bridge is not None
            and not bridge._retained_poisoned,
            "retained host expectation is unavailable or fenced",
        )


class LocalExecution:
    """One process, protected approval, two stock witnesses and one stock cutoff."""

    def __init__(
        self,
        owner: ExecutionOwner,
        principal: Principal,
        ports: ExecutionPorts | None,
        *,
        retained: _RetainedExpectation | None = None,
    ) -> None:
        require(
            type(principal) is Principal
            and type(principal.scope) is LocalScope
            and type(principal.scope.proposer) is ledger.Writer
            and type(principal.scope.boundary) is retry_cutover.SubjectBoundary
            and birth_proof._utc(principal.scope.expires)
            and type(principal.scope.deadline) is float
            and math.isfinite(principal.scope.deadline)
            and type(principal.boot) is bytes
            and bool(principal.boot)
            and birth_proof._sha(principal.invocation, 64),
            "local execution appointment is malformed",
        )
        self._owner = owner
        self._principal = principal
        self._ports = ports
        self._retained = retained
        self._process = os.getpid()
        self._lock = Lock()
        self._consumed = False
        self._read_started = False
        self._approval: ApprovedSelection | None = None
        self._receiver: recovery.ServiceContext | None = None
        self._live_receiver: Callable[[], recovery.ServiceContext | None] | None = None
        self._bridge_challenge: str | None = None
        self._approval_meter: RequestMeter | None = None
        self._visit: Visit | None = None
        self._challenge: str | None = None
        self.attestation: Reply | None = None
        self._decision: local._Initiation | None = None
        self._ack: ledger.ClaimAck | None = None
        self._first: ledger.VerifiedClaim | None = None
        self._final: ledger.VerifiedClaim | None = None
        self._cutoff: local._Initiation | None = None
        self._cutoff_blobs: core._OrdinaryBlobBatches | None = None
        self._cutoff_reader: OrdinaryBlobReader | None = None
        self._window: core._RetryPostWindow | None = None
        self._consumed_stock_window: core._RetryPostWindow | None = None

    @property
    def owner(self) -> ExecutionOwner:
        return self._owner

    @property
    def principal(self) -> Principal:
        return self._principal

    @property
    def scope(self) -> LocalScope:
        return self.principal.scope

    @property
    def invocation(self) -> str:
        return self.principal.invocation

    @property
    def selected(self) -> Selection | None:
        return self._visit.selection if self._visit is not None else None

    def __reduce__(self) -> Never:
        raise ledger.Refused("local execution cannot be serialized")

    def fence(self) -> None:
        self._consumed = True

    @contextmanager
    def _operation(self) -> Generator[None]:
        # A callback that reenters and swallows the refusal still fences the
        # outer operation. Failed and ambiguous boundaries never re-arm.
        if not self._lock.acquire(blocking=False):
            self.fence()
            raise ledger.Refused("local execution operation is already in progress")
        try:
            yield
        except BaseException:
            self.fence()
            raise
        finally:
            self._lock.release()

    def _require_live_receiver(self) -> None:
        if self._live_receiver is not None:
            require(
                self._live_receiver() is self._receiver,
                "local execution lacks the exact live receiver",
            )
            require(not self._consumed, "local execution is fenced")

    def _current(self) -> None:
        require(os.getpid() == self._process, "local execution belongs to another process")
        require(not self._consumed, "local execution is fenced")
        self._require_live_receiver()
        principal = self.principal
        retained_transport = self._retained
        if retained_transport is not None:
            retained_transport.require_transport(retained_transport.api)
        current = self.owner.require_current(self)
        if retained_transport is not None:
            retained_transport.require_transport(retained_transport.api)
        self._require_live_receiver()
        require(
            type(current) is Principal and current is principal and self.principal is principal,
            "local owner channel is unavailable",
        )
        scope = principal.scope
        retained = scope.retained
        now = datetime.now(UTC)
        require(not self._consumed, "local execution is fenced")
        require(
            now < scope.expires
            and (retained is None or now < retained.archive_expires_at)
            and time.monotonic() < scope.deadline,
            "local execution appointment has expired",
        )

    def require_current(self) -> None:
        with self._operation():
            self._current()

    def _stock_approval(
        self,
    ) -> Callable[[LocalExecution, str], ApprovedOrdinaryTransport | None] | None:
        approval = getattr(self.owner, "approve_stock_transport", None)
        return approval if callable(approval) else None

    def supports_stock_transport(self) -> bool:
        return self._stock_approval() is not None

    def ordinary_blob_reader(
        self, *, expected: OrdinaryBlobReader | None = None
    ) -> OrdinaryBlobReader:
        with self._operation():
            self._current()
            reader = self._read_ordinary_blob_reader(expected)
            self._current()
            return reader

    def _read_ordinary_blob_reader(self, expected: OrdinaryBlobReader | None) -> OrdinaryBlobReader:
        read = getattr(self.owner, "ordinary_blob_reader", None)
        require(callable(read), "local owner has no protected immutable reader appointment")
        assert callable(read)
        reader = read(self)
        require(
            type(reader) is OrdinaryBlobReader
            and reader.execution is self
            and reader.principal is self.principal
            and (expected is None or reader is expected),
            "local owner did not retain the exact immutable reader appointment",
        )
        assert type(reader) is OrdinaryBlobReader
        return reader

    def approve_stock_transport(self, challenge: str) -> ApprovedOrdinaryTransport | None:
        with self._operation():
            self._current()
            approve = self._stock_approval()
            require(approve is not None, "local owner has no stock transport approval capability")
            assert approve is not None
            approved = approve(self, challenge)
            self._current()
            return approved

    def consumed_stock_cutoff(
        self,
        window: core._RetryPostWindow,
        proof: RouteProof,
        receiver: recovery.ServiceContext,
        blobs: core._OrdinaryBlobBatches | None,
    ) -> bool:
        """Read the exact consumed sink. The caller still owns the transport deadline."""
        visit, cutoff = self._visit, self._cutoff
        return (
            self._consumed
            and self._consumed_stock_window is window is self._window
            and self._cutoff_blobs is blobs
            and (blobs is None or self._cutoff_reader is blobs.reader)
            and visit is not None
            and visit.receiver is receiver is self._receiver
            and cutoff is not None
            and cutoff is self._decision
            and cutoff.consumed is True
            and cutoff.selection is visit.selection
            and cutoff.selection.proof == proof
        )

    def uses(self, read: AuthenticateSelection, lifetime: local.ScopedLifetime, /) -> bool:
        ports = self._ports
        return type(ports) is ExecutionPorts and ports.read is read and ports.lifetime is lifetime

    def _approve_before_deadline(self, meter: RequestMeter) -> None:
        meter.check_deadline()
        self._require_live_receiver()
        require(not self._consumed, "local execution is fenced")

    def read_approval(
        self,
        challenge: str,
        receiver: recovery.ServiceContext | None,
        meter: RequestMeter,
        *,
        live_receiver: Callable[[], recovery.ServiceContext | None] | None = None,
    ) -> ApprovedSelection | None:
        """Bind the stock receiver slot for this read and all later owner callbacks."""
        with self._operation():
            require(not self._consumed, "local execution is fenced")
            ports = self._ports
            require(
                not self._read_started
                and type(ports) is ExecutionPorts
                and type(ports.lifetime) is local.ScopedLifetime
                and type(receiver) is recovery.ServiceContext
                and birth_proof._sha(challenge, 64),
                "local protected approval is unavailable",
            )
            assert ports is not None and receiver is not None
            self._read_started = True
            self._receiver, self._live_receiver = receiver, live_receiver
            self._current()
            approved = ports.read(challenge, meter)
            self._current()
            visit = (
                None
                if approved is None
                else bind_visit(self.principal, approved, receiver, challenge)
            )
            meter.check_deadline()
            self._current()
            self._approve_before_deadline(meter)
            if approved is None:
                self.fence()
                return None
            assert visit is not None
            visit.require_receiver()
            self._approval, self._bridge_challenge = approved, challenge
            self._approval_meter = meter
            return approved

    def authorize(
        self,
        approved: ApprovedSelection,
        receiver: recovery.ServiceContext,
        bridge_challenge: str,
        challenge: str | None = None,
    ) -> None:
        with self._operation():
            self._current()
            meter = self._approval_meter
            require(
                self._approval is not None
                and meter is not None
                and self._visit is None
                and self._bridge_challenge == bridge_challenge,
                "local challenge was unavailable or already attempted",
            )
            assert meter is not None
            visit = bind_visit(self.principal, approved, receiver, bridge_challenge)
            require(
                approved is self._approval and receiver is self._receiver,
                "local protected approval or receiver differed from the current read",
            )
            self._approve_before_deadline(meter)
            if challenge is None:
                challenge = self.owner.challenge(self, visit)
                self._current()
                visit.require_receiver()
                self._approve_before_deadline(meter)
            require(
                birth_proof._sha(challenge, 64) and challenge != bridge_challenge,
                "local challenge was unavailable or already attempted",
            )
            reply = self.owner.answer(self, challenge, visit)
            self._current()
            self._verify(reply, challenge, visit)
            self._approve_before_deadline(meter)
            require(
                approved is self._approval and receiver is self._receiver,
                "local protected approval or receiver differed from the current read",
            )
            self._visit, self._challenge, self.attestation = visit, challenge, reply

    def _verify(self, reply: Reply, challenge: str, visit: Visit) -> None:
        require(
            type(reply) is Reply
            and reply.challenge == challenge
            and type(reply.proof) is bytes
            and bool(reply.proof),
            "local owner attestation integrity differs",
        )
        visit.require_receiver()
        proof = reply.proof
        authenticated = self.owner.verify(self, reply, challenge, visit)
        self._current()
        require(
            authenticated is reply and reply.challenge == challenge and reply.proof == proof,
            "local owner did not authenticate the exact reply",
        )
        visit.require_receiver()

    def _check(self, admitted: ledger.Admission, receiver: recovery.ServiceContext | None) -> None:
        self._current()
        visit, challenge, reply = self._visit, self._challenge, self.attestation
        require(
            visit is not None
            and reply is not None
            and challenge is not None
            and visit.selection.admission == admitted
            and receiver is visit.receiver,
            "local assignment no longer has the exact receiver and admission",
        )
        assert visit is not None and challenge is not None and reply is not None
        self._verify(reply, challenge, visit)
        require(
            self._visit is visit and self._challenge == challenge and self.attestation is reply,
            "local assignment no longer has the exact receiver and admission",
        )

    def check(self, admitted: ledger.Admission, receiver: recovery.ServiceContext | None) -> None:
        with self._operation():
            self._check(admitted, receiver)

    def witness(
        self,
        decision: local._Initiation,
        ack: ledger.ClaimAck,
        minimum: ledger.Checkpoint,
        challenge: str,
        evidence: ledger.VerifiedClaim,
        receiver: recovery.ServiceContext | None,
    ) -> None:
        """Bind each already verified stock witness to this invocation and decision."""
        with self._operation():
            require(type(evidence) is ledger.VerifiedClaim, "local execution lacks a stock witness")
            self._check(evidence.admission, receiver)
            require(
                type(decision) is local._Initiation
                and type(ack) is ledger.ClaimAck
                and decision.selection is self.selected
                and decision.consumed is False
                and type(minimum) is ledger.Checkpoint
                and minimum.covers(self.scope.boundary.minimum)
                and evidence.checkpoint.covers(minimum)
                and evidence.checkpoint.covers(evidence.charge.entry)
                and evidence.charge == ack.charge
                and evidence.writer_open is True
                and ledger.matches_admission(evidence.charge.request, evidence.admission)
                and birth_proof._sha(challenge, 64)
                and evidence.challenge == challenge,
                "local execution lacks an exact live debit witness",
            )
            if self._first is None:
                self._first, self._decision, self._ack = evidence, decision, ack
            else:
                require(
                    self._final is None
                    and self._decision is decision
                    and self._ack is ack
                    and minimum == self._first.checkpoint
                    and challenge != self._first.challenge,
                    "local execution lacks a fresh paired witness for this decision",
                )
                self._final = evidence

    def cutoff(
        self,
        decision: local._Initiation,
        witness: ledger.VerifiedClaim,
        receiver: recovery.ServiceContext,
        meter: RequestMeter,
        api: core.GitHub,
        *,
        blobs: core._OrdinaryBlobBatches | None = None,
    ) -> None:
        from . import eligibility as core

        with self._operation():
            require(type(witness) is ledger.VerifiedClaim, "local execution lacks a stock witness")
            self._check(witness.admission, receiver)
            ports = self._ports
            require(
                ports is not None
                and self._cutoff is None
                and decision is self._decision
                and witness is self._final
                and decision.selection is self.selected
                and decision.consumed is False,
                "local execution cutoff differs from the signed selection",
            )
            assert ports is not None
            window = core._RETAINED_RETRY_WINDOW.get()
            original_run = witness.admission.binding.original_run
            path = f"/repos/{api.repository}/actions/runs/{original_run}/rerun-failed-jobs"
            require(
                window is not None
                and window.client is api
                and api.repository == witness.admission.writer.scope.repository
                and window.path == path,
                "local execution requires the exact precharged transport window",
            )
            assert window is not None
            retained = self._retained
            if retained is not None:
                require(blobs is None, "retained cutoff encountered an ordinary blob visit")
                retained.require_transport(api)
            reader: OrdinaryBlobReader | None = None
            if blobs is not None:
                blobs.require_consumer_scope(api)
                appointed_reader = blobs.reader
                require(
                    type(appointed_reader) is OrdinaryBlobReader
                    and appointed_reader.matches(self, api),
                    "cutoff differs from the immutable reader",
                )
                assert type(appointed_reader) is OrdinaryBlobReader
                reader = appointed_reader
            self._check_transport(window)
            ports.lifetime.consume_initiation(decision, witness, meter)
            self._check(witness.admission, receiver)
            self._check_transport(window)
            require(
                decision.consumed is True and decision.selection is self.selected,
                "local execution lacks the stock ordered cutoff",
            )
            self._cutoff = decision
            self._cutoff_blobs, self._cutoff_reader = blobs, reader
            self._window = window

    @staticmethod
    def _check_transport(window: core._RetryPostWindow) -> None:
        from . import eligibility as core

        require(
            core._RETAINED_RETRY_WINDOW.get() is window,
            "local execution requires the exact precharged transport window",
        )
        window.client._retry_post_timeout(window)
        window.client.check_scheduled_work()

    def _commit_retained_send(self, window: core._RetryPostWindow, bearer: str, /) -> float:
        expected = self._retained
        require(expected is not None, "retained send lacks its appointment")
        assert expected is not None
        return expected.authority._commit_send(expected, self, window, bearer)

    def take_sink(self, receiver: recovery.ServiceContext | None) -> None:
        """Consume inside stock retry authorization, before its final timeout clamp."""
        with self._operation():
            cutoff, window = self._cutoff, self._window
            require(
                cutoff is not None
                and cutoff is self._decision
                and cutoff.consumed is True
                and cutoff.selection is self.selected
                and not self._consumed
                and window is not None,
                "local inert sink lacks the ordered cutoff",
            )
            assert cutoff is not None and window is not None
            self._check_transport(window)
            self._check(cutoff.selection.admission, receiver)
            self._check_transport(window)
            self._require_live_receiver()
            require(
                self._cutoff is cutoff
                and cutoff.consumed is True
                and cutoff.selection is self.selected,
                "local inert sink lacks the ordered cutoff",
            )
            blobs, reader = self._cutoff_blobs, self._cutoff_reader
            if blobs is not None:
                try:
                    require(
                        reader is not None and blobs.reader is reader,
                        "cutoff differs from the immutable reader",
                    )
                    assert reader is not None
                    blobs.require_consumer_scope(window.client)
                    # This is the last owner lookup. The accepted reader is
                    # linearized with the one-use sink before send commitment.
                    self._read_ordinary_blob_reader(reader)
                    require(not self._consumed, "local execution is fenced")
                    blobs.require_consumer_scope(window.client)
                    self._check_transport(window)
                except BaseException:
                    blobs.invalidate()
                    raise
            retained = self._retained
            if retained is not None:
                retained.require_transport(window.client)
                window.request_use.bind_retained_commit(self._commit_retained_send)
            self._consumed_stock_window = window
            self.fence()
