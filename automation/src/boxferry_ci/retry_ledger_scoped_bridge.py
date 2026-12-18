"""Inactive bridge from an independently approved scoped route to local custody."""

from __future__ import annotations

import math
import os
import secrets
import sqlite3
import time
from asyncio import current_task
from collections.abc import Callable, Generator
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock, get_ident
from typing import Protocol

from . import retry_accounting as ledger
from . import retry_ledger_local_custody as local
from . import retry_ledger_sqlite as disk
from . import retry_subject as birth_proof
from . import retry_subject_selection as subject
from .retry_ledger_records import Policy, require
from .retry_ledger_scoped import Bound, LiveScopedHost, Selection
from .retry_routes import QualifiedAdmission, RequestMeter, RouteProof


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


COLD_RETAINED_LIMITS = ledger.Limits(
    ledger.Cost(152, 87.5),
    ledger.Cost(134, 68.5),
    ledger.Cost(131, 65),
    ledger.Cost(5, 8),
    ledger.Cost(2, 4.5),
)
_COLD_RETAINED_SETUP = ledger.Cost(13, 14)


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
    ) -> None:
        self._sender, self._parent = sender, parent
        self._started = False
        self._ready = False
        self._setup = setup
        self._meter = RequestMeter(self._charge, meter.check_deadline, self._reserve)
        self._live = meter
        self._admission_meter: RequestMeter | None = None
        self._owner = owner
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
        return self._sender.observe_claim(request, self._meter)

    def claim(self, request: ledger.ClaimRequest) -> ledger.ClaimAck | None:
        if not self._ready:
            return None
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
            self._owner.consume_initiation(self._initiation, witness, self._meter)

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
        self._bounds, self._limits = bounds, limits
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

    def require_priced_route(self, route: ledger.Route) -> None:
        if self.ordinary_only:
            require(
                route is ledger.Route.ORDINARY, "ordinary reservation cannot price a retained route"
            )

    def admission_quote(
        self, grant: subject.ScopedSubjectGrant, proof: RouteProof
    ) -> subject.ScopedAdmissionQuote:
        self.require_priced_route(grant.route)
        if self.ordinary_only:
            subject._require_ordinary_admission(self, grant, proof)
            subject._check_route(grant, proof)
        return self._quote

    @contextmanager
    def cold_retained_visit(self, visit: ColdRetainedVisit, /) -> Generator[None]:
        """Scope the optional pure quote and exactly one host attempt to this visit."""
        if not self._cold_enabled:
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
            and visit.issue_deadline == grant.deadline == self.issue_deadline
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
        approve = self._approve_cold_retained
        return (
            approve is not None
            and approve(visit) is True
            and callable(visit.revalidate)
            and visit.revalidate() is True
        )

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
            and selected.deadline == expected.deadline == self.issue_deadline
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
            and (not self.ordinary_only or record.routes == subject._ORDINARY_ENROLLED_ROUTES)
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
        if self.ordinary_only:
            subject._require_ordinary_admission(self, grant, proof, meter=meter)
        subject._check_route(grant, proof)
        require(
            type(deadline) is float
            and deadline == subject.live_deadline(grant)
            and grant.deadline == self.issue_deadline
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
        try:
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
            self.owner.controller.enroll(selected, setup)
            setup.check_deadline()
        except sqlite3.Error as error:
            raise OSError("protected scoped enrollment reply is unavailable") from error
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
        )
