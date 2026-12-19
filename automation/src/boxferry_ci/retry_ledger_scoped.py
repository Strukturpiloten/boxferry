"""Inactive controller-owned preclaim and debit adapter for a scoped sender."""

from __future__ import annotations

import math
import os
import re
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from threading import RLock
from typing import Never, Protocol

from . import retry_accounting as core
from .retry_ledger import IndependentWitness, bounded_meter
from .retry_ledger_records import Policy, State, require
from .retry_ledger_sqlite import (
    CommitIntent,
    ControllerAuthority,
    Custody,
    Placement,
    Storage,
    utc_now,
)
from .retry_routes import QualifiedAdmission, RequestMeter, RouteProof

_DIGEST = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Anchor:
    pin: Custody
    pending: CommitIntent | None


class ProtectedCustody(Protocol):
    """External exclusive custody and durable, independently authenticated CAS.

    A read is fresh and complete for one controller lineage. Preparation records
    the exact intent before returning True. Advance replaces that same intent
    and old minimum with the exact next minimum durably and returns a fresh
    authenticated readback. A lost acknowledgement must remain discoverable or
    make read fail closed. With a selection, prepare must also compare that
    exact currently authorized selection, including its history commitment,
    atomically with the protected custody CAS. The provided prepare bound
    covers that comparison. No callback may issue unmetered I/O.
    """

    def read(self, meter: RequestMeter) -> Anchor | None: ...
    def prepare(
        self, intent: CommitIntent, meter: RequestMeter, *, selection: Selection | None = None
    ) -> bool: ...
    def advance(self, intent: CommitIntent, meter: RequestMeter) -> Anchor | None: ...


@dataclass(frozen=True)
class Selection:
    """Exact independently refreshed subject record and protected route."""

    proof: RouteProof
    admission: core.Admission
    lineage: str
    deadline: float


@dataclass(frozen=True)
class Bound:
    requests: int
    seconds: float

    def __post_init__(self) -> None:
        require(
            type(self.requests) is int
            and 0 <= self.requests < 10**20
            and type(self.seconds) in (float, int)
            and 0 < self.seconds < math.inf,
            "invalid scoped backend bound",
        )

    def __add__(self, other: Bound) -> Bound:
        return Bound(self.requests + other.requests, self.seconds + other.seconds)

    def within(self, meter: RequestMeter) -> RequestMeter:
        return bounded_meter(meter, self.seconds, self.requests)


@dataclass(frozen=True)
class Bounds:
    selection: Bound
    read: Bound
    prepare: Bound
    advance: Bound
    coverage: Bound
    sqlite_seconds: float  # each pair of connections, including locks and verification

    @property
    def sqlite(self) -> Bound:
        return Bound(2, self.sqlite_seconds)

    @property
    def admission(self) -> Bound:
        return self.selection + self.read + self.sqlite

    @property
    def anchored_write(self) -> Bound:
        return self.sqlite + self.prepare + self.sqlite + self.advance

    @property
    def write(self) -> Bound:
        return self.read + self.anchored_write

    @property
    def closed_read(self) -> Bound:
        return self.read + self.sqlite + self.coverage

    @property
    def live_write(self) -> Bound:
        return self.selection + self.write


def _preflight(meter: RequestMeter, cost: Bound) -> RequestMeter:
    reserve = meter.require_headroom
    if reserve is None:
        raise core.Refused("scoped adapter requires protected headroom")
    reserve(core.Cost(cost.requests, cost.seconds))
    return cost.within(meter)


class ScopedController:
    """A trusted host controller. Never expose its Storage handles to a sender."""

    def __init__(
        self,
        placement: Placement,
        identity: Custody,
        custody: ProtectedCustody,
        authority: ControllerAuthority,
        bounds: Bounds,
        read_selection: Callable[[RequestMeter], Selection | None],
        covers_senders: Callable[
            [core.RunScope, tuple[core.Writer, str] | None, RequestMeter], bool
        ],
        *,
        clock: Callable[[], core.datetime] = utc_now,
    ) -> None:
        require(placement.scoped, "scoped controller requires a separate scoped placement")
        self.__placement, self.__identity = placement, identity
        self.__custody, self.__authority, self.__bounds = custody, authority, bounds
        self.__read_selection, self.__coverage = read_selection, covers_senders
        self.__clock, self.__pid, self.__lock = clock, os.getpid(), RLock()
        self.__floor = identity.minimum

    def _validate_selection(self, selected: Selection) -> None:
        require(type(selected) is Selection, "invalid scoped selection")
        proof, admission = selected.proof, selected.admission
        require(
            type(proof) is RouteProof
            and type(admission) is core.Admission
            and selected.lineage == self.__placement.genesis.lineage
            and proof.scope.repository_id == self.__placement.repository_id
            and proof.scope.repository == "Strukturpiloten/boxferry"
            and proof.scope == admission.writer.scope
            and proof.binding == admission.binding
            and proof.binding.route in {core.Route.ORDINARY, core.Route.RETAINED_ORIGINAL}
            and _DIGEST.fullmatch(proof.cutover)
            and _DIGEST.fullmatch(proof.original_attempt_digest)
            and _DIGEST.fullmatch(proof.binding.history_proof)
            and type(selected.deadline) is float
            and math.isfinite(selected.deadline),
            "invalid scoped admission, lineage or route identity",
        )

    def route(self, selected: Selection, limits: core.Limits) -> LiveScopedHost:
        self._validate_selection(selected)
        bounds = self.__bounds
        pairs = (
            (limits.before_claim, limits.after_claim, bounds.live_write + bounds.live_write),
            (limits.after_claim, limits.before_reproof, bounds.admission),
            (limits.before_confirmation, limits.before_effect, bounds.admission),
        )
        require(
            limits.before_effect.requests >= 2
            and all(
                a.requests - b.requests >= cost.requests and a.seconds - b.seconds >= cost.seconds
                for a, b, cost in pairs
            ),
            "route limits omit scoped intent, debit or fresh witness cost",
        )
        return LiveScopedHost(self, selected, limits)

    def _anchor(self, meter: RequestMeter) -> Anchor:
        bounded = self.__bounds.read.within(meter)
        anchor = self.__custody.read(bounded)
        bounded.check_deadline()
        if (
            type(anchor) is not Anchor
            or type(anchor.pin) is not Custody
            or anchor.pin.journal != self.__identity.journal
            or anchor.pin.witness != self.__identity.witness
            or type(anchor.pin.minimum) is not core.Checkpoint
            or not anchor.pin.minimum.covers(self.__floor)
            or (
                anchor.pending is not None
                and (
                    type(anchor.pending) is not CommitIntent
                    or anchor.pending.previous != anchor.pin.minimum
                )
            )
        ):
            raise core.Refused("scoped custody is unavailable or regressed")
        return anchor

    def _storage(
        self,
        anchor: Anchor,
        meter: RequestMeter,
        prepared: list[CommitIntent],
        *,
        selected: Selection | None = None,
        settle: core.CloseRecord | None = None,
    ) -> Storage:
        def prepare(intent: CommitIntent) -> None:
            require(
                anchor.pending is None and not prepared and intent.previous == anchor.pin.minimum,
                "cannot prepare over uncertain scoped custody",
            )
            prepared.append(intent)
            bounded = self.__bounds.prepare.within(meter)
            require(
                self.__custody.prepare(intent, bounded, selection=selected) is True,
                "scoped prepare refused or ambiguous",
            )
            bounded.check_deadline()

        return Storage(
            self.__placement,
            anchor.pin,
            lambda place, pin: place == self.__placement and pin == anchor.pin,
            replace(
                self.__authority,
                scoped_claim=lambda record, approved, req: (
                    selected is not None
                    and record == selected.proof.cutover
                    and approved == selected.admission
                    and core.matches_admission(req, approved)
                ),
                scoped_settlement=lambda close: settle is not None and close == settle,
                scoped_enrollment=lambda approval: (
                    selected is not None and approval == selected.admission
                ),
            ),
            clock=self.__clock,
            prepare_commit=prepare,
            retained_intent=lambda: anchor.pending,
        )

    def _opened(self, meter: RequestMeter) -> Anchor:
        require(os.getpid() == self.__pid, "scoped custody is process-owned")
        anchor = self._anchor(meter)
        require(anchor.pending is None, "scoped ledger has an unresolved prepared event")
        return anchor

    def _selection(self, selected: Selection, meter: RequestMeter) -> None:
        bounded = self.__bounds.selection.within(meter)
        actual = self.__read_selection(bounded)
        require(
            type(actual) is Selection and actual == selected,
            "current protected scoped selection is different or unavailable",
        )
        bounded.check_deadline()

    def _live(self, selected: Selection, meter: RequestMeter) -> None:
        meter.check_deadline()
        require(
            time.monotonic() < selected.deadline
            and self.__clock()
            < min(selected.admission.deadline, selected.admission.leaf_expires_at),
            "scoped authorization expired",
        )

    def _live_meter(self, selected: Selection, meter: RequestMeter) -> RequestMeter:
        def remaining() -> float:
            self._live(selected, meter)
            return min(
                selected.deadline - time.monotonic(),
                (
                    min(selected.admission.deadline, selected.admission.leaf_expires_at)
                    - self.__clock()
                ).total_seconds(),
            )

        def check() -> None:
            require(remaining() > 0, "scoped authorization expired")

        def charge() -> float:
            check()
            timeout = min(meter.charge(), remaining())
            require(timeout > 0, "scoped authorization expired during hop")
            return timeout

        def reserve(cost: core.Cost) -> None:
            available = meter.require_headroom
            if available is None or remaining() <= cost.seconds:
                raise core.Refused("scoped authorization cannot cover its bounded path")
            available(cost)

        return RequestMeter(charge, check, reserve)

    def _snapshot(self, storage: Storage, meter: RequestMeter) -> State:
        state = storage.snapshot(self.__bounds.sqlite.within(meter))
        require(state.includes(self.__floor), "scoped history lost the confirmed minimum")
        return state

    def _confirm(
        self, storage: Storage, pin: Custody, intent: CommitIntent, meter: RequestMeter
    ) -> None:
        state = self._snapshot(storage, meter)
        require(
            state.tip == intent.entry and state.includes(intent.previous),
            "scoped committed event lacks fresh exact readback",
        )
        bounded = self.__bounds.advance.within(meter)
        advanced = self.__custody.advance(intent, bounded)
        require(
            type(advanced) is Anchor
            and advanced == Anchor(replace(pin, minimum=intent.entry), None),
            "scoped minimum advancement is ambiguous",
        )
        bounded.check_deadline()
        self.__floor = intent.entry

    def _order[T](
        self,
        meter: RequestMeter,
        operation: Callable[[Storage, RequestMeter], T],
        *,
        selected: Selection | None = None,
        settle: core.CloseRecord | None = None,
        anchor: Anchor | None = None,
    ) -> T:
        with self.__lock:
            if selected is not None:
                self._live(selected, meter)
                self._selection(selected, meter)
                self._live(selected, meter)
            anchor = self._opened(meter) if anchor is None else anchor
            prepared: list[CommitIntent] = []
            storage = self._storage(anchor, meter, prepared, selected=selected, settle=settle)
            writing = Bound(2, self.__bounds.sqlite_seconds + self.__bounds.prepare.seconds)
            result = operation(storage, writing.within(meter))
            if prepared:
                self._confirm(storage, anchor.pin, prepared[0], meter)
            else:
                if type(result) is not core.CloseRecord:
                    raise core.Refused("no durable scoped event was prepared")
                state = self._snapshot(storage, meter)
                require(
                    state.tip == anchor.pin.minimum and state.closed.get(result.scope) == result,
                    "idempotent close lacks exact current readback",
                )
            if selected is not None:
                self._live(selected, meter)
            return result

    def set_policy(self, policy: Policy, meter: RequestMeter) -> core.Checkpoint:
        return self._order(
            _preflight(meter, self.__bounds.write), lambda store, hop: store.set_policy(policy, hop)
        )

    def enroll(self, selected: Selection, meter: RequestMeter) -> core.Checkpoint:
        self._validate_selection(selected)
        return self._order(
            _preflight(self._live_meter(selected, meter), self.__bounds.live_write),
            lambda store, hop: store.enroll(selected.admission, hop),
            selected=selected,
        )

    def reserve(self, scope: core.RunScope, meter: RequestMeter) -> core.Checkpoint:
        """Reserve retirement space for the exact pending scope, including zero leaves."""
        return self._order(
            _preflight(meter, self.__bounds.write),
            lambda store, hop: store.reserve_scope(scope, hop),
        )

    def close(self, scope: core.RunScope, meter: RequestMeter) -> core.CloseRecord:
        return self._order(
            _preflight(meter, self.__bounds.write),
            lambda store, hop: store.close_writer(scope, hop),
        )

    def reconcile(self, meter: RequestMeter) -> core.Checkpoint:
        """Finish an independently retained exact event. Never supplies a live ACK."""
        bounds = self.__bounds
        window = _preflight(meter, bounds.read + bounds.sqlite + bounds.sqlite + bounds.advance)
        with self.__lock:
            require(os.getpid() == self.__pid, "scoped custody is process-owned")
            anchor = self._anchor(window)
            intent = anchor.pending
            if intent is None:
                raise core.Refused("no independently retained prepared event")
            storage = self._storage(anchor, window, [])
            require(
                storage.recover(bounds.sqlite.within(window)) == intent.entry,
                "wrong scoped replay result",
            )
            self._confirm(storage, anchor.pin, intent, window)
            return intent.entry

    def _closed_witness(self, meter: RequestMeter) -> tuple[Anchor, State, IndependentWitness]:
        anchor = self._opened(meter)
        state = self._snapshot(self._storage(anchor, meter, []), meter)
        require(state.tip == anchor.pin.minimum, "closed readback differs from retained minimum")

        def covered(scope: core.RunScope, leaf: tuple[core.Writer, str] | None) -> bool:
            coverage = self.__bounds.coverage.within(meter)
            result = self.__coverage(scope, leaf, coverage)
            coverage.check_deadline()
            return result

        return (
            anchor,
            state,
            IndependentWitness(lambda _meter: state, meter, covered, clock=self.__clock),
        )

    def read_closed(
        self,
        close: core.CloseRecord,
        minimum: core.Checkpoint,
        challenge: str,
        meter: RequestMeter,
        *,
        require_settled: bool = False,
    ) -> core.VerifiedClosed | None:
        """Read covered charges and, when requested, an already settled intent."""
        if type(minimum) is not core.Checkpoint:
            return None
        window = _preflight(meter, self.__bounds.closed_read)
        with self.__lock:
            _, state, witness = self._closed_witness(window)
            result = witness.verify_closed(close, minimum, challenge)
            if result is not None and require_settled:
                require(
                    close.scope not in state.intents or close.scope in state.settled,
                    "retained predecessor intent is not durably settled",
                )
            return result

    def settle(self, close: core.CloseRecord, meter: RequestMeter) -> tuple[core.ChargeRecord, ...]:
        """Resolve only an outstanding exact intent after verifying closed spend."""
        bounds = self.__bounds
        window = _preflight(meter, bounds.closed_read)
        with self.__lock:
            anchor, state, witness = self._closed_witness(window)
            charges = core.closed_charges(witness, close, anchor.pin.minimum)
            if charges is None:
                raise core.Refused("scoped settlement lacks exact filled or empty closure")
            if close.scope in state.intents and close.scope not in state.settled:
                self._order(
                    _preflight(meter, bounds.anchored_write),
                    lambda storage, hop: storage.scoped_settle(close, hop),
                    settle=close,
                    anchor=anchor,
                )
            return charges

    def _live_read[T](
        self,
        selected: Selection,
        meter: RequestMeter,
        extra: Bound | None,
        read: Callable[[Storage, RequestMeter, core.Checkpoint], T],
    ) -> T:
        bounds = self.__bounds
        live = self._live_meter(selected, meter)
        window = _preflight(live, bounds.admission if extra is None else bounds.admission + extra)
        with self.__lock:
            self._live(selected, window)
            self._selection(selected, window)
            anchor = self._opened(window)
            result = read(
                self._storage(anchor, window, []), bounds.sqlite.within(window), anchor.pin.minimum
            )
            self._live(selected, window)
            return result

    def _live_intent(
        self, selected: Selection, request: core.ClaimRequest, meter: RequestMeter
    ) -> None:
        self._order(
            _preflight(self._live_meter(selected, meter), self.__bounds.live_write),
            lambda store, hop: store.scoped_intent(selected.proof.cutover, request, hop),
            selected=selected,
        )

    def _live_debit(
        self, selected: Selection, request: core.ClaimRequest, meter: RequestMeter
    ) -> core.ChargeRecord:
        return self._order(
            _preflight(self._live_meter(selected, meter), self.__bounds.live_write),
            lambda store, hop: store.scoped_debit(selected.proof.cutover, request, hop),
            selected=selected,
        )


class LiveScopedHost:
    """The pair of ports supplied to scoped admission and the receiver preclaim."""

    def __init__(self, owner: ScopedController, selected: Selection, limits: core.Limits) -> None:
        self.__owner, self.__selection, self.__limits = owner, selected, limits
        self.__lock, self.__pid = RLock(), os.getpid()
        self.__meter: RequestMeter | None = None
        self.__attempted = False
        self.__ready: core.ClaimRequest | None = None
        self.__charge: core.ChargeRecord | None = None

    def __copy__(self) -> Never:
        raise core.Refused("scoped sender is a single live capability")

    def __deepcopy__(self, _memo: dict[int, object]) -> Never:
        raise core.Refused("scoped sender is a single live capability")

    def __reduce__(self) -> Never:
        raise core.Refused("scoped sender cannot be persisted")

    def admit(self, proof: RouteProof, meter: RequestMeter) -> QualifiedAdmission:
        with self.__lock:
            selected = self.__selection
            require(
                os.getpid() == self.__pid and self.__meter is None and proof == selected.proof,
                "scoped route is not this live admission",
            )

            def read(
                store: Storage, hop: RequestMeter, minimum: core.Checkpoint
            ) -> core.Checkpoint:
                state = store.snapshot(hop)
                scope = selected.admission.writer.scope
                require(
                    state.tip == minimum
                    and scope not in state.closed
                    and state.admitted.get(scope, {}).get(proof.binding.digest)
                    == selected.admission
                    and state.policy is not None
                    and state.policy.permits(selected.admission)
                    and not state.spent.intersection(proof.binding.allowance_keys)
                    and not (state.intents.keys() - state.settled),
                    "no current unspent scoped enrollment",
                )
                return state.tip

            try:
                checkpoint = self.__owner._live_read(
                    selected,
                    meter,
                    Bound(self.__limits.before_claim.requests, self.__limits.before_claim.seconds),
                    read,
                )
            except (OSError, sqlite3.Error) as error:
                raise core.Refused("scoped admission read is unavailable") from error
            self.__meter = meter
            return QualifiedAdmission(selected.admission, checkpoint, self.__limits, self, self)

    def observe_claim(self, request: core.ClaimRequest, meter: RequestMeter) -> bool:
        with self.__lock:
            require(
                os.getpid() == self.__pid
                and meter is self.__meter
                and not self.__attempted
                and core.matches_admission(request, self.__selection.admission),
                "scoped intent does not belong to this live receiver",
            )
            self.__attempted = True
            try:
                self.__owner._live_intent(self.__selection, request, meter)
            except (OSError, sqlite3.Error) as error:
                raise core.Refused("scoped intent outcome is unavailable") from error
            self.__ready = request
            return True

    def claim(self, request: core.ClaimRequest) -> core.ClaimAck | None:
        with self.__lock:
            meter = self.__meter
            if os.getpid() != self.__pid or meter is None or request != self.__ready:
                return None
            self.__ready = None
            try:
                charge = self.__owner._live_debit(self.__selection, request, meter)
            except (OSError, sqlite3.Error) as error:
                raise core.Refused("scoped debit outcome is unavailable") from error
            require(charge.request == request, "scoped debit differs from live request")
            self.__charge = charge
            return core.ClaimAck(request, charge.entry)

    def verify_claim(
        self, ack: core.ClaimAck, minimum: core.Checkpoint, challenge: str
    ) -> core.VerifiedClaim | None:
        with self.__lock:
            meter = self.__meter
            if os.getpid() != self.__pid or meter is None or self.__charge != ack.charge:
                return None

            def read(
                store: Storage, hop: RequestMeter, point: core.Checkpoint
            ) -> core.VerifiedClaim | None:
                def snapshot(grant: RequestMeter) -> State:
                    state = store.snapshot(grant)
                    require(state.tip == point, "scoped witness differs from retained minimum")
                    return state

                return IndependentWitness(snapshot, hop, lambda _scope, _leaf: False).verify_claim(
                    ack, minimum, challenge
                )

            try:
                return self.__owner._live_read(self.__selection, meter, None, read)
            except (OSError, sqlite3.Error):
                return None

    def close_writer(self, scope: core.RunScope) -> core.CloseRecord | None:
        return None

    def verify_closed(
        self, close: core.CloseRecord, minimum: core.Checkpoint, challenge: str
    ) -> core.VerifiedClosed | None:
        return None
