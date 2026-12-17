"""Opt-in custody for one new scoped producer on a trusted local host."""

from __future__ import annotations

import json
import math
import os
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from threading import Lock
from typing import Never

from . import retry_accounting as core
from . import retry_ledger_sqlite as disk
from .recovery import AccountingPreclaimDeferred, RecoveryRefused
from .retry_ledger_records import MAX_RECORD_BYTES, admission, encode, next_entry, request, require
from .retry_ledger_scoped import Anchor, Bound, Bounds, ScopedController, Selection
from .retry_routes import RequestMeter

# The lifetime factory burns the lineage even if initialization fails.
_issued: set[str] = set()
_issuance_lock = Lock()
_MAX_ANCHOR_BYTES = 8 * MAX_RECORD_BYTES


@dataclass(frozen=True)
class LocalPorts:
    """Installed controller inputs. Callbacks run inside the trusted host boundary."""

    authorize_new: Callable[[disk.Placement, Path, float, RequestMeter], bool]
    authenticate_selection: Callable[[RequestMeter], Selection | None]
    authority: disk.ControllerAuthority
    covers_senders: Callable[[core.RunScope, tuple[core.Writer, str] | None, RequestMeter], bool]


@dataclass(frozen=True)
class LocalBounds:
    creation_authority: Bound
    initialization_seconds: float
    selection_authority: Bound
    scoped: Bounds

    def __post_init__(self) -> None:
        Bound(3, self.initialization_seconds)
        require(
            self.scoped.selection.requests == 0
            and self.scoped.read.requests == 1
            and self.scoped.prepare.requests == 1
            and self.scoped.advance.requests == 3,
            "local custody bounds must price the exact physical connections",
        )


@dataclass(frozen=True)
class _Lifetime:
    pid: int
    deadline: float

    def meter(self, parent: RequestMeter) -> RequestMeter:
        def remaining() -> float:
            parent.check_deadline()
            left = self.deadline - time.monotonic()
            require(os.getpid() == self.pid and left > 0, "local custody lifetime ended")
            return left

        def check() -> None:
            remaining()

        def charge() -> float:
            check()
            return min(parent.charge(), remaining())

        def reserve(cost: core.Cost) -> None:
            headroom = parent.require_headroom
            if headroom is None or remaining() <= cost.seconds:
                raise core.Refused("local custody lacks protected headroom")
            headroom(cost)

        return RequestMeter(charge, check, reserve)


@dataclass(slots=True)
class _Initiation:
    selection: Selection
    consumed: bool = False

    def __reduce__(self) -> Never:
        raise core.Refused("local initiation cannot be persisted")


def _preflight(meter: RequestMeter, cost: Bound) -> RequestMeter:
    reserve = meter.require_headroom
    if reserve is None:
        raise core.Refused("local custody requires protected headroom")
    reserve(core.Cost(cost.requests, cost.seconds))
    return cost.within(meter)


def _selection_window(meter: RequestMeter, bound: Bound) -> RequestMeter:
    """Keep nested approval preflight inside the already priced selection window."""
    outer_reserve = meter.require_headroom
    if outer_reserve is None:
        raise core.Refused("local custody requires protected headroom")
    outer_reserve(core.Cost(bound.requests, bound.seconds))
    deadline = time.monotonic() + bound.seconds
    used = 0

    def remaining() -> float:
        meter.check_deadline()
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise AccountingPreclaimDeferred("qualified ledger window expired")
        return seconds

    def check() -> None:
        remaining()

    def charge() -> float:
        nonlocal used
        check()
        if used >= bound.requests:
            raise RecoveryRefused("qualified ledger hop limit exceeded")
        used += 1
        timeout = min(meter.charge(), remaining())
        if not 0 < timeout < math.inf:
            raise AccountingPreclaimDeferred("qualified ledger hop expired")
        return timeout

    def reserve(cost: core.Cost) -> None:
        require(type(cost) is core.Cost, "invalid nested selection cost")
        if cost.requests > bound.requests - used or cost.seconds >= remaining():
            raise core.Refused("nested selection lacks protected headroom")
        outer_reserve(cost)
        if cost.requests > bound.requests - used or cost.seconds >= remaining():
            raise core.Refused("nested selection lacks protected headroom")

    return RequestMeter(charge, check, reserve)


class _Custody:
    def __init__(
        self,
        placement: disk.Placement,
        pin: disk.Custody,
        path: Path,
        identity: disk.Identity,
        life: _Lifetime,
        ports: LocalPorts,
        bounds: LocalBounds,
    ) -> None:
        self.__placement, self.__path, self.__identity = placement, path, identity
        self.__life, self.__ports, self.__bounds = life, ports, bounds
        self.__expected = Anchor(pin, None)
        self.__lock = Lock()
        self.__selected: Selection | None = None
        self.__revoked: set[tuple[int, int, int]] = set()
        self.__blocked = False

    @contextmanager
    def _ordered(
        self, parent: RequestMeter, *, on_success: Callable[[], None] | None = None
    ) -> Generator[RequestMeter]:
        meter = self.__life.meter(parent)
        meter.check_deadline()
        require(self.__lock.acquire(blocking=False), "local custody ordering is busy")
        try:
            require(not self.__blocked, "local custody continuity is fenced")
            yield meter
            meter.check_deadline()
            if on_success is not None:
                on_success()
        finally:
            self.__lock.release()

    def _check(self, db: disk.Connection, expected: Anchor) -> None:
        rows = db.execute(
            "SELECT CASE WHEN length(body) <= ? THEN body END FROM anchor LIMIT 2",
            (_MAX_ANCHOR_BYTES,),
        ).fetchall()
        if rows != [(encode(asdict(expected)),)]:
            self.__blocked = True
            raise core.Refused("local custody differs from the independently retained anchor")

    def read(self, meter: RequestMeter) -> Anchor:
        with (
            self._ordered(meter) as hop,
            disk.opened(self.__path, self.__identity, True, hop) as db,
        ):
            self._check(db, self.__expected)
            return self.__expected

    def read_selection(self, meter: RequestMeter) -> Selection | None:
        with self._ordered(meter):
            return self.__selected

    def refresh_selection(self, meter: RequestMeter) -> Selection | None:
        window = _selection_window(self.__life.meter(meter), self.__bounds.selection_authority)
        value: Selection | None = None

        def publish() -> None:
            self.__selected = value

        with self._ordered(window, on_success=publish) as hop:
            self.__selected = None
            value = self.__ports.authenticate_selection(hop)
            hop.check_deadline()
            if value is not None:
                require(
                    type(value) is Selection
                    and value.lineage == self.__placement.genesis.lineage
                    and value.proof.scope.repository_id == self.__placement.repository_id
                    and value.proof.scope.slot not in self.__revoked
                    and time.monotonic() < value.deadline <= self.__life.deadline,
                    "protected source did not authenticate a current local selection",
                )
        return value

    def revoke(self, scope: core.RunScope, meter: RequestMeter) -> None:
        with self._ordered(meter):
            require(
                type(scope) is core.RunScope
                and scope.repository_id == self.__placement.repository_id,
                "revocation is outside this controller repository",
            )
            if (
                len(self.__revoked) >= self.__placement.max_entries
                and scope.slot not in self.__revoked
            ):
                self.__blocked = True
                self.__selected = None
                raise core.Refused("local custody revocation capacity exhausted")
            self.__revoked.add(scope.slot)
            if self.__selected is not None and self.__selected.proof.scope.slot == scope.slot:
                self.__selected = None

    def consume_initiation(
        self,
        initiation: _Initiation,
        witness: core.VerifiedClaim,
        meter: RequestMeter,
    ) -> None:
        """Order the precharged transport cutoff against revoke, without I/O."""
        order = self.__bounds.scoped.selection
        # The scoped client has already charged the POST before constructing its
        # request and opener. This ordered cutoff has elapsed-time cost only.
        window = order.within(meter)
        selected = initiation.selection

        def consume() -> None:
            require(
                time.monotonic() < selected.deadline
                and disk.utc_now()
                < min(selected.admission.deadline, selected.admission.leaf_expires_at),
                "local request initiation expired",
            )
            initiation.consumed = True

        with self._ordered(window, on_success=consume):
            require(not initiation.consumed, "local request initiation already consumed")
            require(
                self.__selected == selected, "protected selection revoked before request initiation"
            )
            require(
                self.__expected.pending is None
                and self.__expected.pin.minimum == witness.checkpoint
                and witness.admission == selected.admission
                and witness.writer_open is True
                and witness.checkpoint.covers(witness.charge.entry)
                and core.matches_admission(witness.charge.request, selected.admission),
                "local initiation lacks a current exact witnessed debit",
            )

    def _commit(self, db: disk.Connection, next_anchor: Anchor) -> None:
        body = encode(asdict(next_anchor))
        require(len(body.encode()) <= _MAX_ANCHOR_BYTES, "local anchor exceeds protected bound")
        changed = db.execute("UPDATE anchor SET body=?", (body,)).rowcount
        require(changed == 1, "local custody anchor row differs")
        # Retain the expected result before entering an ambiguous COMMIT. A later
        # exact match is readable. An old prefix cannot reset this expectation.
        self.__expected = next_anchor
        db.execute("COMMIT")
        self._check(db, next_anchor)

    def prepare(
        self, intent: disk.CommitIntent, meter: RequestMeter, *, selection: Selection | None = None
    ) -> bool:
        with (
            self._ordered(meter) as hop,
            disk.opened(self.__path, self.__identity, False, hop) as db,
        ):
            db.execute("BEGIN IMMEDIATE")
            prior = self.__expected
            self._check(db, prior)
            require(
                prior.pending is None
                and type(intent) is disk.CommitIntent
                and intent.previous == prior.pin.minimum
                and len(intent.body.encode()) <= MAX_RECORD_BYTES
                and next_entry(intent.previous, intent.body) == intent.entry,
                "local preparation lacks an exact current order",
            )
            event = json.loads(intent.body)
            kind = event["kind"]
            if kind in {"admit", "intent", "charge"}:
                if type(selection) is not Selection:
                    raise core.Refused("sender order lacks a protected selection")
                approved = selection.admission
                require(
                    selection == self.__selected
                    and time.monotonic() < selection.deadline
                    and disk.utc_now() < min(approved.deadline, approved.leaf_expires_at),
                    "protected selection revoked or expired at preparation",
                )
                exact = (
                    admission(event["admission"]) == approved
                    if kind == "admit"
                    else event["record"] == selection.proof.cutover
                    and core.matches_admission(request(event["request"]), approved)
                )
                require(exact, "ordered event differs from the protected selection")
            else:
                require(
                    selection is None and kind in {"policy", "reserve", "close", "settle"},
                    "unrecognized controller maintenance order",
                )
            self._commit(db, Anchor(prior.pin, intent))
            return True

    def advance(self, intent: disk.CommitIntent, meter: RequestMeter) -> Anchor:
        with (
            self._ordered(meter) as hop,
            disk.opened(self.__path, self.__identity, False, hop) as db,
        ):
            db.execute("BEGIN IMMEDIATE")
            prior = self.__expected
            self._check(db, prior)
            require(
                type(intent) is disk.CommitIntent and prior.pending == intent,
                "local advancement has no exact prepared intent",
            )

            def read_only(_unused: disk.CommitIntent) -> None:
                raise core.Refused("custody verification cannot prepare storage")

            storage = disk.Storage(
                self.__placement,
                prior.pin,
                lambda place, pin: place == self.__placement and pin == prior.pin,
                self.__ports.authority,
                prepare_commit=read_only,
                retained_intent=lambda: prior.pending,
            )
            state = storage.snapshot(self.__bounds.scoped.sqlite.within(hop))
            require(
                state.tip == intent.entry and state.includes(intent.previous),
                "local advancement lacks fresh matched ledger readback",
            )
            advanced = Anchor(replace(prior.pin, minimum=state.tip), None)
            self._commit(db, advanced)
            return advanced

    def covers_senders(
        self, scope: core.RunScope, leaf: tuple[core.Writer, str] | None, meter: RequestMeter
    ) -> bool:
        window = self.__life.meter(meter)
        window.check_deadline()
        result = self.__ports.covers_senders(scope, leaf, window)
        window.check_deadline()
        return result


@dataclass(frozen=True)
class ScopedLifetime:
    """Owner handles. Senders receive only the scoped live capability."""

    controller: ScopedController
    refresh_selection: Callable[[RequestMeter], Selection | None]
    revoke: Callable[[core.RunScope, RequestMeter], None]
    meter: Callable[[RequestMeter], RequestMeter]
    consume_initiation: Callable[[_Initiation, core.VerifiedClaim, RequestMeter], None]


def open_scoped_lifetime(
    placement: disk.Placement,
    anchor_path: Path,
    deadline: float,
    ports: LocalPorts,
    bounds: LocalBounds,
    meter: RequestMeter,
) -> ScopedLifetime:
    """Create fresh exclusive paths once. Continuity from an earlier process is unsupported."""
    require(
        placement.scoped
        and anchor_path.is_absolute()
        and anchor_path not in {placement.journal, placement.witness}
        and type(deadline) is float
        and math.isfinite(deadline),
        "invalid lifetime placement or deadline",
    )
    life = _Lifetime(os.getpid(), deadline)
    cost = bounds.creation_authority + Bound(3, bounds.initialization_seconds)
    window = _preflight(life.meter(meter), cost)
    require(
        not any(
            os.path.lexists(path) for path in (anchor_path, placement.journal, placement.witness)
        ),
        "local custody requires fresh exclusive paths",
    )
    creation = bounds.creation_authority.within(window)
    require(
        ports.authorize_new(placement, anchor_path, deadline, creation) is True,
        "new local custody series lacks independent authorization",
    )
    creation.check_deadline()
    lineage = placement.genesis.lineage
    require(_issuance_lock.acquire(blocking=False), "local custody issuance is busy")
    try:
        require(lineage not in _issued, "local custody lineage was already issued")
        _issued.add(lineage)
    finally:
        _issuance_lock.release()

    boot = Bound(3, bounds.initialization_seconds).within(window)
    fd = os.open(anchor_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    identity = disk.identity(anchor_path)
    pin = disk.initialize(placement, lambda actual: actual == placement, boot)
    with disk.opened(anchor_path, identity, False, boot) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE anchor (body TEXT NOT NULL)")
        db.execute("INSERT INTO anchor VALUES (?)", (encode(asdict(Anchor(pin, None))),))
        db.execute("COMMIT")
    parent = os.open(anchor_path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    boot.check_deadline()

    custody = _Custody(placement, pin, anchor_path, identity, life, ports, bounds)
    controller = ScopedController(
        placement,
        pin,
        custody,
        ports.authority,
        bounds.scoped,
        custody.read_selection,
        custody.covers_senders,
    )
    return ScopedLifetime(
        controller,
        custody.refresh_selection,
        custody.revoke,
        life.meter,
        custody.consume_initiation,
    )
