"""Bounded SQLite durability for the explicitly installed host ledger."""

from __future__ import annotations

import json
import math
import os
import sqlite3
import stat
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import retry_accounting as core
from .retry_ledger_records import (
    MAX_RECORD_BYTES,
    Policy,
    State,
    admission,
    encode,
    next_entry,
    request,
    require,
)
from .retry_routes import RequestMeter


@dataclass(frozen=True)
class Placement:
    journal: Path
    witness: Path
    repository_id: int
    genesis: core.Checkpoint
    max_entries: int
    requires_intent: bool = False
    scoped: bool = False

    def __post_init__(self) -> None:
        require(
            self.journal.is_absolute()
            and self.witness.is_absolute()
            and self.journal != self.witness
            and self.genesis.sequence == 0
            and type(self.repository_id) is int
            and self.repository_id > 0
            and type(self.max_entries) is int
            and self.max_entries > 0
            and type(self.requires_intent) is bool
            and type(self.scoped) is bool
            and (not self.scoped or self.requires_intent),
            "invalid ledger placement",
        )


@dataclass(frozen=True)
class Identity:
    device: int
    inode: int


@dataclass(frozen=True)
class Custody:
    """Externally pinned file identity and retained minimum."""

    journal: Identity
    witness: Identity
    minimum: core.Checkpoint


@dataclass(frozen=True)
class ControllerAuthority:
    """Protected, bounded local checks fixed when storage is constructed."""

    policy: Callable[[Policy], bool]
    enrollment: Callable[[core.Admission], bool]
    closure: Callable[[core.RunScope], bool]
    reservation: Callable[[core.RunScope], bool]
    recovery: Callable[[], bool]
    claim: Callable[[core.Admission, core.ClaimRequest], bool]
    scoped_claim: Callable[[str, core.Admission, core.ClaimRequest], bool] | None = None
    scoped_settlement: Callable[[core.CloseRecord], bool] | None = None
    scoped_enrollment: Callable[[core.Admission], bool] | None = None


def utc_now() -> datetime:
    return datetime.now(UTC)


def identity(path: Path) -> Identity:
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "ledger is not a regular file")
    return Identity(info.st_dev, info.st_ino)


class Connection:
    def __init__(self, path: Path, read_only: bool, meter: RequestMeter) -> None:
        timeout = meter.charge()
        require(
            type(timeout) in (float, int) and math.isfinite(timeout) and timeout > 0,
            "missing storage deadline",
        )
        self.deadline = time.monotonic() + timeout
        self.meter = meter
        mode = "ro" if read_only else "rw"
        self.db = sqlite3.connect(
            f"{path.as_uri()}?mode={mode}",
            uri=True,
            isolation_level=None,
            timeout=timeout,
        )
        self.db.set_progress_handler(lambda: int(time.monotonic() >= self.deadline), 1000)

    def remaining(self) -> float:
        self.meter.check_deadline()
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, "storage operation expired")
        return remaining

    def execute(self, query: str, values: tuple[Any, ...] = ()) -> sqlite3.Cursor:
        delay = min(2147483647, int(self.remaining() * 1000))
        self.db.execute(f"PRAGMA busy_timeout={delay}")
        cursor = self.db.execute(query, values)
        self.remaining()
        return cursor


@contextmanager
def opened(path: Path, expected: Identity, ro: bool, meter: RequestMeter) -> Generator[Connection]:
    require(identity(path) == expected, "ledger custody identity changed")
    db = Connection(path, ro, meter)
    try:
        require(identity(path) == expected, "ledger changed during open")
        db.remaining()
        require(
            db.execute("PRAGMA journal_mode").fetchone() == ("delete",),
            "ledger uses an unsupported journal mode",
        )
        if not ro:
            db.execute("PRAGMA synchronous=FULL")
        yield db
        require(identity(path) == expected, "ledger changed before returning proof")
        db.remaining()
    finally:
        db.db.close()


def initialize(
    location: Placement,
    authorize: Callable[[Placement], bool],
    meter: RequestMeter,
) -> Custody:
    """Explicit controller operation. Never used when reopening or qualifying a route."""
    require(authorize(location) is True, "ledger creation not independently authorized")
    paths = location.journal, location.witness
    require(all(not os.path.lexists(path) for path in paths), "ledger files already exist")
    identities = []
    for path in paths:
        meter.check_deadline()
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        identities.append(identity(path))
    journal_identity, witness_identity = identities
    for path, pin in zip(paths, identities, strict=True):
        with opened(path, pin, False, meter) as db:
            require(
                db.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",),
                "unsupported journal mode",
            )
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE origin (value TEXT NOT NULL)")
            db.execute("INSERT INTO origin VALUES (?)", (origin(location),))
            if path == location.journal:
                db.execute(
                    "CREATE TABLE events("
                    "seq INTEGER PRIMARY KEY, digest TEXT NOT NULL, body TEXT NOT NULL)"
                )
            else:
                db.execute(
                    "CREATE TABLE floor (seq INTEGER NOT NULL, digest TEXT NOT NULL, body TEXT)"
                )
                db.execute("INSERT INTO floor VALUES (0, ?, NULL)", (location.genesis.digest,))
            db.execute("COMMIT")
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        meter.check_deadline()
    return Custody(journal_identity, witness_identity, location.genesis)


def origin(location: Placement) -> str:
    fields = [
        "boxferry-local-retry-ledger-v1",
        location.repository_id,
        location.genesis.lineage,
        location.genesis.digest,
        location.max_entries,
    ]
    if location.requires_intent:
        fields.append("controller-intent")
    if location.scoped:
        fields.append("scoped-preclaim-v1")
    return encode(fields)


@dataclass(frozen=True)
class CommitIntent:
    """The exact event at the boundary of the first potentially durable commit."""

    previous: core.Checkpoint
    body: str
    entry: core.Checkpoint


class Storage:
    """The witness file is a write-ahead seal in separate supplied custody.

    A split commit fences ordinary reads and writes until an authorized
    controller replays the exact sealed record, without returning a claim ACK.
    """

    def __init__(
        self,
        location: Placement,
        pin: Custody,
        verify_custody: Callable[[Placement, Custody], bool],
        authority: ControllerAuthority,
        *,
        clock: Callable[[], datetime] = utc_now,
        prepare_commit: Callable[[CommitIntent], None] | None = None,
        retained_intent: Callable[[], CommitIntent | None] | None = None,
    ) -> None:
        require(
            (
                callable(prepare_commit) and callable(retained_intent)
                if location.requires_intent
                else prepare_commit is None and retained_intent is None
            ),
            "controller recovery hooks must be supplied together for controller placement",
        )
        self.__location, self.__pin, self.__verify_custody = location, pin, verify_custody
        self.__authority, self.__clock = authority, clock
        self.__prepare_commit = prepare_commit
        self.__retained_intent = retained_intent

    @property
    def location(self) -> Placement:
        """Return the placement bound to this instance's installed recovery ports."""
        return self.__location

    @property
    def pin(self) -> Custody:
        """Return the fixed custody pin. Reopen with a separately verified newer minimum."""
        return self.__pin

    @property
    def verify_custody(self) -> Callable[[Placement, Custody], bool]:
        return self.__verify_custody

    def trusted(self, meter: RequestMeter) -> None:
        meter.check_deadline()
        require(
            self.__pin.journal != self.__pin.witness
            and self.__verify_custody(self.__location, self.__pin) is True,
            "independent custody is unavailable",
        )
        meter.check_deadline()

    def _read_pair(
        self,
        journal: Connection,
        witness: Connection,
    ) -> tuple[State, core.Checkpoint, str | None]:
        value = origin(self.__location)
        for db in (journal, witness):
            require(
                db.execute("SELECT value FROM origin LIMIT 2").fetchall() == [(value,)],
                "ledger genesis differs",
            )
        state = State(
            self.__location.repository_id,
            [self.__location.genesis],
            scoped_intents=self.__location.scoped,
        )
        limit = self.__location.max_entries
        entries = journal.execute(
            "SELECT seq, digest, CASE WHEN length(body) <= ? THEN body END "
            "FROM events ORDER BY seq LIMIT ?",
            (MAX_RECORD_BYTES, limit + 1),
        )
        for sequence, digest, body in entries:
            require(
                type(sequence) is int and sequence <= limit and type(body) is str,
                "ledger exceeds proven cap",
            )
            state.apply(body, core.Checkpoint(sequence, digest, self.__location.genesis.lineage))
            journal.remaining()
        rows = witness.execute(
            "SELECT seq, digest, CASE WHEN length(body) <= ? THEN body END FROM floor LIMIT 2",
            (MAX_RECORD_BYTES,),
        ).fetchall()
        require(len(rows) == 1, "invalid independent seal")
        sequence, digest, body = rows[0]
        seal = core.Checkpoint(sequence, digest, self.__location.genesis.lineage)
        if seal == state.tip:
            if sequence:
                exact = journal.execute(
                    "SELECT body FROM events WHERE seq=?", (sequence,)
                ).fetchone()
                require(type(body) is str and exact == (body,), "independent seal content differs")
            else:
                require(body is None, "invalid genesis seal")
        return state, seal, body

    def load(self, journal: Connection, witness: Connection) -> State:
        """Read a matched pair. This path never replays a seal."""
        state, seal, _ = self._read_pair(journal, witness)
        require(seal == state.tip, "independent append fence and primary ledger disagree")
        require(state.includes(self.__pin.minimum), "ledger regressed below independent minimum")
        return state

    def snapshot(self, meter: RequestMeter) -> State:
        self.trusted(meter)
        with (
            opened(self.__location.journal, self.__pin.journal, True, meter) as journal,
            opened(self.__location.witness, self.__pin.witness, True, meter) as witness,
        ):
            journal.execute("BEGIN")
            witness.execute("BEGIN")
            return self.load(journal, witness)

    def set_policy(self, policy: Policy, meter: RequestMeter) -> core.Checkpoint:
        require(type(policy) is Policy, "invalid controller policy type")
        return self._append({"kind": "policy", "policy": policy.fields()}, meter)

    def enroll(self, approved: core.Admission, meter: RequestMeter) -> core.Checkpoint:
        require(type(approved) is core.Admission, "invalid enrollment type")
        return self._append({"kind": "admit", "admission": asdict(approved)}, meter)

    def reserve_scope(self, scope: core.RunScope, meter: RequestMeter) -> core.Checkpoint:
        require(type(scope) is core.RunScope, "invalid reservation type")
        return self._append({"kind": "reserve", "scope": asdict(scope)}, meter)

    def close_writer(self, scope: core.RunScope, meter: RequestMeter) -> core.CloseRecord:
        require(type(scope) is core.RunScope, "invalid closure type")
        return core.CloseRecord(
            scope, self._append({"kind": "close", "scope": asdict(scope)}, meter)
        )

    def claim(self, claim: core.ClaimRequest, meter: RequestMeter) -> core.ClaimAck:
        require(not self.__location.scoped, "scoped claims require controller readback")
        require(type(claim) is core.ClaimRequest, "invalid claim type")
        entry = self._append({"kind": "charge", "request": asdict(claim)}, meter)
        meter.check_deadline()
        require(self.__clock() < claim.deadline, "claim reply arrived after expiry")
        return core.ClaimAck(claim, entry)

    def scoped_intent(
        self, record: str, claim: core.ClaimRequest, meter: RequestMeter
    ) -> core.Checkpoint:
        require(
            self.__location.scoped and type(claim) is core.ClaimRequest,
            "invalid scoped intent placement or request",
        )
        return self._append({"kind": "intent", "record": record, "request": asdict(claim)}, meter)

    def scoped_debit(
        self, record: str, claim: core.ClaimRequest, meter: RequestMeter
    ) -> core.ChargeRecord:
        require(
            self.__location.scoped and type(claim) is core.ClaimRequest,
            "invalid scoped debit placement or request",
        )
        entry = self._append({"kind": "charge", "record": record, "request": asdict(claim)}, meter)
        return core.ChargeRecord(claim, entry)

    def scoped_settle(self, close: core.CloseRecord, meter: RequestMeter) -> core.Checkpoint:
        require(self.__location.scoped and type(close) is core.CloseRecord, "invalid scoped close")
        return self._append(
            {"kind": "settle", "scope": asdict(close.scope), "close": asdict(close.entry)}, meter
        )

    def _authorize(self, value: dict[str, Any], state: State, now: datetime) -> datetime | None:
        authority = self.__authority
        kind = value["kind"]
        if kind == "policy":
            allowed = authority.policy(Policy.read(value["policy"]))
        elif kind == "admit":
            # Use the same typed parser as replay, including the canonical times.
            approved = admission(json.loads(encode(value["admission"])))
            value["at"] = now
            allowed = authority.enrollment(approved)
            if self.__location.scoped:
                enrollment = authority.scoped_enrollment
                require(
                    allowed is True and enrollment is not None and enrollment(approved) is True,
                    "protected scoped enrollment unavailable at ordering",
                )
                require(
                    not state.spent.intersection(approved.binding.allowance_keys)
                    and not (state.intents.keys() - state.settled),
                    "scoped enrollment conflicts with an outstanding or spent allowance",
                )
                return min(approved.deadline, approved.leaf_expires_at)
        elif kind == "reserve":
            allowed = authority.reservation(core.RunScope(**value["scope"]))
        elif kind == "close":
            allowed = authority.closure(core.RunScope(**value["scope"]))
        elif kind in {"intent", "charge"}:
            claim = request(json.loads(encode(value["request"])))
            approved = state.approved(claim, now)
            require(authority.claim(approved, claim) is True, "claim authority unavailable")
            if self.__location.scoped:
                scoped = authority.scoped_claim
                require(
                    scoped is not None and scoped(value["record"], approved, claim) is True,
                    "protected scoped selection unavailable at ordering",
                )
            value["at"] = now
            return min(claim.deadline, approved.leaf_expires_at)
        elif kind == "settle":
            settlement = authority.scoped_settlement
            close = core.CloseRecord(
                core.RunScope(**value["scope"]), core.Checkpoint(**value["close"])
            )
            allowed = settlement is not None and settlement(close) is True
        else:
            raise core.Refused("unknown ledger action")
        require(allowed is True, "controller authority unavailable at ordering")
        return None

    def _append(self, value: dict[str, Any], meter: RequestMeter) -> core.Checkpoint:
        self.trusted(meter)
        with (
            opened(self.__location.journal, self.__pin.journal, False, meter) as journal,
            opened(self.__location.witness, self.__pin.witness, False, meter) as witness,
        ):
            journal.execute("BEGIN IMMEDIATE")
            witness.execute("BEGIN IMMEDIATE")
            state = self.load(journal, witness)
            expiry = self._authorize(value, state, self.__clock())
            if value["kind"] == "close":
                prior = state.closed.get(core.RunScope(**value["scope"]))
                if prior is not None:
                    return prior.entry
            # Preserve enough space to retire every admitted sender, even at
            # capacity. Controller can reserve a pending zero-leaf scope.
            live = (state.reserved | set(state.admitted)) - state.closed.keys()
            if value["kind"] == "admit":
                live.add(core.RunScope(**value["admission"]["writer"]["scope"]))
            elif value["kind"] == "reserve":
                live.add(core.RunScope(**value["scope"]))
            elif value["kind"] == "close":
                live.discard(core.RunScope(**value["scope"]))
            unsettled = state.intents.keys() - state.settled
            if value["kind"] == "intent":
                unsettled.add(core.RunScope(**value["request"]["writer"]["scope"]))
            elif value["kind"] == "settle":
                unsettled.discard(core.RunScope(**value["scope"]))
            body = encode(value)
            require(
                len(body) <= MAX_RECORD_BYTES
                and state.tip.sequence + 1 + len(live) + len(unsettled)
                <= self.__location.max_entries,
                "storage capacity or reserved closure space exhausted",
            )
            previous = state.tip
            entry = next_entry(previous, body)
            state.apply(body, entry)
            journal.execute(
                "INSERT INTO events VALUES (?, ?, ?)",
                (entry.sequence, entry.digest, body),
            )
            witness.execute(
                "UPDATE floor SET seq=?, digest=?, body=?", (entry.sequence, entry.digest, body)
            )
            # Seal the full approved record before the primary COMMIT.
            if expiry is not None:
                require(self.__clock() < expiry, "claim expired before sealing")
            journal.remaining()
            if self.__prepare_commit is not None:
                # The controller retains this before either database can commit.
                self.__prepare_commit(CommitIntent(previous, body, entry))
                journal.remaining()
                witness.remaining()
                if expiry is not None:
                    require(self.__clock() < expiry, "claim expired during commit preparation")
            witness.execute("COMMIT")
            journal.execute("COMMIT")
            if expiry is not None:
                require(self.__clock() < expiry, "claim reply arrived after expiry")
            return entry

    def recover(self, meter: RequestMeter) -> core.Checkpoint:
        """Replay a seal only under both write locks and independent custody."""
        self.trusted(meter)
        with (
            opened(self.__location.journal, self.__pin.journal, False, meter) as journal,
            opened(self.__location.witness, self.__pin.witness, False, meter) as witness,
        ):
            journal.execute("BEGIN IMMEDIATE")
            witness.execute("BEGIN IMMEDIATE")
            self.trusted(meter)
            require(
                self.__authority.recovery() is True,
                "controller recovery not independently authorized",
            )
            source = self.__retained_intent
            expected = None if source is None else source()
            if source is not None and type(expected) is not CommitIntent:
                raise core.Refused("controller recovery requires its exact retained intent")
            state, seal, body = self._read_pair(journal, witness)
            if expected is not None:
                require(
                    type(expected.previous) is core.Checkpoint
                    and type(expected.entry) is core.Checkpoint
                    and type(expected.body) is str
                    and state.includes(expected.previous)
                    and state.tip in (expected.previous, expected.entry)
                    and seal == expected.entry
                    and body == expected.body
                    and next_entry(expected.previous, expected.body) == expected.entry,
                    "durable readback differs from the exact retained intent",
                )
            replay = seal != state.tip
            if replay:
                if type(body) is not str or seal.sequence > self.__location.max_entries:
                    raise core.Refused("invalid independent replay seal")
                # apply verifies the full record, its next sequence and chained digest.
                state.apply(body, seal)
            require(
                state.includes(self.__pin.minimum), "ledger regressed below independent minimum"
            )
            witness.remaining()
            if replay:
                journal.execute(
                    "INSERT INTO events VALUES (?, ?, ?)", (seal.sequence, seal.digest, body)
                )
            journal.execute("COMMIT")
            return state.tip
