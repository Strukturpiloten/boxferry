"""Offline scoped host tests. The auxiliary database models protected custody."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import time
import unittest
from collections.abc import Callable, Generator
from contextlib import closing, contextmanager
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import test_retry_accounting as model

from boxferry_ci import eligibility, recovery
from boxferry_ci import retry_accounting as core
from boxferry_ci import retry_ledger_scoped as scoped
from boxferry_ci import retry_ledger_sqlite as disk
from boxferry_ci.retry_ledger_records import Policy, State, encode
from boxferry_ci.retry_routes import RequestMeter, RouteProof, request_meter


class FixtureCustody:
    """One metered connection per port. Deliberately not a hosted trust proof."""

    def __init__(self, path: Path, initial: disk.Custody) -> None:
        self.path, self.identity = path, initial
        self.drop_prepare = False
        self.drop_intent_advance = False
        self.drop_settle_advance = False
        self.revoke_selection_at_prepare = False
        self.after_advance: Callable[[disk.CommitIntent], None] | None = None
        with closing(sqlite3.connect(path, isolation_level=None)) as db:
            db.execute("CREATE TABLE anchor (minimum TEXT NOT NULL, pending TEXT, selection TEXT)")
            db.execute(
                "INSERT INTO anchor VALUES (?, NULL, NULL)", (encode(asdict(initial.minimum)),)
            )

    def set_selection(self, value: scoped.Selection) -> None:
        with closing(sqlite3.connect(self.path, isolation_level=None)) as db:
            db.execute("UPDATE anchor SET selection=?", (encode(asdict(value)),))

    def selection_matches(self, value: scoped.Selection, meter: RequestMeter) -> bool:
        with self.open(meter) as db:
            row = db.execute("SELECT selection FROM anchor").fetchone()
            return row == (encode(asdict(value)),)

    @contextmanager
    def open(self, meter: RequestMeter) -> Generator[sqlite3.Connection]:
        with closing(
            sqlite3.connect(self.path, isolation_level=None, timeout=meter.charge())
        ) as db:
            yield db
            meter.check_deadline()

    def read(self, meter: RequestMeter) -> scoped.Anchor:
        with self.open(meter) as db:
            raw, pending = db.execute("SELECT minimum, pending FROM anchor").fetchone()
            point = core.Checkpoint(**json.loads(raw))
            if pending is None:
                return scoped.Anchor(replace(self.identity, minimum=point), None)
            intent = json.loads(pending)
            return scoped.Anchor(
                replace(self.identity, minimum=point),
                disk.CommitIntent(
                    core.Checkpoint(**intent["previous"]),
                    intent["body"],
                    core.Checkpoint(**intent["entry"]),
                ),
            )

    def prepare(
        self,
        intent: disk.CommitIntent,
        meter: RequestMeter,
        *,
        selection: scoped.Selection | None = None,
    ) -> bool:
        with self.open(meter) as db:
            db.execute("BEGIN IMMEDIATE")
            if self.revoke_selection_at_prepare:
                db.execute("UPDATE anchor SET selection=NULL")
            selected = None if selection is None else encode(asdict(selection))
            changed = db.execute(
                "UPDATE anchor SET pending=? WHERE minimum=? AND pending IS NULL "
                "AND (? IS NULL OR selection=?)",
                (encode(asdict(intent)), encode(asdict(intent.previous)), selected, selected),
            ).rowcount
            db.execute("COMMIT")
        return changed == 1 and not self.drop_prepare

    def advance(self, intent: disk.CommitIntent, meter: RequestMeter) -> scoped.Anchor | None:
        with self.open(meter) as db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute(
                "UPDATE anchor SET minimum=?, pending=NULL WHERE minimum=? AND pending=?",
                (
                    encode(asdict(intent.entry)),
                    encode(asdict(intent.previous)),
                    encode(asdict(intent)),
                ),
            ).rowcount
            db.execute("COMMIT")
            raw, pending = db.execute("SELECT minimum, pending FROM anchor").fetchone()
        if self.after_advance is not None:
            self.after_advance(intent)
        if (
            changed != 1
            or pending is not None
            or (self.drop_intent_advance and json.loads(intent.body)["kind"] == "intent")
            or (self.drop_settle_advance and json.loads(intent.body)["kind"] == "settle")
        ):
            return None
        return scoped.Anchor(
            replace(self.identity, minimum=core.Checkpoint(**json.loads(raw))), None
        )


class ScopedHostTests(unittest.TestCase):
    def setUp(self) -> None:
        self.make_controller(64)

    def make_controller(self, max_entries: int) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name)
        self.now = datetime.now(UTC)
        self.hops = 0
        self.meter = RequestMeter(self.charge, lambda: None, lambda _cost: None)
        self.place = disk.Placement(
            home / "journal",
            home / "witness",
            model.SCOPE.repository_id,
            core.Checkpoint(0, "0" * 64, "9" * 64),
            max_entries,
            requires_intent=True,
            scoped=True,
        )
        self.pin = disk.initialize(self.place, lambda _place: True, self.meter)
        self.custody = FixtureCustody(home / "protected", self.pin)
        self.selected: scoped.Selection | None = None
        self.covered = True
        self.coverage: list[tuple[core.RunScope, tuple[core.Writer, str] | None]] = []
        unit = scoped.Bound(1, 1)
        self.bounds = scoped.Bounds(unit, unit, unit, unit, unit, 2)
        self.limits = core.Limits(
            core.Cost(55, 60),
            core.Cost(35, 40),
            core.Cost(28, 30),
            core.Cost(12, 18),
            core.Cost(2, 3),
        )
        self.authority = disk.ControllerAuthority(
            lambda _value: True,
            lambda _value: True,
            lambda _value: True,
            lambda _value: True,
            lambda: True,
            lambda _admitted, _request: True,
        )
        self.controller = scoped.ScopedController(
            self.place,
            self.pin,
            self.custody,
            self.authority,
            self.bounds,
            self.current,
            self.cover,
            clock=lambda: self.now,
        )
        self.controller.set_policy(Policy(model.GENERATION), self.meter)

    def charge(self) -> float:
        self.hops += 1
        return 2.0

    def current(self, meter: RequestMeter) -> scoped.Selection | None:
        selected = self.selected
        if selected is not None and self.custody.selection_matches(selected, meter):
            return selected
        return None

    def cover(
        self, scope: core.RunScope, leaf: tuple[core.Writer, str] | None, meter: RequestMeter
    ) -> bool:
        meter.charge()
        self.coverage.append((scope, leaf))
        return self.covered

    def choose(self, run: int = 100, *, enroll: bool = True) -> scoped.Selection:
        scope = replace(model.SCOPE, run=run)
        approval = core.Admission(
            core.Writer(scope, run + 100),
            f"{run:064x}",
            model.binding(),
            model.GENERATION,
            self.now + timedelta(seconds=130),
            self.now + timedelta(seconds=140),
        )
        current = scoped.Selection(
            RouteProof(scope, approval.binding, "c" * 64, "a" * 64),
            approval,
            self.pin.minimum.lineage,
            time.monotonic() + 120,
        )
        self.selected = current
        self.custody.set_selection(current)
        if enroll:
            self.controller.enroll(current, self.meter)
        return current

    def durable(self) -> tuple[scoped.Anchor, bytes, bytes]:
        return (
            self.custody.read(self.meter),
            self.place.journal.read_bytes(),
            self.place.witness.read_bytes(),
        )

    def request(self, selected: scoped.Selection, nonce: str = "f") -> core.ClaimRequest:
        value = selected.admission
        return core.ClaimRequest(
            value.writer,
            value.invocation,
            nonce * 64,
            value.binding.digest,
            value.binding.allowance_keys,
            value.deadline,
            value.generation,
        )

    def admit(self, selected: scoped.Selection) -> scoped.LiveScopedHost:
        host = self.controller.route(selected, self.limits)
        qualified = host.admit(selected.proof, self.meter)
        self.assertIs(qualified.ledger, host)
        self.assertIs(qualified.witness, host)
        return host

    def test_exact_intent_then_real_claim_and_two_fresh_witnesses(self) -> None:
        selected = self.choose()
        host = self.controller.route(selected, self.limits)
        before = self.hops
        qualified = host.admit(selected.proof, self.meter)
        self.assertEqual(self.hops - before, 4)
        self.assertIs(qualified.ledger, host)
        self.assertIsNone(host.claim(self.request(selected)))
        staged: list[core.ClaimRequest] = []

        class Receiver:
            def claim(_self, request: core.ClaimRequest) -> core.ClaimAck | None:
                staged.append(request)
                before_intent = self.hops
                self.assertTrue(host.observe_claim(request, self.meter))
                self.assertEqual(self.hops - before_intent, 8)
                return host.claim(request)

            def close_writer(_self, scope: core.RunScope) -> core.CloseRecord | None:
                return host.close_writer(scope)

        session = core.ClaimSession(
            Receiver(),
            qualified.witness,
            qualified.admission,
            qualified.checkpoint,
            core.Budget(selected.deadline, time.monotonic, lambda: self.now, lambda: 60),
            qualified.limits,
            enabled=True,
        )
        before = self.hops
        session.claim()
        self.assertEqual(self.hops - before, 20)
        before = self.hops
        session.consume(lambda: selected.proof.binding)
        self.assertEqual(self.hops - before, 4)
        self.assertEqual(len(staged), 1)
        self.assertIsNone(host.claim(staged[0]))
        close = self.controller.close(selected.proof.scope, self.meter)
        self.covered = False
        with self.assertRaises(core.Refused):
            self.controller.settle(close, self.meter)
        self.covered = True
        debits = self.controller.settle(close, self.meter)
        self.assertEqual(tuple(debit.request for debit in debits), tuple(staged))
        before = self.durable()
        with self.assertRaisesRegex(core.Refused, "outstanding or spent"):
            self.choose(101)
        self.assertEqual(self.durable(), before)

    def test_lost_intent_reply_blocks_alternate_then_exact_empty_can_settle(self) -> None:
        selected = self.choose()
        host = self.admit(selected)
        self.custody.drop_intent_advance = True
        original = self.request(selected)
        with self.assertRaisesRegex(core.Refused, "minimum advancement"):
            host.observe_claim(original, self.meter)
        self.assertIsNone(host.claim(original))
        with self.assertRaises(core.Refused):
            host.observe_claim(self.request(selected, "d"), self.meter)
        self.custody.drop_intent_advance = False
        before = self.durable()
        with self.assertRaisesRegex(core.Refused, "outstanding or spent"):
            self.choose(101)
        self.assertEqual(self.durable(), before)
        close = self.controller.close(selected.proof.scope, self.meter)
        self.assertEqual(self.controller.settle(close, self.meter), ())
        other = self.choose(101)
        next_host = self.admit(other)
        next_request = self.request(other)
        self.assertTrue(next_host.observe_claim(next_request, self.meter))
        self.assertIsNotNone(next_host.claim(next_request))

    def test_lost_protected_prepare_keeps_equal_prefix_uncertain(self) -> None:
        selected = self.choose()
        host = self.admit(selected)
        self.custody.drop_prepare = True
        req = self.request(selected)
        with self.assertRaisesRegex(core.Refused, "prepare refused or ambiguous"):
            host.observe_claim(req, self.meter)
        self.assertIsNone(host.claim(req))
        self.custody.drop_prepare = False
        with self.assertRaisesRegex(core.Refused, "exact retained intent"):
            self.controller.reconcile(self.meter)
        with self.assertRaisesRegex(core.Refused, "unresolved"):
            self.controller.close(selected.proof.scope, self.meter)

    def test_lost_debit_commit_reply_recovers_spend_without_a_live_ack(self) -> None:
        selected = self.choose()
        host = self.admit(selected)
        req = self.request(selected)
        self.assertTrue(host.observe_claim(req, self.meter))
        execute = disk.Connection.execute
        commits = 0

        def lost(
            connection: disk.Connection, sql: str, values: tuple[object, ...] = ()
        ) -> sqlite3.Cursor:
            nonlocal commits
            result = execute(connection, sql, values)
            if sql == "COMMIT":
                commits += 1
                if commits == 2:
                    raise sqlite3.OperationalError("lost durable debit reply")
            return result

        with patch.object(disk.Connection, "execute", lost):
            with self.assertRaisesRegex(core.Refused, "debit outcome"):
                host.claim(req)
        with self.assertRaisesRegex(core.Refused, "unresolved"):
            self.admit(selected)
        self.assertIsInstance(self.controller.reconcile(self.meter), core.Checkpoint)
        self.assertIsNone(host.claim(req))
        close = self.controller.close(selected.proof.scope, self.meter)
        self.assertEqual(
            tuple(row.request for row in self.controller.settle(close, self.meter)), (req,)
        )
        before = self.durable()
        with self.assertRaisesRegex(core.Refused, "outstanding or spent"):
            self.choose(101)
        self.assertEqual(self.durable(), before)

    def test_interrupted_primary_debit_commit_recovers_exact_spend_without_ack(self) -> None:
        selected = self.choose()
        host = self.admit(selected)
        request = self.request(selected)
        self.assertTrue(host.observe_claim(request, self.meter))
        execute = disk.Connection.execute
        commits: list[Path] = []

        def interrupt(
            connection: disk.Connection, sql: str, values: tuple[object, ...] = ()
        ) -> sqlite3.Cursor:
            if sql == "COMMIT":
                _, _, filename = connection.db.execute("PRAGMA database_list").fetchone()
                commits.append(Path(filename))
                if commits[-1] == self.place.journal:
                    self.assertEqual(commits, [self.place.witness, self.place.journal])
                    raise sqlite3.OperationalError("primary debit did not finish")
            return execute(connection, sql, values)

        with patch.object(disk.Connection, "execute", interrupt):
            with self.assertRaisesRegex(core.Refused, "scoped debit outcome is unavailable"):
                host.claim(request)
        self.assertEqual(commits, [self.place.witness, self.place.journal])
        anchor = self.custody.read(self.meter)
        pending = anchor.pending
        assert pending is not None
        self.assertEqual(anchor.pin.minimum, pending.previous)
        self.assertEqual(json.loads(pending.body)["kind"], "charge")
        with closing(sqlite3.connect(self.place.journal.as_uri() + "?mode=ro", uri=True)) as db:
            self.assertEqual(
                db.execute("SELECT seq, digest FROM events ORDER BY seq DESC LIMIT 1").fetchone(),
                (pending.previous.sequence, pending.previous.digest),
            )
        with closing(sqlite3.connect(self.place.witness.as_uri() + "?mode=ro", uri=True)) as db:
            self.assertEqual(
                db.execute("SELECT seq, digest, body FROM floor").fetchone(),
                (pending.entry.sequence, pending.entry.digest, pending.body),
            )
        interrupted = self.durable()
        with self.assertRaisesRegex(core.Refused, "unresolved"):
            self.admit(selected)
        self.assertIsNone(host.claim(request))
        self.assertEqual(self.durable(), interrupted)

        self.assertEqual(self.controller.reconcile(self.meter), pending.entry)
        self.assertIsNone(host.claim(request))
        close = self.controller.close(selected.proof.scope, self.meter)
        self.assertEqual(
            self.controller.settle(close, self.meter), (core.ChargeRecord(request, pending.entry),)
        )
        before = self.durable()
        with self.assertRaisesRegex(core.Refused, "outstanding or spent"):
            self.choose(101)
        self.assertEqual(self.durable(), before)

    def test_late_confirmed_debit_stays_charged_but_returns_no_live_ack(self) -> None:
        selected = self.choose()
        host = self.admit(selected)
        req = self.request(selected)
        self.assertTrue(host.observe_claim(req, self.meter))

        def late(intent: disk.CommitIntent) -> None:
            if json.loads(intent.body)["kind"] == "charge":
                self.now = selected.admission.deadline

        self.custody.after_advance = late
        with self.assertRaises(core.Refused):
            host.claim(req)
        self.assertIsNone(host.claim(req))
        close = self.controller.close(selected.proof.scope, self.meter)
        self.assertEqual(
            tuple(row.request for row in self.controller.settle(close, self.meter)), (req,)
        )

    def test_expiry_at_sqlite_readback_withholds_ack_and_preserves_pending_debit(self) -> None:
        selected = self.choose()
        host = self.admit(selected)
        req = self.request(selected)
        self.assertTrue(host.observe_claim(req, self.meter))
        snapshot = disk.Storage.snapshot

        def late_read(store: disk.Storage, meter: RequestMeter) -> State:
            state = snapshot(store, meter)
            self.now = selected.admission.deadline
            return state

        with patch.object(disk.Storage, "snapshot", late_read):
            with self.assertRaises(core.Refused):
                host.claim(req)
        self.assertIsNone(host.claim(req))
        with self.assertRaisesRegex(core.Refused, "unresolved"):
            self.controller.close(selected.proof.scope, self.meter)
        self.controller.reconcile(self.meter)
        close = self.controller.close(selected.proof.scope, self.meter)
        self.assertEqual(
            tuple(row.request for row in self.controller.settle(close, self.meter)), (req,)
        )

    def test_changed_protected_selection_does_not_reach_sqlite(self) -> None:
        selected = self.choose()
        host = self.admit(selected)
        self.selected = replace(selected, proof=replace(selected.proof, cutover="d" * 64))
        before = self.hops
        with self.assertRaisesRegex(core.Refused, "selection"):
            host.observe_claim(self.request(selected), self.meter)
        self.assertEqual(self.hops - before, 1)

    def test_exact_zero_leaf_close_at_capacity_and_no_late_enrollment(self) -> None:
        self.make_controller(3)
        selected = self.choose(enroll=False)
        scope = selected.proof.scope
        reserved = self.controller.reserve(scope, self.meter)
        self.assertEqual(reserved.sequence, 2)
        with self.assertRaisesRegex(core.Refused, "capacity"):
            self.controller.reserve(replace(scope, run=scope.run + 1), self.meter)
        close = self.controller.close(scope, self.meter)
        self.assertEqual(close.entry.sequence, 3)
        before = self.durable()
        with self.assertRaisesRegex(core.Refused, "capacity"):
            self.controller.enroll(selected, self.meter)
        self.assertEqual(self.controller.settle(close, self.meter), ())
        self.assertEqual(self.durable(), before)
        self.assertEqual(self.coverage, [(scope, None)])

    def test_enrolled_no_intent_proves_empty_without_a_settlement_event(self) -> None:
        selected = self.choose()
        close = self.controller.close(selected.proof.scope, self.meter)
        durable = self.durable()
        before = self.hops
        challenge = "4" * 64
        proof = self.controller.read_closed(close, close.entry, challenge, self.meter)
        self.assertEqual(self.hops - before, 4)
        self.assertEqual(proof, core.VerifiedClosed(close, close.entry, (), True, challenge))
        self.assertEqual(
            self.coverage,
            [(close.scope, (selected.admission.writer, selected.admission.invocation))],
        )
        altered = replace(close.entry, digest="7" * 64)
        self.assertIsNone(self.controller.read_closed(close, altered, challenge, self.meter))
        self.assertIsNone(
            self.controller.read_closed(
                replace(close, entry=altered), close.entry, challenge, self.meter
            )
        )
        self.assertIsNone(self.controller.read_closed(close, close.entry, "bad", self.meter))
        with self.assertRaises(core.Refused):
            self.controller.settle(replace(close, entry=altered), self.meter)
        self.covered = False
        self.assertIsNone(self.controller.read_closed(close, close.entry, challenge, self.meter))
        self.covered = True
        self.assertEqual(self.controller.settle(close, self.meter), ())
        with self.assertRaisesRegex(core.Refused, "enrollment is closed"):
            self.controller.enroll(selected, self.meter)
        self.assertEqual(self.durable(), durable)

    def test_lost_settlement_reply_rereads_filled_and_empty_without_append(self) -> None:
        for paid in (False, True):
            with self.subTest(paid=paid):
                self.make_controller(64)
                selected = self.choose()
                host = self.admit(selected)
                req = self.request(selected)
                self.assertTrue(host.observe_claim(req, self.meter))
                if paid:
                    self.assertIsNotNone(host.claim(req))
                close = self.controller.close(req.writer.scope, self.meter)
                self.custody.drop_settle_advance = True
                before = self.hops
                with self.assertRaisesRegex(core.Refused, "minimum advancement"):
                    self.controller.settle(close, self.meter)
                self.assertEqual(self.hops - before, 10)
                exact = self.durable()
                self.assertEqual(exact[0].pin.minimum.sequence, close.entry.sequence + 1)
                before = self.hops
                charges = self.controller.settle(close, self.meter)
                self.assertEqual(self.hops - before, 4)
                self.assertEqual(
                    tuple(charge.request for charge in charges), (req,) if paid else ()
                )
                if not paid:
                    with self.assertRaisesRegex(core.Refused, "current exact live admission"):
                        host.claim(req)
                self.assertIsNone(host.claim(req))
                self.assertEqual(self.durable(), exact)
                self.assertIsNone(host.verify_closed(close, close.entry, "4" * 64))

    def test_revocation_at_protected_prepare_cannot_order_enrollment(self) -> None:
        selected = self.choose(enroll=False)
        durable = self.durable()
        self.custody.revoke_selection_at_prepare = True
        with self.assertRaisesRegex(core.Refused, "prepare refused"):
            self.controller.enroll(selected, self.meter)
        self.assertEqual(self.durable(), durable)
        self.custody.revoke_selection_at_prepare = False
        with self.assertRaisesRegex(core.Refused, "selection"):
            self.controller.enroll(selected, self.meter)
        self.assertEqual(self.durable(), durable)
        self.custody.set_selection(selected)
        self.assertEqual(self.controller.enroll(selected, self.meter).sequence, 2)

    def test_lost_enrollment_prepare_keeps_equal_prefix_fenced(self) -> None:
        selected = self.choose(enroll=False)
        before = self.durable()
        self.custody.drop_prepare = True
        with self.assertRaisesRegex(core.Refused, "prepare refused or ambiguous"):
            self.controller.enroll(selected, self.meter)
        after = self.durable()
        self.assertEqual(after[0].pin, before[0].pin)
        self.assertIsNotNone(after[0].pending)
        self.assertEqual(after[1:], before[1:])
        self.custody.drop_prepare = False
        with self.assertRaisesRegex(core.Refused, "exact retained intent"):
            self.controller.reconcile(self.meter)
        with self.assertRaisesRegex(core.Refused, "unresolved"):
            self.controller.enroll(selected, self.meter)
        self.assertEqual(self.durable(), after)

    def test_changed_history_and_wrong_generation_cannot_enroll(self) -> None:
        selected = self.choose(enroll=False)
        durable = self.durable()
        changed = replace(selected.admission.binding, history_proof="d" * 64)
        alternate = replace(
            selected,
            proof=replace(selected.proof, binding=changed),
            admission=replace(selected.admission, binding=changed),
        )
        with self.assertRaisesRegex(core.Refused, "selection"):
            self.controller.enroll(alternate, self.meter)
        wrong_generation = replace(
            selected, admission=replace(selected.admission, generation="e" * 64)
        )
        self.selected = wrong_generation
        self.custody.set_selection(wrong_generation)
        with self.assertRaisesRegex(
            core.Refused, "enrollment is closed, conflicting or unapproved"
        ):
            self.controller.enroll(wrong_generation, self.meter)
        self.assertEqual(self.durable(), durable)

    def test_rejecting_headroom_stops_before_selection_storage_or_coverage(self) -> None:
        selected = self.choose(enroll=False)

        api = eligibility.GitHub(model.SCOPE.repository, "offline-only")
        api.request_limit = eligibility.RECEIPT_SERVICE_REQUESTS + 3
        meter = request_meter(api, authorization_deadline=selected.deadline)
        with self.assertRaisesRegex(recovery.AccountingPreclaimDeferred, "headroom"):
            self.controller.enroll(selected, meter)
        self.assertEqual(api.requests, 0)
        self.controller.reserve(selected.proof.scope, self.meter)
        close = self.controller.close(selected.proof.scope, self.meter)
        with self.assertRaisesRegex(recovery.AccountingPreclaimDeferred, "headroom"):
            self.controller.read_closed(close, close.entry, "4" * 64, meter)
        self.assertEqual(api.requests, 0)
        self.assertFalse(self.coverage)
        api.request_limit += 1
        meter = request_meter(api, authorization_deadline=selected.deadline)
        self.assertIsNotNone(self.controller.read_closed(close, close.entry, "5" * 64, meter))
        self.assertEqual(api.requests, 4)
        self.assertEqual(self.coverage, [(close.scope, None)])

    def test_direct_debit_refuses_changed_nonce_or_record_and_scoped_origin_downgrade(self) -> None:
        selected = self.choose()
        host = self.admit(selected)
        req = self.request(selected)
        self.assertTrue(host.observe_claim(req, self.meter))
        before = self.durable()
        pin = before[0].pin

        def no_prepare(_intent: disk.CommitIntent) -> None:
            self.fail("refused operation reached protected prepare")

        def storage(place: disk.Placement) -> disk.Storage:
            return disk.Storage(
                place,
                pin,
                lambda _place, _pin: True,
                replace(self.authority, scoped_claim=lambda _record, _approved, _req: True),
                clock=lambda: self.now,
                prepare_commit=no_prepare,
                retained_intent=lambda: None,
            )

        direct = storage(self.place)
        for record, request in (
            ("e" * 64, req),
            (selected.proof.cutover, self.request(selected, "d")),
        ):
            with self.assertRaisesRegex(core.Refused, "exact ordered intent"):
                direct.scoped_debit(record, request, self.meter)
        with self.assertRaisesRegex(core.Refused, "genesis differs"):
            storage(replace(self.place, scoped=False)).snapshot(self.meter)
        self.assertEqual(self.durable(), before)
        self.assertIsNotNone(host.claim(req))
