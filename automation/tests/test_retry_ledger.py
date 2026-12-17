"""Check the real host adapter using synthetic approved route inputs."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from collections.abc import Callable
from contextlib import closing, nullcontext
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from operator import methodcaller
from pathlib import Path
from typing import Any
from unittest.mock import patch

import test_retry_accounting as model

from boxferry_ci import eligibility, recovery, retry_routes
from boxferry_ci import retry_accounting as core
from boxferry_ci import retry_ledger as ledger
from boxferry_ci import retry_ledger_sqlite as disk
from boxferry_ci.retry_ledger_records import encode, next_entry
from boxferry_ci.retry_routes import RequestMeter, RouteProof


class LedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name)
        genesis = core.Checkpoint(0, "0" * 64, "9" * 64)
        self.location = disk.Placement(
            home / "journal",
            home / "witness",
            model.SCOPE.repository_id,
            genesis,
            64,
        )
        self.charges = 0
        self.timeout = 3.0
        self.now = datetime.now(UTC)
        self.denied: set[str] = set()
        self.meter = RequestMeter(self.charge, lambda: None, lambda _cost: None)
        self.pin = disk.initialize(self.location, lambda _placement: True, self.meter)
        self.storage = self.reopen()
        self.controller = ledger.Controller(self.storage, self.meter)
        self.assertIsNotNone(self.controller.set_policy(ledger.Policy(model.GENERATION)))
        self.approval = core.Admission(
            model.WRITER,
            "8" * 64,
            model.binding(),
            model.GENERATION,
            self.now + timedelta(seconds=120),
            self.now + timedelta(seconds=140),
        )
        self.proof = RouteProof(
            model.SCOPE,
            self.approval.binding,
            "c" * 64,
            self.approval.binding.failure_proof,
        )
        self.assertIsNotNone(self.controller.enroll(self.approval))

    def charge(self) -> float:
        self.charges += 1
        return self.timeout

    def reopen(
        self,
        *,
        location: disk.Placement | None = None,
        pin: disk.Custody | None = None,
        verify_custody: Callable[[disk.Placement, disk.Custody], bool] | None = None,
        prepare_commit: Callable[[disk.CommitIntent], None] | None = None,
        retained_intent: Callable[[], disk.CommitIntent | None] | None = None,
    ) -> disk.Storage:
        return disk.Storage(
            self.location if location is None else location,
            self.pin if pin is None else pin,
            (lambda _paths, actual: actual == self.pin)
            if verify_custody is None
            else verify_custody,
            disk.ControllerAuthority(
                lambda _policy: "policy" not in self.denied,
                lambda _approval: "enrollment" not in self.denied,
                lambda _scope: "closure" not in self.denied,
                lambda _scope: "reservation" not in self.denied,
                lambda: "recovery" not in self.denied,
                lambda _approval, _request: "claim" not in self.denied,
            ),
            clock=lambda: self.now,
            prepare_commit=prepare_commit,
            retained_intent=retained_intent,
        )

    def assert_storage_read_only(self, storage: disk.Storage, name: str, value: object) -> None:
        with self.assertRaises(AttributeError):
            setattr(storage, name, value)

    def approved(self, admission: core.Admission | None = None) -> ledger.RouteLedger:
        return ledger.RouteLedger(self.reopen().claim, self.meter, admission or self.approval)

    def request(
        self,
        nonce: str = "1",
        admission: core.Admission | None = None,
    ) -> core.ClaimRequest:
        approved = admission or self.approval
        return core.ClaimRequest(
            approved.writer,
            approved.invocation,
            nonce * 64,
            approved.binding.digest,
            approved.binding.allowance_keys,
            approved.deadline,
            approved.generation,
        )

    def witness(self) -> ledger.IndependentWitness:
        return ledger.IndependentWitness(
            self.reopen().snapshot,
            self.meter,
            lambda _scope, _leaf: True,
            clock=lambda: self.now,
        )

    def test_route_ports_meter_physical_reads_and_alias_conflicts(self) -> None:
        limits = replace(model.LIMITS, before_effect=core.Cost(2, 2))
        host = ledger.HostAdmission(
            self.storage,
            lambda _proof, _meter: ledger.Approval(self.approval, "c" * 64, limits, 2.0),
            ledger.AdmissionBounds(0, 0.5, 2.0, limits),
            clock=lambda: self.now,
        )
        before = self.charges
        port = host.admit(self.proof, self.meter)
        self.assertIsNotNone(port)
        assert port is not None
        self.assertEqual(self.charges - before, 2)
        ack = port.ledger.claim(self.request())
        assert ack is not None
        self.assertEqual(self.charges - before, 4)
        proof = port.witness.verify_claim(ack, port.checkpoint, "f" * 64)
        assert proof is not None
        self.assertEqual(proof.charge, ack.charge)
        self.assertEqual(proof.challenge, "f" * 64)
        self.assertEqual(self.charges - before, 6)
        self.assertIsNone(port.ledger.claim(self.request("2")))
        self.assertIsNone(port.ledger.close_writer(model.SCOPE))
        for endpoint in (port.ledger, port.witness):
            self.assertFalse(
                any(hasattr(endpoint, member) for member in ("storage", "append", "controller"))
            )

    def test_strict_cumulative_policy_refuses_bad_input_and_replay_without_movement(self) -> None:
        before = self.storage.snapshot(self.meter).tip
        policy = ledger.Policy("1" * 64, ("run:300",), (31,), ("c" * 40,))
        invalid: tuple[tuple[str, Any], ...] = (
            ("spent_keys", "run:300"),
            ("spent_keys", ("run:0300",)),
            ("spent_keys", ("queue:300",)),
            ("spent_keys", ("run:300", "run:300")),
            ("denied_prs", ("31",)),
            ("denied_prs", (True,)),
            ("denied_prs", tuple(range(1, 514))),
            ("denied_sources", ("C" * 40,)),
            ("blocked", 1),
        )
        for name, value in invalid:
            with self.subTest(field=name, value_type=type(value)):
                self.assertIsNone(self.controller.set_policy(replace(policy, **{name: value})))
                state = self.storage.snapshot(self.meter)
                self.assertEqual(state.tip, before)
                raw = policy.fields()
                raw[name] = list(value) if type(value) is tuple else value
                body = encode({"kind": "policy", "policy": raw})
                with self.assertRaises(core.Refused):
                    state.apply(body, next_entry(state.tip, body))
                self.assertEqual(state.tip, before)
        self.assertIsNotNone(self.controller.set_policy(policy))
        sealed = self.storage.snapshot(self.meter).tip
        for alternative in (
            replace(policy, generation="2" * 64, denied_prs=()),
            replace(policy, generation="2" * 64, spent_keys=("run:301",)),
            replace(policy, denied_prs=(31, 32)),
        ):
            self.assertIsNone(self.controller.set_policy(alternative))
            self.assertEqual(self.storage.snapshot(self.meter).tip, sealed)
        stronger = replace(policy, generation="2" * 64, denied_prs=(31, 32))
        self.assertIsNotNone(self.controller.set_policy(stronger))
        self.assertEqual(self.storage.snapshot(self.meter).policy, stronger)

    def test_direct_transaction_cannot_skip_action_authority(self) -> None:
        self.denied.update(("policy", "enrollment", "closure", "reservation", "recovery", "claim"))
        start = self.storage.snapshot(self.meter).tip
        fresh = replace(self.approval, binding=model.binding(model.graph(32, "1", "2"), run=302))
        with self.assertRaises(core.Refused):
            self.storage.set_policy(ledger.Policy("1" * 64), self.meter)
        with self.assertRaises(core.Refused):
            self.storage.enroll(fresh, self.meter)
        with self.assertRaises(core.Refused):
            self.storage.reserve_scope(replace(model.SCOPE, run=model.SCOPE.run + 1), self.meter)
        with self.assertRaises(core.Refused):
            self.storage.close_writer(model.SCOPE, self.meter)
        with self.assertRaises(core.Refused):
            self.storage.recover(self.meter)
        with self.assertRaises(core.Refused):
            self.storage.claim(self.request(), self.meter)
        self.assertEqual(self.storage.snapshot(self.meter).tip, start)

    def test_reopening_rejects_journal_mode_change(self) -> None:
        with closing(sqlite3.connect(self.location.journal, isolation_level=None)) as editor:
            self.assertEqual(editor.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
        with self.assertRaisesRegex(core.Refused, "journal mode"):
            self.reopen().snapshot(self.meter)

    def test_controller_recovery_requires_both_hook_ports(self) -> None:
        self.location = replace(self.location, requires_intent=True)
        with self.assertRaisesRegex(core.Refused, "supplied together"):
            self.reopen(prepare_commit=lambda _intent: None)
        with self.assertRaisesRegex(core.Refused, "supplied together"):
            self.reopen(retained_intent=lambda: None)
        with self.assertRaisesRegex(core.Refused, "supplied together"):
            self.reopen()

    def test_storage_custody_requires_reopen_and_verification_to_advance_minimum(self) -> None:
        verified = self.pin

        def verify(location: disk.Placement, pin: disk.Custody) -> bool:
            return location == self.location and pin == verified

        old = self.reopen(verify_custody=verify)
        checkpoint = old.reserve_scope(replace(model.SCOPE, run=model.SCOPE.run + 1), self.meter)
        self.assertEqual(old.snapshot(self.meter).tip, checkpoint)
        verified = replace(self.pin, minimum=checkpoint)
        self.assert_storage_read_only(old, "pin", verified)
        self.assert_storage_read_only(old, "verify_custody", lambda _location, _pin: True)
        self.assertEqual(old.pin, self.pin)
        self.assertIs(old.verify_custody, verify)
        with self.assertRaisesRegex(core.Refused, "custody is unavailable"):
            old.snapshot(self.meter)
        with self.assertRaisesRegex(core.Refused, "custody is unavailable"):
            self.reopen(verify_custody=verify).snapshot(self.meter)
        fresh = self.reopen(pin=verified, verify_custody=verify)
        self.assertEqual(fresh.pin, verified)
        self.assertEqual(fresh.snapshot(self.meter).tip, checkpoint)

    def test_controller_recovery_replays_only_the_trusted_intent_under_both_locks(self) -> None:
        self.location = replace(
            self.location,
            journal=self.location.journal.with_name("controller-journal"),
            witness=self.location.witness.with_name("controller-witness"),
            requires_intent=True,
        )
        self.pin = disk.initialize(self.location, lambda _placement: True, self.meter)
        request = self.request()
        retained: list[disk.CommitIntent] = []
        available = True

        def expectation() -> disk.CommitIntent | None:
            for path in (self.location.journal, self.location.witness):
                with closing(sqlite3.connect(path, isolation_level=None, timeout=0)) as rival:
                    with self.assertRaises(sqlite3.OperationalError) as failure:
                        rival.execute("BEGIN IMMEDIATE")
                    self.assertEqual(failure.exception.sqlite_errorcode, sqlite3.SQLITE_BUSY)
            return retained[0] if available else None

        hooked = self.reopen(prepare_commit=retained.append, retained_intent=expectation)
        hooked.set_policy(ledger.Policy(model.GENERATION), self.meter)
        hooked.enroll(self.approval, self.meter)
        previous = hooked.snapshot(self.meter)
        retained.clear()
        original = disk.Connection.execute

        def lose_after_seal(
            connection: disk.Connection, sql: str, values: tuple[object, ...] = ()
        ) -> sqlite3.Cursor:
            cursor = original(connection, sql, values)
            if sql == "COMMIT":
                raise sqlite3.OperationalError("fixture lost reply after witness seal")
            return cursor

        def seal(intent: disk.CommitIntent) -> None:
            with closing(sqlite3.connect(self.location.witness, isolation_level=None)) as witness:
                witness.execute(
                    "UPDATE floor SET seq=?, digest=?, body=?",
                    (intent.entry.sequence, intent.entry.digest, intent.body),
                )

        def journal_tip() -> tuple[int, str]:
            with closing(
                sqlite3.connect(self.location.journal.as_uri() + "?mode=ro", uri=True)
            ) as db:
                return db.execute(
                    "SELECT seq, digest FROM events ORDER BY seq DESC LIMIT 1"
                ).fetchone()

        with patch.object(disk.Connection, "execute", lose_after_seal):
            with self.assertRaisesRegex(sqlite3.OperationalError, "lost reply"):
                hooked.claim(request, self.meter)
        self.assertEqual(len(retained), 1)
        exact = retained[0]
        self.assertEqual(exact.previous, previous.tip)
        old_tip = (exact.previous.sequence, exact.previous.digest)
        foreign_body = encode(
            {"kind": "reserve", "scope": asdict(replace(model.SCOPE, run=model.SCOPE.run + 1))}
        )
        foreign = disk.CommitIntent(
            exact.previous, foreign_body, next_entry(exact.previous, foreign_body)
        )
        previous.apply(foreign.body, foreign.entry)  # Y is a valid, unrelated transition over P.
        seal(foreign)
        real = self.location
        plain_location = replace(real, requires_intent=False)
        plain = self.reopen(
            location=plain_location,
            verify_custody=lambda location, pin: location == real and pin == self.pin,
        )
        self.assertEqual((plain.location, plain.pin), (plain_location, hooked.pin))
        pair_with_foreign = (real.journal.read_bytes(), real.witness.read_bytes())
        self.assert_storage_read_only(plain, "location", real)
        with self.assertRaisesRegex(core.Refused, "custody is unavailable"):
            plain.recover(self.meter)
        self.assertEqual((real.journal.read_bytes(), real.witness.read_bytes()), pair_with_foreign)
        with self.assertRaises(TypeError):
            methodcaller("recover", self.meter, expected=foreign)(hooked)
        self.assertEqual(journal_tip(), old_tip)
        # A caller cannot reopen a controller lineage as plain R2 at the same paths.
        with self.assertRaisesRegex(core.Refused, "ledger genesis differs"):
            self.reopen(location=plain_location).recover(self.meter)
        self.assertEqual(journal_tip(), old_tip)
        self.assertIsNone(ledger.Controller(hooked, self.meter).recover_order())
        self.assertEqual(journal_tip(), old_tip)
        with (
            disk.opened(self.location.journal, self.pin.journal, False, self.meter) as journal,
            disk.opened(self.location.witness, self.pin.witness, False, self.meter) as witness,
        ):
            journal.execute("BEGIN IMMEDIATE")
            witness.execute("BEGIN IMMEDIATE")
            with self.assertRaises(TypeError):
                methodcaller("load", journal, witness, recovering=True)(hooked)
            with self.assertRaisesRegex(core.Refused, "append fence"):
                hooked.load(journal, witness)
            self.assertEqual(
                journal.execute(
                    "SELECT seq, digest FROM events ORDER BY seq DESC LIMIT 1"
                ).fetchone(),
                old_tip,
            )
        seal(exact)
        available = False
        with self.assertRaisesRegex(core.Refused, "requires its exact retained intent"):
            hooked.recover(self.meter)
        self.assertIsNone(ledger.Controller(hooked, self.meter).recover_order())
        self.assertEqual(journal_tip(), old_tip)
        available = True
        self.assertEqual(hooked.recover(self.meter), exact.entry)
        self.assertEqual(hooked.recover(self.meter), exact.entry)
        state = hooked.snapshot(self.meter)
        self.assertEqual(state.tip, exact.entry)
        self.assertEqual(state.charges[model.SCOPE], [core.ChargeRecord(request, exact.entry)])
        self.assertEqual(retained, [exact])
        matched_pair = (real.journal.read_bytes(), real.witness.read_bytes())
        self.assert_storage_read_only(plain, "location", real)
        with self.assertRaisesRegex(core.Refused, "custody is unavailable"):
            plain.reserve_scope(replace(model.SCOPE, run=model.SCOPE.run + 1), self.meter)
        self.assertEqual((real.journal.read_bytes(), real.witness.read_bytes()), matched_pair)
        self.assertEqual(hooked.snapshot(self.meter).tip, exact.entry)
        self.assertEqual(retained, [exact])

    def _dispatch_host(self, scenario: str) -> None:
        run: dict[str, Any] = dict.fromkeys(retry_routes._ATTEMPT_FIELDS, None)
        run.update(
            id=self.approval.binding.original_run,
            run_attempt=1,
            workflow_id=self.approval.binding.original_workflow_id,
            check_suite_id=400,
            event="pull_request",
            status="completed",
            conclusion="failure",
        )
        attempt = retry_routes.attempt_digest(run)
        approval = replace(
            self.approval, binding=replace(self.approval.binding, failure_proof=attempt)
        )
        proof = replace(self.proof, binding=approval.binding, original_attempt_digest=attempt)
        self.assertIsNotNone(self.controller.enroll(approval))
        start = self.storage.snapshot(self.meter).tip
        limits = replace(model.LIMITS, before_effect=core.Cost(2, 2))
        authorizations = 0

        def authorize(_proof: RouteProof, meter: RequestMeter) -> ledger.Approval:
            nonlocal authorizations
            authorizations += 1
            self.assertGreater(meter.charge(), 0)
            if scenario == "auth-overrun":
                meter.charge()
            return ledger.Approval(approval, proof.cutover, limits, 0.1)

        host = ledger.HostAdmission(
            self.storage,
            authorize,
            ledger.AdmissionBounds(1, 1, 0.1, limits),
            clock=lambda: self.now,
        )
        api = eligibility.GitHub(model.SCOPE.repository, "offline-only")
        allowed = 1 + 2 + limits.before_claim.requests + eligibility.RECEIPT_SERVICE_REQUESTS
        api.request_limit = allowed - int(scenario == "headroom")
        sent: list[str] = []
        observed: list[str] = []
        original = disk.Connection.execute
        commits = 0

        def execute(
            connection: disk.Connection, sql: str, values: tuple[object, ...] = ()
        ) -> sqlite3.Cursor:
            nonlocal commits
            cursor = original(connection, sql, values)
            if sql == "COMMIT":
                commits += 1
                if commits == 2 and scenario == "lost-ack":
                    raise sqlite3.OperationalError("fixture lost committed reply")
            return cursor

        def get(path: str) -> dict[str, Any]:
            self.assertEqual(path, f"actions/runs/{approval.binding.original_run}")
            api._charge_request()
            return run

        def post(path: str, body: dict[str, object]) -> None:
            self.assertEqual(body, {})
            api._charge_request()
            sent.append(path)

        def visit() -> None:
            retry_routes.dispatch(
                api,
                retry_routes.RequiredAccounting(proof.cutover, host.admit),
                proof,
                lambda: proof,
                lambda: observed.append("charge"),
                lambda: observed.append("attempt"),
            )

        lock = (
            closing(sqlite3.connect(self.location.journal, isolation_level=None))
            if scenario == "busy"
            else nullcontext()
        )
        with (
            lock as handle,
            patch.object(api, "request", side_effect=AssertionError("offline fixture")),
            patch.object(api, "get", side_effect=get),
            patch.object(api, "post", side_effect=post),
            patch.object(disk.Connection, "execute", execute),
            patch.object(disk, "identity", wraps=disk.identity) as identity,
        ):
            if handle is not None:
                handle.execute("BEGIN EXCLUSIVE")
            if scenario == "positive":
                visit()
            else:
                error = (
                    recovery.AccountingPreclaimDeferred
                    if scenario in ("headroom", "busy")
                    else recovery.RecoveryRefused
                )
                with self.assertRaises(error):
                    visit()
            if scenario in ("headroom", "auth-overrun"):
                identity.assert_not_called()
        current = self.storage.snapshot(self.meter)
        if scenario == "positive":
            self.assertEqual(
                sent, [f"actions/runs/{approval.binding.original_run}/rerun-failed-jobs"]
            )
            self.assertEqual(observed, ["charge", "attempt"])
            self.assertEqual(api.requests, 11)
        else:
            self.assertEqual(sent, [])
            self.assertEqual(observed, [])
        if scenario in ("positive", "lost-ack"):
            self.assertEqual(len(current.charges[model.SCOPE]), 1)
            self.assertIsNone(self.approved(approval).claim(self.request("4", approval)))
        else:
            self.assertEqual(current.tip, start)
        self.assertEqual(authorizations, int(scenario != "headroom"))
        if scenario in ("headroom", "auth-overrun"):
            self.assertEqual(api.requests, int(scenario == "auth-overrun"))

    def test_actual_dispatch_with_host_admission(self) -> None:
        # Each scenario needs its own genesis and alias history.
        self._dispatch_host("positive")

    def test_actual_dispatch_preflight_before_authorize_or_open(self) -> None:
        self._dispatch_host("headroom")

    def test_actual_dispatch_authorization_overrun_refuses_before_open(self) -> None:
        self._dispatch_host("auth-overrun")

    def test_actual_dispatch_busy_admission_defers(self) -> None:
        self._dispatch_host("busy")

    def test_actual_dispatch_lost_ack_retains_charge_without_send(self) -> None:
        self._dispatch_host("lost-ack")

    def test_request_meter_keeps_authorization_and_service_budgets_distinct(self) -> None:
        api = eligibility.GitHub(model.SCOPE.repository, "offline-only")
        api.deadline = 220
        api.request_limit = 60
        api.requests = 25
        with patch.object(eligibility.time, "monotonic", return_value=100):
            meter = retry_routes.request_meter(api, authorization_deadline=110)
            preflight = meter.require_headroom
            assert preflight is not None
            preflight(core.Cost(3, 9))
            self.assertEqual(api.requests, 25)
            for cost in (core.Cost(4, 9), core.Cost(3, 10)):
                with self.assertRaises(recovery.AccountingPreclaimDeferred):
                    preflight(cost)
            with api.accounting_proof_window(106):
                self.assertEqual(meter.charge(), 6)
            self.assertEqual(meter.charge(), 10)
            self.assertEqual(meter.charge(), 10)
            with self.assertRaises(recovery.AccountingPreclaimDeferred):
                meter.charge()
            self.assertEqual(api.requests, 28)

    def test_exact_writer_can_pay_two_disjoint_originals_but_no_cross_route_alias(self) -> None:
        ordinary = self.approved().claim(self.request())
        assert ordinary is not None
        colliding = replace(
            self.approval,
            binding=model.binding(
                route=core.Route.RETAINED_GRAPH,
                live=model.graph(tested="f", base="a"),
            ),
        )
        self.assertIsNotNone(self.controller.enroll(colliding))
        self.assertIsNone(self.approved(colliding).claim(self.request("2", colliding)))
        disjoint = replace(self.approval, binding=model.binding(model.graph(32, "1", "2"), run=302))
        self.assertIsNotNone(self.controller.enroll(disjoint))
        other = self.approved(disjoint).claim(self.request("3", disjoint))
        assert other is not None
        close = self.controller.close_writer(model.SCOPE)
        assert close is not None
        self.assertEqual(
            core.closed_charges(self.witness(), close, self.pin.minimum),
            (ordinary.charge, other.charge),
        )

    def test_zero_leaf_closure_excludes_late_enrollment(self) -> None:
        scope = replace(model.SCOPE, run=model.SCOPE.run + 1)
        self.assertIsNotNone(self.controller.reserve_scope(scope))
        close = self.controller.close_writer(scope)
        assert close is not None
        self.assertEqual(
            core.closed_charges(self.witness(), close, self.pin.minimum),
            (),
        )
        self.assertEqual(self.controller.close_writer(scope), close)
        candidate = replace(self.approval, writer=core.Writer(scope, 201), invocation="9" * 64)
        self.assertIsNone(self.controller.enroll(candidate))
        denied = ledger.IndependentWitness(
            self.reopen().snapshot, self.meter, lambda _scope, _leaf: False
        )
        self.assertIsNone(core.closed_charges(denied, close, self.pin.minimum))
        later = replace(
            candidate,
            writer=core.Writer(replace(scope, run=scope.run + 1), 202),
            invocation="a" * 64,
        )
        self.assertIsNotNone(self.controller.enroll(later))
        self.assertIsNotNone(self.approved(later).claim(self.request("2", later)))

    def test_busy_before_append_fence_allows_later_independent_claim(self) -> None:
        with closing(sqlite3.connect(self.location.journal, isolation_level=None)) as locker:
            locker.execute("BEGIN IMMEDIATE")
            self.timeout = 0.02
            before = self.charges
            self.assertIsNone(self.approved().claim(self.request()))
            self.assertIn(self.charges - before, (1, 2))
        self.timeout = 3.0
        self.assertIsNotNone(self.approved().claim(self.request("2")))

    def test_rollback_before_witness_seal_keeps_exact_previous_state(self) -> None:
        before = self.storage.snapshot(self.meter).tip
        original = disk.Connection.execute

        def fail(
            connection: disk.Connection,
            sql: str,
            values: tuple[object, ...] = (),
        ) -> sqlite3.Cursor:
            if sql.startswith("UPDATE floor"):
                raise sqlite3.OperationalError("fixture rollback")
            return original(connection, sql, values)

        with patch.object(disk.Connection, "execute", fail):
            self.assertIsNone(self.approved().claim(self.request()))
        self.assertEqual(self.reopen().snapshot(self.meter).tip, before)

    def test_interrupted_primary_commit_requires_exact_controller_recovery(self) -> None:
        original = disk.Connection.execute
        commits = 0

        def fail(
            connection: disk.Connection,
            sql: str,
            values: tuple[object, ...] = (),
        ) -> sqlite3.Cursor:
            nonlocal commits
            if sql == "COMMIT":
                commits += 1
                if commits == 2:
                    raise sqlite3.OperationalError("primary did not finish")
            return original(connection, sql, values)

        with patch.object(disk.Connection, "execute", fail):
            self.assertIsNone(self.approved().claim(self.request()))
        self.assertIsNone(self.approved().claim(self.request("2")))
        self.assertIsNone(self.controller.close_writer(model.SCOPE))
        with self.assertRaises(core.Refused):
            self.reopen().snapshot(self.meter)
        resumed = ledger.Controller(self.reopen(), self.meter)
        self.assertIsNotNone(resumed.recover_order())
        self.assertIsNone(self.approved().claim(self.request("2")))
        close = resumed.close_writer(model.SCOPE)
        assert close is not None
        debits = core.closed_charges(self.witness(), close, self.pin.minimum)
        assert debits is not None
        self.assertEqual(tuple(debit.request for debit in debits), (self.request(),))

    def test_committed_lost_reply_and_expiry_reconcile_without_replay(self) -> None:
        original = disk.Connection.execute
        commits = 0

        def lose(
            connection: disk.Connection,
            sql: str,
            values: tuple[object, ...] = (),
        ) -> sqlite3.Cursor:
            nonlocal commits
            result = original(connection, sql, values)
            if sql == "COMMIT":
                commits += 1
                if commits == 2:
                    raise sqlite3.OperationalError("reply lost after commit")
            return result

        with patch.object(disk.Connection, "execute", lose):
            self.assertIsNone(self.approved().claim(self.request()))
        self.now = self.approval.leaf_expires_at
        self.assertIsNone(self.approved().claim(self.request("2")))
        close = self.controller.close_writer(model.SCOPE)
        assert close is not None
        debits = core.closed_charges(self.witness(), close, self.pin.minimum)
        assert debits is not None
        self.assertEqual(tuple(debit.request for debit in debits), (self.request(),))

    def test_missing_and_regressed_custody_cannot_reinitialize(self) -> None:
        older = self.storage.snapshot(self.meter).tip
        self.assertIsNotNone(self.approved().claim(self.request()))
        with closing(sqlite3.connect(self.location.witness, isolation_level=None)) as mirror:
            mirror.execute("UPDATE floor SET seq=?, digest=?", (older.sequence, older.digest))
        with self.assertRaises(core.Refused):
            self.reopen().snapshot(self.meter)
        self.location.witness.unlink()
        self.assertIsNone(self.approved().claim(self.request("2")))
        with self.assertRaises(core.Refused):
            disk.initialize(self.location, lambda _placement: True, self.meter)
        self.assertFalse(self.location.witness.exists())
