"""A scoped receiver reads actual host closures through its visit meter."""

from __future__ import annotations

import hashlib
import sqlite3
import time
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import test_retry_accounting as model
import test_retry_cutover as fixture
import test_retry_ledger_scoped as host_fixture
import test_retry_selection as selector_fixture
import test_scoped_predecessor_accounting as local_fixture
from test_first_subject_settlement import SubjectStatusFixture, SubjectWitnessFixture

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_cutover, retry_routes, retry_selection
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_ledger_scoped as host
from boxferry_ci import retry_ledger_sqlite as disk

EDGE, WRITER, RECEIVER = 2002, 2003, 2004


class MeteredSubjectClosureTests(unittest.TestCase):
    def setUp(self) -> None:
        receiver_fixture = selector_fixture.ProtectedSelectionTests()
        self.addCleanup(receiver_fixture.doCleanups)
        self.lane = receiver_fixture.boxferry_lane(selected=False)
        self.lane.enable()
        protected = selector_fixture.ControllerFixture()
        receiver_fixture.install_record(self.lane, protected)
        self.api = core.GitHub(self.lane.api.repository, "offline-receiver")
        self.enterContext(patch.object(core, "build_opener", return_value=self.lane.api))
        self.start = fixture.NOW + timedelta(hours=2)
        self.edge_run = self._run(EDGE, "completed", "success")
        self.writer_run = self._run(WRITER, "completed", "cancelled")
        self.receiver_run = self._run(RECEIVER, "in_progress", None)
        cutover = retry_cutover.load(self.api, self.receiver_run, "main")
        assert cutover is not None
        self.cutover = cutover
        record = core.file_bytes(self.api, retry_selection.PATH, fixture.B)
        assert record is not None
        self.record = hashlib.sha256(record).hexdigest()

        self.storage = host_fixture.ScopedHostTests()
        self.addCleanup(self.storage.doCleanups)
        with patch.object(model, "SCOPE", self.scope(WRITER)):
            self.storage.setUp()
        self.minimum = self.storage.custody.read(self.storage.meter).pin.minimum
        self.last_closed: ledger.VerifiedClosed | None = None
        self.enrollment = retry_cutover.AccountingEnrollment(
            cutover.identity,
            model.GENERATION,
            self.minimum.lineage,
            (self.scope(EDGE), self.scope(WRITER), self.scope(RECEIVER)),
        )
        self.observer = {"generation": model.GENERATION, "lineage": self.minimum.lineage}
        self.boundary = retry_cutover.SubjectBoundary(
            self.scope(EDGE),
            2,
            self.start + timedelta(minutes=2, seconds=10),
            cutover.identity,
            model.GENERATION,
            self.minimum,
            "3" * 64,
            ledger.Graph(17, fixture.H, fixture.N, fixture.B),
            50,
            301,
            1,
            "main",
            "6" * 64,
            "7" * 64,
        )
        self.edge = self.lane.fixture.state(self.edge_run)
        self.edge["observed_at"] = self.edge_run["updated_at"]
        self.edge["recovery_frontier"].update(
            authority=False,
            observation_only=True,
            cutover=cutover.identity,
            accounting_observer=self.observer,
        )
        self.lane.api.add(self.edge_run, self.edge)
        self.lane.api.posts.clear()

    def _run(self, run: int, status: str, conclusion: str | None) -> dict[str, Any]:
        number = run - 2000
        created = self.start + timedelta(minutes=number)
        row = self.lane.fixture.service_run(run, created, status=status, conclusion=conclusion)
        row.update(
            workflow_id=fixture.WORKFLOW,
            run_number=number,
            head_sha=fixture.B,
            repository={"id": 891, "full_name": self.lane.api.repository},
            updated_at=(created + timedelta(seconds=5)).isoformat(),
        )
        self.lane.api.add(row)
        return self.lane.api.runs[run]

    def scope(self, run: int) -> ledger.RunScope:
        return ledger.RunScope(
            self.lane.api.repository,
            891,
            core.WORKFLOW_PATH,
            fixture.WORKFLOW,
            fixture.B,
            fixture.C,
            run,
            1,
        )

    def choose(self, run: int) -> host.Selection:
        scope = self.scope(run)
        # Build the publisher identity and receipt with this listener's admitted reader.
        with patch.object(model, "SCOPE", scope):
            binding = model.binding(self.boundary.original, run=self.boundary.original_run)
        admission = ledger.Admission(
            ledger.Writer(scope, run + 100),
            f"{run:064x}",
            binding,
            model.GENERATION,
            self.storage.now + timedelta(seconds=130),
            self.storage.now + timedelta(seconds=140),
        )
        selected = host.Selection(
            retry_routes.RouteProof(scope, binding, self.boundary.cutover, binding.failure_proof),
            admission,
            self.minimum.lineage,
            time.monotonic() + 120,
        )
        self.storage.selected = selected
        self.storage.custody.set_selection(selected)
        return selected

    def empty_close(self) -> ledger.CloseRecord:
        scope = self.scope(WRITER)
        self.storage.controller.reserve(scope, self.storage.meter)
        return self.storage.controller.close(scope, self.storage.meter)

    def charged_close(
        self,
    ) -> tuple[ledger.CloseRecord, ledger.Admission, tuple[ledger.ChargeRecord, ...]]:
        selected = self.choose(WRITER)
        controller, meter = self.storage.controller, self.storage.meter
        controller.enroll(selected, meter)
        sender = self.storage.admit(selected)
        request = self.storage.request(selected)
        self.assertTrue(sender.observe_claim(request, meter))
        intent = self.storage.custody.read(meter).pin.minimum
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

        with (
            patch.object(disk.Connection, "execute", lost),
            self.assertRaisesRegex(ledger.Refused, "debit outcome"),
        ):
            sender.claim(request)
        recovered = controller.reconcile(meter)
        self.assertIs(type(recovered), ledger.Checkpoint)
        self.assertEqual(recovered.sequence, intent.sequence + 1)
        self.assertIsNone(sender.claim(request))
        close = controller.close(selected.proof.scope, meter)
        self.assertEqual(close.entry.sequence, recovered.sequence + 1)
        self.storage.custody.drop_settle_advance = True
        with self.assertRaisesRegex(ledger.Refused, "minimum advancement"):
            controller.settle(close, meter)
        anchor = self.storage.custody.read(meter)
        self.assertIsNone(anchor.pending)
        self.assertEqual(anchor.pin.minimum.sequence, close.entry.sequence + 1)
        charges = (ledger.ChargeRecord(request, recovered),)
        self.assertIsNone(sender.claim(request))
        return close, selected.admission, charges

    def proof(
        self,
        close: ledger.CloseRecord,
        *,
        fault: str = "",
        charges: tuple[ledger.ChargeRecord, ...] = (),
        admissions: tuple[ledger.Admission, ...] = (),
    ) -> retry_cutover.SubjectAccounting:
        self.storage.coverage.clear()
        self.calls: list[tuple[ledger.CloseRecord, ledger.Checkpoint, str, int]] = []
        receiver = self.scope(RECEIVER)
        inventory = retry_cutover._subject_digest(
            "inventory",
            [
                (
                    retry_cutover._scope_binding(scope),
                    row["run_number"],
                    row["created_at"],
                    row["event"],
                    row["conclusion"],
                )
                for scope, row in (
                    (self.scope(EDGE), self.edge_run),
                    (self.scope(WRITER), self.writer_run),
                    (receiver, self.receiver_run),
                )
            ],
        )
        subject_witness = SubjectWitnessFixture(self.boundary, self.scope(WRITER))
        subject_witness.expected[RECEIVER] = receiver, inventory, ()
        subject_witness.historical = (replace(self.scope(2001), caller_sha=fixture.OBSERVER),)
        subject_witness.admissions = admissions
        self.local = local_fixture.Witness()
        self.local.closes[close.scope] = local_fixture.CloseSnapshot(
            close, self.storage.custody.read(self.storage.meter).pin.minimum, charges
        )
        writer_status = local_fixture.StatusWitness()
        role = retry_cutover._subject_digest(
            "status", self.boundary.digest(), retry_cutover._scope_binding(receiver), inventory
        )
        if fault != "writer-status":
            writer_status.closed[close] = role, "8" * 64
        self.subject_status = SubjectStatusFixture()
        self.subject_status.expected[RECEIVER] = (
            self.boundary.digest(),
            inventory,
            self.boundary.pr_role,
            self.boundary.queue_role,
        )
        self.subject_status.failure = fault
        self.storage.covered = fault != "coverage"

        def read_closed(
            requested: ledger.CloseRecord,
            minimum: ledger.Checkpoint,
            challenge: str,
            meter: retry_routes.RequestMeter,
        ) -> ledger.VerifiedClosed | None:
            before, limit = self.api.requests, self.api.request_limit
            self.assertEqual((requested, minimum), (close, self.minimum))
            self.assertTrue(retry_cutover.accounting_digest(challenge))
            try:
                if fault == "budget":
                    self.api.request_limit = before + 3
                proof = self.storage.controller.read_closed(requested, minimum, challenge, meter)
                if fault == "replay":
                    return self.last_closed
                if proof is not None and fault == "echo":
                    return replace(proof, challenge="0" * 64)
                if proof is not None and fault == "range":
                    return replace(proof, checkpoint=self.storage.pin.minimum)
                if fault == "io":
                    raise OSError("closure read reply unavailable")
                if fault == "expiry":
                    self.api.deadline = time.monotonic() - 1
                self.last_closed = proof
                return proof
            finally:
                self.api.request_limit = limit
                self.calls.append((requested, minimum, challenge, self.api.requests - before))

        return retry_cutover.SubjectAccounting(
            self.boundary,
            retry_cutover.PredecessorAccounting(
                self.minimum,
                (close,),
                self.local,
                writer_status,
                model.GENERATION,
            ),
            subject_witness,
            datetime.now(UTC) + timedelta(seconds=90),
            self.subject_status,
            read_closed=None if fault == "local" else read_closed,
        )

    def receive(self, proof: retry_cutover.SubjectAccounting) -> recovery.ServiceContext:
        self.api = core.GitHub(self.lane.api.repository, "offline-receiver")

        def read_enrollment(
            writer: ledger.RunScope, record: str, meter: retry_routes.RequestMeter
        ) -> retry_selection.EnrollmentRead:
            meter.charge()
            self.assertEqual((writer, record), (self.scope(RECEIVER), self.record))
            return retry_selection.EnrollmentRead(
                writer, record, self.enrollment, proof.deadline, None, None, proof
            )

        with (
            patch.object(
                retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.SINGLE_ORIGINAL
            ),
            patch.object(retry_selection, "_controller") as fixture_controller,
        ):
            fixture_controller.return_value.read.side_effect = read_enrollment
            context = retry_selection.select(
                self.api,
                self.receiver_run,
                deepcopy(self.edge),
                fixture.C,
                "main",
                self.start + timedelta(minutes=5),
                self.lane.api.floor,
                self.cutover,
                observations=core.ObservationHistory(),
            )
        self.assertFalse(context.can_effect or context.can_prepare)
        self.assertIsNone(context.retry_accounting)
        self.assertEqual(self.lane.api.posts, [])
        return context

    def test_paid_empty_retirement_and_pure_local_compatibility(self) -> None:
        close = self.empty_close()
        before = self.storage.durable()
        context = self.receive(self.proof(close))
        assert context.claim_observer is not None
        settled = context.claim_observer.subject_settlement
        assert settled is not None
        self.assertEqual(settled.settled, (close.scope,))
        self.assertEqual(settled.spent_aliases, ())
        self.assertEqual(self.local.reads, [])
        self.assertEqual(self.storage.coverage, [(close.scope, None)])
        self.assertEqual([call[3] for call in self.calls], [4])
        first_challenge = self.calls[0][2]
        context = self.receive(self.proof(close))
        assert context.claim_observer is not None
        self.assertIsNotNone(context.claim_observer.subject_settlement)
        self.assertNotEqual(self.calls[0][2], first_challenge)
        self.assertEqual([call[3] for call in self.calls], [4])
        context = self.receive(self.proof(close, fault="replay"))
        assert context.claim_observer is not None
        self.assertIsNone(context.claim_observer.subject_settlement)
        self.assertIn({"run_id": WRITER, "run_attempt": 1}, context.frontier["pending"])
        self.assertEqual(self.local.reads, [])
        self.assertEqual([call[3] for call in self.calls], [4])
        context = self.receive(self.proof(close, fault="local"))
        assert context.claim_observer is not None
        self.assertIsNotNone(context.claim_observer.subject_settlement)
        self.assertEqual(self.calls, [])
        self.assertEqual(len(self.local.reads), 1)
        self.assertEqual(self.storage.coverage, [])
        self.assertEqual(self.storage.durable(), before)

    def test_charged_lost_reply_keeps_spend_and_no_admission(self) -> None:
        close, admission, charges = self.charged_close()
        before = self.storage.durable()
        context = self.receive(self.proof(close, charges=charges, admissions=(admission,)))
        assert context.claim_observer is not None
        settled = context.claim_observer.subject_settlement
        assert settled is not None and context.previous is not None
        self.assertEqual(settled.retirements[0].charges, charges)
        self.assertEqual(settled.spent_aliases, admission.binding.allowance_keys)
        self.assertEqual(context.previous["reruns"][fixture.N], self.boundary.original_run)
        graph = self.boundary.original
        subject = recovery.ordinary_subject(graph.pr, graph.source)
        self.assertEqual(context.previous["ordinary_subjects"][subject], self.boundary.original_run)
        self.assertEqual([call[3] for call in self.calls], [4])
        self.assertEqual(
            self.storage.coverage, [(close.scope, (admission.writer, admission.invocation))]
        )
        with (
            patch.object(
                retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.SINGLE_ORIGINAL
            ),
            self.assertRaisesRegex(recovery.RecoveryRefused, "retains a denial"),
        ):
            retry_selection.require_subject_settlement(context, self.boundary, self.scope(RECEIVER))
        with self.assertRaisesRegex(ledger.Refused, "outstanding or spent"):
            self.storage.controller.enroll(self.choose(RECEIVER), self.storage.meter)
        self.assertEqual(self.storage.durable(), before)
        self.assertEqual(self.lane.api.posts, [])

    def test_refusal_keeps_pending_and_never_uses_local_fallback(self) -> None:
        close = self.empty_close()
        before = self.storage.durable()
        for fault in (
            "budget",
            "expiry",
            "coverage",
            "echo",
            "range",
            "io",
            "writer-status",
            "wrong-queue-role",
        ):
            with self.subTest(fault=fault):
                context = self.receive(self.proof(close, fault=fault))
                assert context.claim_observer is not None
                self.assertIsNone(context.claim_observer.subject_settlement)
                self.assertIn({"run_id": WRITER, "run_attempt": 1}, context.frontier["pending"])
                self.assertEqual(self.local.reads, [])
                self.assertEqual([call[3] for call in self.calls], [0 if fault == "budget" else 4])
                self.assertEqual(
                    self.storage.coverage, [] if fault == "budget" else [(close.scope, None)]
                )
                self.assertEqual(len(self.subject_status.reads), int(fault == "wrong-queue-role"))
        self.assertEqual(self.storage.durable(), before)
