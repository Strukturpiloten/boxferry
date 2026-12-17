"""Recover a real ordinary debit without the sending writer's checkpoint."""

from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import patch

import test_joined_ordinary_service as fixture
from ordinary_prospective_fixture import ProspectiveOrdinaryFixture

from boxferry_ci import eligibility as core
from boxferry_ci import recovery
from boxferry_ci import retry_accounting as ledger


class BeforeCheckpoint(RuntimeError):
    """Stop the worker before its first state file write."""


class ProspectiveOrdinaryCrashTests(unittest.TestCase):
    def test_cancelled_writer_without_checkpoint_restores_exact_spend(self) -> None:
        lane = ProspectiveOrdinaryFixture(self, ordinary_quote=True)
        case = lane.case
        lane.allocate()
        appointment = lane.appointment
        assert appointment is not None
        scope = appointment.writer.scope
        target = appointment.record.catalog.subject
        graph = ledger.Graph(target.pr, target.head, target.tested, target.base)
        original = target.run
        self.assertEqual(graph, case.boundary.original)
        subject = recovery.ordinary_subject(graph.pr, graph.source)
        aliases = {f"run:{original}", f"tested:{graph.tested}", f"subject:{subject}"}
        self.assertEqual((original, target.attempt), (50, 1))
        self.assertEqual((case.boundary.original_run, case.boundary.original_attempt), (50, 1))
        self.assertIn(appointment.route, appointment.record.routes)
        # The protected coverage callback compares against the appointment
        # retained before execution, never against a leaf learned from spend.
        case.known[scope] = appointment.writer, appointment.invocation
        self.assertNotIn(scope.run + 10000, case.api.archives)
        publisher_archive = case.api.archives[fixture.EDGE + 10000]
        before = core.decode_artifact(publisher_archive)
        self.assertNotIn(graph.tested, before["reruns"])
        self.assertNotIn(original, before["reruns"].values())
        self.assertNotIn(subject, before.get("ordinary_subjects", {}))
        self.assertEqual(before["recovery_frontier"]["pending"], [])
        prior_attempt = case.provider.original_run.copy()
        lane.lost_reply = True
        cutoffs: list[Path] = []
        write = Path.write_bytes

        def interrupt(output: Path, data: bytes) -> int:
            if output.name != "state.json":
                return write(output, data)
            self.assertFalse(output.exists())
            self.assertEqual(case.api.posts, [fixture.RAW_POST])
            self.assertEqual(len(lane.confirmed), 1)
            self.assertEqual(case.writes, ["admit", "intent", "charge"])
            self.assertEqual(case.provider.send_hops, lane.opened)
            self.assertIs(case.provider.service_client, case.client)
            cutoffs.append(output)
            raise BeforeCheckpoint("sender lost before publishing state")

        with (
            patch.object(Path, "write_bytes", autospec=True, side_effect=interrupt),
            self.assertRaisesRegex(BeforeCheckpoint, "lost before publishing state"),
        ):
            lane.visit()

        (output,) = cutoffs
        self.assertFalse(output.exists())
        self.assertEqual([end - start for _, start, end in lane.lane.approval_reads], [1])
        self.assertIsNotNone(case.quote)
        assert case.quote is not None
        self.assertEqual(
            (case.quote["cap"], case.quote["setup"], case.quote["claim"]), (468, 13, 181)
        )
        self.assertEqual(case.quote["before"], 250)
        self.assertEqual(lane.initiations, lane.opened)
        self.assertEqual(len(lane.opened), 1)
        self.assertTrue(
            any(
                "GitHub metadata transport failed: OSError" in reason
                for _, chain, _ in case.failures
                for _, reason in chain
            )
        )
        (witness,) = lane.confirmed
        self.assertTrue(witness.writer_open)
        admitted = witness.admission
        self.assertEqual((admitted.writer, admitted.invocation), case.known[scope])
        self.assertIs(admitted.binding.route, appointment.route)
        self.assertEqual(admitted.binding.original, graph)
        self.assertEqual(set(admitted.binding.allowance_keys), aliases)
        self.assertEqual(admitted.generation, appointment.record.catalog.generation)
        self.assertEqual(witness.charge.entry.lineage, appointment.minimum.lineage)
        (original_receipt,) = case.receipts

        # The provider records terminal cancellation for the exact run and
        # attempt. There is no successful completion or uploaded checkpoint
        # for it. In particular no archive is removed or rewritten.
        cancelled = {**case.writer_row, "status": "completed", "conclusion": "cancelled"}
        case.api.add(cancelled)
        case.api.responses[f"actions/runs/{scope.run}/attempts/{scope.attempt}"] = cancelled.copy()
        inventory = f"actions/runs/{scope.run}/artifacts?per_page=100"
        self.assertNotIn(inventory, case.api.responses)
        case.api.responses[inventory] = {"total_count": 0, "artifacts": []}
        close = case.store.close(scope, case.maintenance)
        self.assertEqual(close.scope, scope)
        self.assertEqual(close.entry.lineage, appointment.minimum.lineage)
        self.assertLess(appointment.minimum.sequence, witness.charge.entry.sequence)
        self.assertLess(witness.charge.entry.sequence, close.entry.sequence)
        (charge,) = case.store.settle(close, case.maintenance)
        self.assertEqual(charge, witness.charge)
        self.assertTrue(ledger.matches_admission(charge.request, admitted))
        self.assertEqual(set(charge.request.allowance_keys), aliases)

        case._rotate()
        lane.allocate()
        writes = case.writes.copy()
        state = lane.visit(close, prior_admission=admitted)
        assert case.receiver is not None and case.receiver.claim_observer is not None
        settlement = case.receiver.claim_observer.subject_settlement
        assert settlement is not None
        self.assertEqual(settlement.receiver, case.scope(case.writer_row["id"]))
        self.assertEqual(settlement.boundary.minimum, appointment.minimum)
        (retirement,) = settlement.retirements
        self.assertEqual((retirement.close, retirement.charges), (close, (charge,)))
        self.assertEqual(set(settlement.spent_aliases), aliases)
        self.assertEqual(
            [end - start for name, start, end, _ in case.hops if name == "closure"], [4]
        )
        self.assertEqual(len(case.close_challenges), 1)
        self.assertEqual((case.subject_coverage_reads, case.subject_status_reads), (1, 1))
        self.assertEqual(state["ordinary_subjects"], {subject: original})
        self.assertEqual(state["reruns"], {graph.tested: original})
        self.assertNotIn(
            {"run_id": scope.run, "run_attempt": scope.attempt},
            state["recovery_frontier"]["pending"],
        )
        self.assertFalse(case.receiver.can_effect)
        self.assertFalse(case.receiver.can_prepare)

        # The live confirmation wrapper validates the actual selected context
        # and requires the precise retained-denial response in that context.
        self.assertTrue(case.checked_live_spend_denial)
        (revalidated,) = case.receipts
        self.assertIsNot(revalidated, original_receipt)
        self.assertEqual((revalidated.run_id, revalidated.run_attempt), (fixture.EDGE, 1))
        self.assertEqual(revalidated.artifact_identity, original_receipt.artifact_identity)
        self.assertEqual(revalidated.publisher_identity, original_receipt.publisher_identity)
        self.assertTrue(revalidated.status_page)
        self.assertEqual(revalidated.report["status"], "pass")
        self.assertEqual(
            (
                revalidated.report["pull_request"],
                revalidated.report["source_head_sha"],
                revalidated.report["candidate_sha"],
                revalidated.report["base_sha"],
            ),
            (graph.pr, graph.source, graph.tested, graph.base),
        )
        self.assertEqual(case.api.archives[fixture.EDGE + 10000], publisher_archive)
        self.assertEqual(case.provider.original_run, prior_attempt)
        self.assertEqual(
            (prior_attempt["run_attempt"], prior_attempt["conclusion"]), (1, "failure")
        )
        self.assertNotIn(scope.run + 10000, case.api.archives)
        self.assertEqual(case.api.responses[inventory], {"total_count": 0, "artifacts": []})
        self.assertFalse({"route", "issue", "protected-host"} & {name for name, *_ in case.hops})
        self.assertIsNone(case.quote)
        self.assertEqual(case.writes, writes)
        self.assertEqual(len(lane.lane.approval_reads), 1)
        self.assertEqual(lane.lane.protected_enrollment.call_count, 1)
        self.assertEqual(lane.lane.protected_intent.call_count, 1)
        self.assertEqual(lane.lane.protected_debit.call_count, 1)
        self.assertEqual(case.api.posts, [fixture.RAW_POST])
