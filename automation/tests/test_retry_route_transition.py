"""One durable allowance across an interrupted ordinary and retained visit."""

from __future__ import annotations

import json
import secrets
import unittest
from contextlib import nullcontext
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import ordinary_prospective_fixture as ordinary
import retained_service_fixture as retained
import test_joined_ordinary_service as joined

from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_ledger_approval_source as approval
from boxferry_ci import retry_ledger_local_custody as local
from boxferry_ci import retry_ledger_sqlite as disk
from boxferry_ci import retry_routes, scoped_preparation, scoped_retry


class TransitionLane(retained.RetainedOwnerFixture):
    """Reuse the two modeled owners with the same production bridge and store."""

    def __init__(self, owner: unittest.TestCase) -> None:
        self.moved = False
        self.excluded_observations: tuple[ledger.RunScope, ...] = ()
        self.omit_exclusion_coverage = False
        self.ordinary: ordinary.ProspectiveOrdinaryFixture | None = None
        # The retained fixture normally prepares its archives during startup.
        # Start from its original P-side setup and defer those observation visits.
        self.history = retained._RetainedArchives()
        self.history.starts = {retained.W: retained.route_fixture.WRITER_AT}
        super().__init__(owner)
        custody = getattr(self.bridge.owner.refresh_selection, "__self__", None)
        assert type(custody) is local._Custody
        self.custody = custody
        # Install the existing ordinary owner harness without a second receiver
        # setup or a second lifetime. Retained's generic bridge has full pricing.
        with patch.object(self, "setup_receiver"):
            self.ordinary = self.make_ordinary()
        self.ordinary.lane.bridge = self.bridge
        self.ordinary.lane.approval = self.source
        self.ordinary.lane.view = self.view

        # The completed ordinary pass is at hour 76 and S starts at hour 77.
        instant = retained.route_fixture.WRITER_AT - timedelta(minutes=30)
        self.writer_row = self.provider.actor(joined.WRITER, 3, instant, retained.P)
        self.api.add(self.writer_row)
        self.api.responses[f"actions/runs/{joined.WRITER}/attempts/1"] = self.writer_row.copy()
        self.subject.writer_created = instant

    def make_ordinary(self) -> ordinary.ProspectiveOrdinaryFixture:
        return ordinary.ProspectiveOrdinaryFixture(self, case=self)

    def _retain_graph(self) -> None:
        if self.moved:
            super()._retain_graph()

    def _publish_archives(self) -> None:
        if self.moved:
            super()._publish_archives()

    def _writer(self, run: int, serial: int, instant: datetime) -> None:
        if self.moved:
            super()._writer(run, serial, instant)

    def read_approval(
        self, challenge: str, meter: retry_routes.RequestMeter, deadline: float
    ) -> approval.ApprovalInputs | None:
        if not self.moved:
            assert self.ordinary is not None
            return self.ordinary.read_approval(challenge, meter, deadline)
        return super().read_approval(challenge, meter, deadline)

    def permits_admission(self, admission: ledger.Admission) -> bool:
        if not self.moved:
            assert self.ordinary is not None
            return self.ordinary.permits_admission(admission)
        return super().permits_admission(admission)

    def ordinary_cancellation(
        self, *, committed: bool
    ) -> tuple[ledger.CloseRecord, ledger.Admission, tuple[ledger.ChargeRecord, ...]]:
        assert self.ordinary is not None
        self.ordinary.allocate()
        self.lost_reply = committed  # The stock advance commits before the fixture loses its reply.
        fault = (
            nullcontext()
            if committed
            else patch.object(disk.Storage, "scoped_debit", side_effect=OSError("before commit"))
        )
        with fault:
            state = self.ordinary.visit()
        self.lost_reply = False

        self.assertIn("PR 17: scoped debit outcome is unavailable", state["infrastructure_errors"])
        expected_writes = ["admit", "intent", "charge"] if committed else ["admit", "intent"]
        self.assertEqual(self.writes, expected_writes)
        self.assertEqual(self.ordinary.initiations, [])
        self.assertEqual(self.ordinary.opened, [])
        self.assertEqual(self.provider.send_hops, [])
        self.assertEqual(self.api.posts, [])
        (pending,) = self.pending
        (selection,) = self.enrolled
        admission = selection.admission
        self.assertIs(admission.binding.route, ledger.Route.ORDINARY)
        self.assertEqual(admission.binding.live_base, retained.P)
        self.assertTrue(ledger.matches_admission(pending, admission))
        scope = admission.writer.scope
        pair = {"run_id": scope.run, "run_attempt": scope.attempt}
        self.assertIn(pair, state["recovery_frontier"]["pending"])
        self.assertEqual(state["reruns"], {})
        self.assertEqual(state["ordinary_subjects"], {})

        return self.close_cancelled(admission, pending, committed=committed)

    def cancellation_after_post(
        self, *, lost_reply: bool
    ) -> tuple[ledger.CloseRecord, ledger.Admission, tuple[ledger.ChargeRecord, ...]]:
        assert self.ordinary is not None
        self.ordinary.allocate()
        self.ordinary.lost_reply = lost_reply
        error = "PR 17: GitHub metadata transport failed: OSError"
        if lost_reply:
            # The existing inert opener accepts the request, then loses the reply.
            state = self.ordinary.visit()
            self.assertIn(error, state["infrastructure_errors"])
        else:
            write_bytes = Path.write_bytes
            attempted_output: list[dict[str, Any]] = []

            def cancel_output(path: Path, data: bytes) -> int:
                if path.name != "state.json":
                    return write_bytes(path, data)
                self.assertEqual(self.api.posts, [joined.RAW_POST])
                self.assertFalse(path.exists())
                attempted_output.append(json.loads(data))
                raise OSError("cancelled before sender state write")

            with (
                patch.object(Path, "write_bytes", cancel_output),
                self.assertRaisesRegex(OSError, "cancelled before sender state write"),
            ):
                self.ordinary.visit()
            (state,) = attempted_output
            self.assertNotIn(error, state["infrastructure_errors"])
        self.assertEqual(self.writes, ["admit", "intent", "charge"])
        self.assertEqual(self.api.posts, [joined.RAW_POST])
        (opened_at,) = self.ordinary.opened
        self.assertEqual(self.ordinary.initiations, [opened_at])
        self.assertEqual(self.provider.send_hops, [opened_at])
        self.assert_one_accepted_post()

        (selection,) = self.enrolled
        (pending,) = self.pending
        (witness,) = self.ordinary.confirmed
        admission = selection.admission
        self.assertIs(admission.binding.route, ledger.Route.ORDINARY)
        self.assertEqual(admission.binding.live_base, retained.P)
        self.assertEqual(witness.admission, admission)
        self.assertEqual(witness.charge.request, pending)
        self.assertTrue(ledger.matches_admission(pending, admission))
        binding = admission.binding
        subject = ledger.ordinary_subject(binding.original.pr, binding.original.source)
        self.assertEqual(
            set(pending.allowance_keys),
            {
                f"run:{binding.original_run}",
                f"tested:{binding.original.tested}",
                f"subject:{subject}",
            },
        )
        self.assertEqual(state["reruns"], {binding.original.tested: binding.original_run})
        self.assertEqual(state["ordinary_subjects"], {subject: binding.original_run})
        self.assertEqual(state["run_id"], admission.writer.scope.run)
        close, admission, charges = self.close_cancelled(admission, pending, committed=True)
        self.assertEqual(charges, (witness.charge,))
        return close, admission, charges

    def assert_one_accepted_post(self) -> None:
        # The provider's cumulative wire trace survives the graph move and
        # fixture reset, unlike a visit-local list of POSTs.
        path = f"/repos/{self.api.repository}/{joined.RAW_POST[0]}"
        sends = [row for row in self.provider.requests_seen if row[:2] == ("POST", path)]
        self.assertEqual(sends, [("POST", path, 200)])

    def close_cancelled(
        self, admission: ledger.Admission, pending: ledger.ClaimRequest, *, committed: bool
    ) -> tuple[ledger.CloseRecord, ledger.Admission, tuple[ledger.ChargeRecord, ...]]:
        scope = admission.writer.scope
        # Cancellation has no publication. The independent modeled owner
        # closes the exact admitted leaf through the same ordered store.
        cancelled = {
            **self.writer_row,
            "status": "completed",
            "conclusion": "cancelled",
            "updated_at": (
                core.utc(self.writer_row["created_at"]) + timedelta(seconds=1)
            ).isoformat(),
        }
        self.api.add(cancelled)
        self.api.responses[f"actions/runs/{scope.run}/attempts/1"] = cancelled.copy()
        self.assertNotIn(scope.run + 10000, self.api.archives)
        self.assertNotIn(f"actions/runs/{scope.run}/artifacts?per_page=100", self.api.responses)
        self.known[scope] = admission.writer, admission.invocation
        close = self.store.close(scope, self.maintenance)
        # Reopen the authoritative state through the controller's witness
        # read, within the original lifetime. No new genesis or sender.
        challenge = secrets.token_hex(32)
        observed = self.store.read_closed(close, self.minimum, challenge, self.maintenance)
        assert observed is not None
        self.assertEqual((observed.close, observed.challenge), (close, challenge))
        self.assertIs(observed.complete_senders, True)
        self.assertEqual(
            tuple(charge.request for charge in observed.charges), (pending,) if committed else ()
        )
        self.assertEqual(self.store.settle(close, self.maintenance), observed.charges)
        retained.trace_wire(
            "JOINED_ORDINARY_CANCELLATION",
            {
                "writes": self.writes,
                "cancelled_run": scope.run,
                "closed_charges": len(observed.charges),
                "posts": self.api.posts,
            },
        )
        return close, admission, observed.charges

    def advance_main(self) -> None:
        self.moved = True
        boundary = self.boundary
        old_runs = {run: self.api.runs[run] for run in (joined.EDGE, joined.WRITER)}
        status = f"commits/{boundary.original.tested}/statuses?per_page=100"
        earlier_status = self.api.responses[status][:]
        self._retain_graph()
        # The normal retained fixture starts with R as its observation edge.
        # This history keeps the earlier P edge and both intervening slots.
        self.api.runs.update(old_runs)
        self.api.responses[status] = earlier_status
        actor = self.provider.actor

        def next_actor(run: int, ordinal: int, instant: datetime, target: str) -> dict:
            return actor(run, ordinal + 2, instant, target)

        publication_start = len(self.provider.requests_seen)
        with patch.object(self.provider, "actor", side_effect=next_actor):
            self._publish_archives()
        publication = self.provider.requests_seen[publication_start:]
        self.boundary = boundary
        self._writer(retained.W, 6, self.history.starts[retained.W])
        self.assertEqual(self.api.responses["git/ref/heads/main"]["object"]["sha"], retained.B)
        self.assertEqual(self.s.observation.binding.birth, self.route.birth)
        self.assertEqual(self.r.observation.binding.birth, self.route.birth)
        self.assertEqual(self.r.observation.binding.target, retained.B)
        self.assertEqual(self.r.observation.preparation, self.s.commitment)

        # Establish the two exclusions before the successor's controller read.
        # S used the real reserve/close path. Reopen its exact empty closure.
        prep = self.s.observation.publisher
        self.assertIs(self.s.observation.stage, scoped_preparation.Stage.PREPARATION)
        self.assertEqual(prep, self.history.scopes[retained.S])
        self.assertEqual(self.commitment.preparation_entry, self.entry)
        self.assertEqual(self.preparation_close.scope, prep)
        self.assertEqual(self.preparation_close.entry.lineage, self.entry.lineage)
        self.assertGreater(self.preparation_close.entry.sequence, self.entry.sequence)
        challenge = secrets.token_hex(32)
        closed = self.store.read_closed(
            self.preparation_close, self.entry, challenge, self.maintenance
        )
        assert closed is not None
        self.assertEqual((closed.close, closed.challenge), (self.preparation_close, challenge))
        self.assertTrue(closed.checkpoint.covers(self.entry))
        self.assertIs(closed.complete_senders, True)
        self.assertEqual(closed.charges, ())

        # R was the inert publication on the old tested candidate. The only
        # emitted POST was its exact scoped eligibility status.
        history = self.r.observation.publisher
        self.assertIs(self.r.observation.stage, scoped_preparation.Stage.HISTORICAL)
        self.assertEqual(history, self.history.scopes[retained.R])
        target = f"/repos/{self.api.repository}/statuses/{boundary.original.tested}"
        self.assertEqual([path for method, path, _ in publication if method == "POST"], [target])
        page = core.receipt_status_page(self.api.responses[status])
        context = core.admission_status_name(retained.C, "pull_request", boundary.original.pr)
        self.assertTrue(core.status_names_pass(self.api, page[0], context, history.run))
        published = core.decode_artifact(self.api.archives[self.r.archive_id])
        self.assertFalse(published["recovery_frontier"]["authority"])
        self.assertTrue(published["recovery_frontier"]["observation_only"])
        self.excluded_observations = (prep, history)
        self.assertEqual(
            [
                self.api.runs[run]["run_number"]
                for run in (joined.EDGE, joined.WRITER, retained.S, retained.R, retained.W)
            ],
            [2, 3, 4, 5, 6],
        )

    def visit_receiver(
        self,
        *,
        route: scoped_retry.ScopedRetry,
        close: ledger.CloseRecord | None = None,
        admission_record: ledger.Admission | None = None,
        fault: str = "",
        reuse: bool = True,
        paid_enrollment_reads: int = 0,
        excluded_observations: tuple[ledger.RunScope, ...] = (),
    ) -> dict[str, Any]:
        # Keep the older settlement edge without replacing the S/R receipts.
        with patch.object(joined, "EDGE", self.boundary.observer.run):
            return super().visit_receiver(
                route=route,
                close=close,
                admission_record=admission_record,
                fault="missing-coverage" if self.omit_exclusion_coverage else fault,
                reuse=reuse,
                paid_enrollment_reads=paid_enrollment_reads,
                excluded_observations=(*excluded_observations, *self.excluded_observations),
            )

    def retained_successor(self, close: ledger.CloseRecord, admission: ledger.Admission) -> dict:
        self.allocate()
        return self.visit_joined(close, admission)


class RetryRouteTransitionTests(unittest.TestCase):
    def assert_transition(self, *, committed: bool, lost_post_reply: bool | None = None) -> None:
        lane = TransitionLane(self)
        store, minimum = lane.store, lane.minimum
        close, admission, charges = (
            lane.ordinary_cancellation(committed=committed)
            if lost_post_reply is None
            else lane.cancellation_after_post(lost_reply=lost_post_reply)
        )
        lane.advance_main()
        dispatch = scoped_retry.ScopedRetry.dispatch_retained
        with patch.object(
            scoped_retry.ScopedRetry, "dispatch_retained", autospec=True, side_effect=dispatch
        ) as retained_dispatch:
            state = lane.retained_successor(close, admission)
        retained_dispatch.assert_called_once()
        assert lane.receiver is not None and lane.receiver.claim_observer is not None
        settlement = lane.receiver.claim_observer.subject_settlement
        assert settlement is not None, state["infrastructure_errors"]
        (retired,) = settlement.retirements
        self.assertEqual((retired.close, retired.charges), (close, charges))
        self.assertEqual(len(lane.close_challenges), 1)
        self.assertEqual(settlement.receiver, lane.scope(retained.W))
        self.assertEqual(settlement.excluded, lane.excluded_observations)
        self.assertFalse(state["recovery_frontier"]["authority"])
        self.assertTrue(state["recovery_frontier"]["observation_only"])
        original = admission.binding.original
        subject = ledger.ordinary_subject(original.pr, original.source)
        if committed:
            self.assertEqual(set(settlement.spent_aliases), set(charges[0].request.allowance_keys))
            self.assertEqual(state["reruns"], {original.tested: admission.binding.original_run})
            self.assertEqual(state["ordinary_subjects"], {subject: admission.binding.original_run})
            self.assertIn(
                "PR 17: retained-original recovery refused: "
                "subject reconciliation retains a denial or changed restriction",
                state["infrastructure_errors"],
            )
            self.assertEqual(lane.phases("cold-quote"), [])
            self.assertEqual(lane.approvals, [])
            self.assertEqual(lane.writes, [])
            self.assertEqual(lane.provider.debits, [])
            self.assertEqual(lane.requests_opened, [])
            self.assertEqual(lane.pending, [])
            self.assertEqual(lane.api.posts, [])
            if lost_post_reply is not None:
                lane.assert_one_accepted_post()
                self.assertNotIn(close.scope.run + 10000, lane.api.archives)
                self.assertIs(lane.store, store)
                self.assertEqual(lane.minimum, minimum)
                self.assertEqual(close.entry.lineage, minimum.lineage)
        else:
            self.assertEqual(settlement.spent_aliases, ())
            self.assertEqual(
                lane.writes,
                ["admit", "intent", "charge"],
                (state["infrastructure_errors"], lane.failures),
            )
            (confirmation,) = lane.signals
            (debit,) = lane.provider.debits
            self.assertEqual(confirmation.charge, debit)
            selected = confirmation.admission.binding
            self.assertIs(selected.route, ledger.Route.RETAINED_ORIGINAL)
            self.assertEqual((selected.original, selected.live_base), (original, retained.B))
            self.assertEqual(
                (selected.original_run, selected.original_attempt),
                (admission.binding.original_run, admission.binding.original_attempt),
            )
            self.assertEqual(selected.preparation, lane.commitment.digest)
            self.assertEqual(selected.allowance_keys, admission.binding.allowance_keys)
            self.assertEqual(
                tuple(receipt.publisher_run for receipt in selected.receipts), (retained.R,)
            )
            self.assertEqual(lane.api.posts, [joined.RAW_POST])
            self.assertEqual(len(lane.requests_opened), 1)

    def test_committed_ordinary_debit_fences_retained_successor_after_cancellation(self) -> None:
        self.assert_transition(committed=True)

    def test_unspent_ordinary_cancellation_allows_the_same_retained_visit(self) -> None:
        self.assert_transition(committed=False)

    def test_accepted_ordinary_post_with_lost_reply_fences_retained_successor(self) -> None:
        self.assert_transition(committed=True, lost_post_reply=True)

    def test_delivered_ordinary_post_without_state_fences_retained_successor(self) -> None:
        self.assert_transition(committed=True, lost_post_reply=False)

    def test_retained_successor_refuses_missing_observation_coverage(self) -> None:
        self.assert_missing_coverage(delivered=False)

    def test_archive_free_delivery_cannot_settle_without_observation_coverage(self) -> None:
        self.assert_missing_coverage(delivered=True)

    def assert_missing_coverage(self, *, delivered: bool) -> None:
        lane = TransitionLane(self)
        if delivered:
            close, admission, charges = lane.cancellation_after_post(lost_reply=False)
            self.assertEqual(len(charges), 1)
        else:
            close, admission, charges = lane.ordinary_cancellation(committed=False)
            self.assertEqual(charges, ())
        lane.advance_main()
        lane.omit_exclusion_coverage = True
        state = lane.retained_successor(close, admission)
        assert lane.receiver is not None and lane.receiver.claim_observer is not None
        self.assertIsNone(lane.receiver.claim_observer.subject_settlement)
        self.assertEqual(lane.subject_coverage_reads, 1)
        self.assertEqual(lane.subject_status_reads, 0)
        self.assertEqual(lane.close_challenges, [])
        self.assertIn(
            "PR 17: retained-original recovery refused: "
            "exact subject reconciliation is unavailable",
            state["infrastructure_errors"],
        )
        self.assertFalse(state["recovery_frontier"]["authority"])
        self.assertTrue(state["recovery_frontier"]["observation_only"])
        self.assertEqual(state["reruns"], {})
        self.assertEqual(state["ordinary_subjects"], {})
        self.assertEqual(lane.phases("cold-quote"), [])
        self.assertEqual(lane.approvals, [])
        self.assertEqual(lane.writes, [])
        self.assertEqual(lane.provider.debits, [])
        self.assertEqual(lane.requests_opened, [])
        self.assertEqual(lane.api.posts, [])
        if delivered:
            lane.assert_one_accepted_post()
            self.assertNotIn(close.scope.run + 10000, lane.api.archives)
