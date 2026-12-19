"""Disconnected fixtures for a single ordered custody across two writer profiles."""

from __future__ import annotations

import unittest
from contextlib import nullcontext
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch
from urllib.request import Request

import retained_service_fixture as retained
import test_joined_ordinary_service as joined
from test_interleaved_scoped_747 import LOST_REPLY, PASS, InterleavedOwner
from test_retry_route_transition import TransitionLane

from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_ledger_approval_source as approval
from boxferry_ci import retry_ledger_local_custody as local
from boxferry_ci import retry_ledger_scoped_bridge as bridge
from boxferry_ci import retry_ledger_sqlite as disk
from boxferry_ci import retry_routes, scoped_retry
from boxferry_ci import retry_subject_selection as subject
from boxferry_ci.retry_ledger_records import Policy, State

RETAINED_REFUSAL = "PR 17: retained-original recovery refused: "
PRICE_REFUSAL = RETAINED_REFUSAL + "ordinary reservation cannot price a retained route"
SPEND_REFUSAL = RETAINED_REFUSAL + "subject reconciliation retains a denial or changed restriction"
COVERAGE_REFUSAL = RETAINED_REFUSAL + "exact subject reconciliation is unavailable"


@dataclass(frozen=True)
class ClosedOrdinary:
    close: ledger.CloseRecord
    admission: ledger.Admission
    charges: tuple[ledger.ChargeRecord, ...]
    requests: int
    settled_checkpoint: ledger.Checkpoint | None


class OptimizedTransitionLane(TransitionLane):
    """Reuse the original graph and its retained receipts on one live store."""

    def successor_authority(self) -> bridge.RetainedSuccessorAuthority | None:
        return None

    def make_bridge(
        self,
        place: disk.Placement,
        anchor: Path,
        lifetime: float,
        bounds: local.LocalBounds,
        policy: Policy,
        deadline: float,
    ) -> bridge.ScopedLocalHostBridge:
        authority = self.successor_authority()
        return bridge.ScopedLocalHostBridge(
            place,
            anchor,
            lifetime,
            self.bridge_ports,
            bounds,
            policy,
            subject.ORDINARY_LIMITS,
            self.maintenance,
            issue_deadline=deadline,
            allow_bounded_ordinary=True,
            allow_immutable_blob_batches=True,
            allow_retained_successor=authority is not None,
            retained_successor_authority=authority,
        )

    def make_ordinary(self) -> InterleavedOwner:
        writer = InterleavedOwner(self, case=self)
        writer.lane.bridge_ports = self.bridge_ports
        writer.lane.bounded_ordinary = True
        return writer

    def close_optimized_ordinary(self, *, lost_reply: bool, settle: bool = True) -> ClosedOrdinary:
        self.assertTrue(settle or not lost_reply)
        ordinary = self.ordinary
        assert isinstance(ordinary, InterleavedOwner)
        ordinary.allocate()
        execution = ordinary.stock_execution
        assert execution is not None
        assert ordinary.appointment is not None
        self.assertEqual(execution.scope.proposer, ordinary.appointment.writer)
        self.assertEqual(self.api.immutable_batches, [])
        self.assertEqual(self.api.posts, [])
        self.assertEqual(self.writes, [])
        ordinary.lost_reply = lost_reply

        initialize = core.GitHub.__init__
        run_service = core.service
        authorize = disk.Storage._authorize
        inert_open = self.api.open
        accepted_at: list[int] = []
        reader: bridge.OrdinaryBlobReader | None = None
        rejected_charges: list[int] = []

        def appoint(client: core.GitHub, repository: str, token: str) -> None:
            nonlocal reader
            initialize(client, repository, token)
            if reader is not None:
                return
            self.assertEqual((repository, token), (self.api.repository, "offline-only"))
            self.assertIsNone(self.client)
            reader = bridge.OrdinaryBlobReader.for_client(execution, client)
            owner = execution.owner
            assert isinstance(owner, Mock)

            def read(candidate: bridge.LocalExecution) -> bridge.OrdinaryBlobReader:
                self.assertIs(candidate, execution)
                assert reader is not None
                return reader

            owner.ordinary_blob_reader.side_effect = read

        def run(
            client: core.GitHub,
            *,
            event_name: str,
            event: dict[str, Any],
            implementation: str,
            run_id: int,
            output: Path,
            now: datetime | None = None,
            scoped_retry: scoped_retry.ScopedRetry | None = None,
        ) -> dict[str, Any]:
            assert reader is not None
            self.assertIs(client, self.client)
            with ordinary.lane.bridge.ordinary_blob_visit(client):
                return run_service(
                    client,
                    event_name=event_name,
                    event=event,
                    implementation=implementation,
                    run_id=run_id,
                    output=output,
                    now=now,
                    scoped_retry=scoped_retry,
                )

        def open_inert(request: Request, timeout: float) -> object:
            if request.get_method() != "POST" or not request.selector.endswith(
                "/rerun-failed-jobs"
            ):
                return inert_open(request, timeout)
            assert self.client is not None
            self.assertEqual(request.selector, f"/repos/{self.api.repository}/{joined.RAW_POST[0]}")
            self.assertEqual(self.writes, ["admit", "intent", "charge"])
            self.assertEqual(ordinary.initiations, [self.client.requests])
            (witness,) = ordinary.confirmed
            self.assertEqual(witness.admission.writer, execution.scope.proposer)
            response = inert_open(request, timeout)
            accepted_at.append(self.client.requests)
            return response

        def stop_before_commit(
            storage: disk.Storage, value: dict[str, Any], state: State, now: datetime
        ) -> datetime | None:
            expiry = authorize(storage, value, state, now)
            if value["kind"] == "charge":
                assert self.client is not None
                self.assertIsNotNone(expiry)
                self.assertEqual(self.writes, ["admit", "intent"])
                rejected_charges.append(self.client.requests)
                raise OSError("inert interruption after authorization and before debit commit")
            return expiry

        fault = (
            nullcontext()
            if lost_reply
            else patch.object(disk.Storage, "_authorize", stop_before_commit)
        )
        with (
            patch.object(core.GitHub, "__init__", appoint),
            patch.object(core, "service", side_effect=run),
            patch.object(self.api, "open", side_effect=open_inert),
            fault,
        ):
            state = ordinary.visit()
        client = self.client
        quote = self.quote
        assert client is not None and quote is not None
        self.assertEqual(len(self.api.immutable_batches), 5)
        self.assertEqual((quote["setup"], quote["claim"], quote["cap"]), (13, 115, 468))
        self.assertLessEqual(quote["before"] + 13 + 115, 468)
        self.assertLessEqual(client.requests, 468)
        self.assertEqual(state["reports"][self.boundary.original.tested]["status"], "pass")
        self.assertEqual(state["state_source"], f"trusted-run:{PASS}")
        receipt = ordinary.receipt
        assert receipt is not None
        self.assertEqual((receipt.run_id, receipt.run_attempt), (PASS, 1))
        self.assertEqual(self.subject_coverage_reads, 1)
        self.assertFalse(state["recovery_frontier"]["authority"])

        (selected,) = self.enrolled
        (pending,) = self.pending
        admission = selected.admission
        self.assertIs(admission.binding.route, ledger.Route.ORDINARY)
        self.assertEqual(admission.binding.original, self.boundary.original)
        self.assertTrue(ledger.matches_admission(pending, admission))
        self.assertIn(
            {"run_id": admission.writer.scope.run, "run_attempt": 1},
            state["recovery_frontier"]["pending"],
        )
        origin = admission.binding.original
        subject_key = ledger.ordinary_subject(origin.pr, origin.source)
        aliases = {
            f"run:{admission.binding.original_run}",
            f"tested:{origin.tested}",
            f"subject:{subject_key}",
        }
        self.assertEqual(set(pending.allowance_keys), aliases)
        if lost_reply:
            self.assertEqual(rejected_charges, [])
            self.assertIn(LOST_REPLY, state["infrastructure_errors"])
            self.assertEqual(state["reruns"], {origin.tested: admission.binding.original_run})
            self.assertEqual(
                state["ordinary_subjects"], {subject_key: admission.binding.original_run}
            )
            self.assertEqual(self.writes, ["admit", "intent", "charge"])
            self.assertEqual(self.api.posts, [joined.RAW_POST])
            self.assert_one_accepted_post()
            (opened,) = ordinary.opened
            self.assertEqual(ordinary.initiations, [opened])
            self.assertEqual(accepted_at, [opened])
            self.assertEqual(self.provider.send_hops, [opened])
            self.assertEqual(client.requests, opened)
        else:
            self.assertEqual(len(rejected_charges), 1)
            self.assertIn(
                "PR 17: scoped debit outcome is unavailable", state["infrastructure_errors"]
            )
            self.assertEqual(state["reruns"], {})
            self.assertEqual(state["ordinary_subjects"], {})
            self.assertEqual(self.writes, ["admit", "intent"])
            self.assertEqual(ordinary.initiations, [])
            self.assertEqual(ordinary.opened, [])
            self.assertEqual(accepted_at, [])
            self.assertEqual(self.api.posts, [])
            self.assertEqual(self.provider.send_hops, [])

        # Close and settle the sender once. The receiver's metered read is
        # the only challenged closure read for this writer.
        scope = admission.writer.scope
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
        self.assertNotIn(f"actions/runs/{scope.run}/artifacts?per_page=100", self.api.responses)
        self.known[scope] = admission.writer, admission.invocation
        before_close = self.external_requests
        close = self.store.close(scope, self.maintenance)
        self.assertGreater(self.external_requests, before_close)
        settled_checkpoint = None
        charges: tuple[ledger.ChargeRecord, ...] = ()
        if settle:
            before_settle = self.external_requests
            charges = self.store.settle(close, self.maintenance)
            self.assertGreater(self.external_requests, before_settle)
            anchored = self.custody.read(self.maintenance)
            self.assertIsNone(anchored.pending)
            self.assertTrue(anchored.pin.minimum.covers(close.entry))
            # The stock append persists one settlement for the earlier committed intent.
            self.assertEqual(anchored.pin.minimum.sequence, close.entry.sequence + 1)
            settled_checkpoint = anchored.pin.minimum
        self.assertEqual(charges, tuple(witness.charge for witness in ordinary.confirmed))
        self.assertEqual(len(charges), int(lost_reply))
        self.assertNotIn(close.scope.run + 10000, self.api.archives)
        # No predecessor artifact is created from the local service output.
        earlier = ClosedOrdinary(close, admission, charges, client.requests, settled_checkpoint)
        self.ordinary_retirement = earlier
        return earlier

    def visit_unbatched_retained(self, earlier: ClosedOrdinary) -> dict[str, Any]:
        batches = tuple(self.api.immutable_batches)
        store, minimum = self.store, self.minimum
        ordinary_client = self.client
        self.advance_main()
        state = self.retained_successor(earlier.close, earlier.admission)
        self.assertIs(self.store, store)
        self.assertEqual(self.minimum, minimum)
        self.assertEqual(earlier.close.entry.lineage, minimum.lineage)
        self.assertNotIn(earlier.close.scope.run + 10000, self.api.archives)
        self.assertEqual(tuple(self.api.immutable_batches), batches)
        self.assertIsNot(self.client, ordinary_client)
        self.assertFalse(state["recovery_frontier"]["authority"])
        self.assertTrue(state["recovery_frontier"]["observation_only"])
        assert self.client is not None
        self.assertLessEqual(self.client.requests, 468)
        return state

    def assert_closed_settlement(self, earlier: ClosedOrdinary) -> None:
        assert self.receiver is not None and self.receiver.claim_observer is not None
        settlement = self.receiver.claim_observer.subject_settlement
        assert settlement is not None
        (retired,) = settlement.retirements
        self.assertEqual((retired.close, retired.charges), (earlier.close, earlier.charges))
        self.assertEqual(settlement.receiver, self.scope(retained.W))
        self.assertEqual(settlement.excluded, self.excluded_observations)
        self.assertEqual(len(self.close_challenges), 1)
        self.assertEqual(self.subject_coverage_reads, 1)
        self.assertEqual(
            set(settlement.spent_aliases),
            {key for charge in earlier.charges for key in charge.request.allowance_keys},
        )

    def assert_no_retained_send(self) -> None:
        self.assertEqual(self.phases("cold-quote"), [])
        self.assertEqual(self.phases("full-quote"), [])
        self.assertEqual(self.approvals, [])
        self.assertEqual(self.writes, [])
        self.assertEqual(self.pending, [])
        self.assertEqual(self.provider.debits, [])
        self.assertEqual(self.signals, [])
        self.assertEqual(self.requests_opened, [])
        self.assertEqual(self.provider.send_hops, [])
        self.assertEqual(self.api.posts, [])


class V4OptimizedRouteTransitionTests(unittest.TestCase):
    def test_unspent_optimized_predecessor_cannot_change_v4_pricing(self) -> None:
        lane = OptimizedTransitionLane(self)
        earlier = lane.close_optimized_ordinary(lost_reply=False)
        self.assertEqual(earlier.charges, ())
        state = lane.visit_unbatched_retained(earlier)
        lane.assert_closed_settlement(earlier)
        self.assertIn(PRICE_REFUSAL, state["infrastructure_errors"])
        self.assertNotIn(SPEND_REFUSAL, state["infrastructure_errors"])
        self.assertNotIn(COVERAGE_REFUSAL, state["infrastructure_errors"])
        lane.assert_no_retained_send()


class RejectedWriterProbe(Exception):
    """Stop the disconnected scenario after the cross-writer appointment refusal."""


class RetainedSuccessorLane(OptimizedTransitionLane):
    retained_execution: bridge.LocalExecution | None = None

    def route_for_visit(self) -> scoped_retry.ScopedRetry:
        route = super().route_for_visit()
        assert route.retained is not None
        return replace(route, retained=replace(route.retained, cold_read_cost=None))

    def read_subject_close(
        self,
        record: ledger.CloseRecord,
        minimum: ledger.Checkpoint,
        challenge: str,
        meter: retry_routes.RequestMeter,
    ) -> ledger.VerifiedClosed | None:
        assert self.client is not None
        before = self.client.requests
        verified = self.bridge.read_retained_predecessor(record, minimum, challenge, meter)
        self.assertGreater(self.client.requests, before)
        assert verified is not None
        self.assertIs(verified.complete_senders, True)
        self.assertEqual((verified.close, verified.challenge), (record, challenge))
        earlier = self.ordinary_retirement
        self.assertEqual((verified.close, verified.charges), (earlier.close, earlier.charges))
        if earlier.settled_checkpoint is not None:
            self.assertTrue(verified.checkpoint.covers(earlier.settled_checkpoint))
        return verified

    def retained_principal(self, appointment: retained.Appointment) -> bridge.Principal:
        # Allocate the new principal from the independent W appointment and
        # existing R artifact metadata. The live proof must agree at approval.
        expires = core.utc(
            self.api.responses[f"actions/artifacts/{self.r.archive_id}"]["expires_at"]
        )
        retained_scope = bridge.RetainedScope(
            self.commitment.digest,
            self.r.observation.publisher,
            self.r.archive_id,
            expires,
        )
        return bridge.Principal(
            bridge.LocalScope(
                appointment.writer,
                appointment.boundary,
                appointment.expires,
                appointment.issue_deadline,
                retained_scope,
            ),
            b"disconnected retained successor boot",
            appointment.invocation,
        )

    def retained_approval_source(
        self, appointment: retained.Appointment
    ) -> approval.ApprovalSource:
        return approval.ApprovalSource(
            approval.ApprovalPorts(self.read_approval, lambda: self.receiver),
            issue_deadline=appointment.issue_deadline,
            cost=ledger.Cost(1, 0.5),
        )
