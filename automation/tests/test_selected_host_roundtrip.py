"""Connect the selected service and local host ledger without provider or authority I/O."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import test_observer_settlement as observer
import test_retry_cutover as fixture
import test_retry_routes as routes
import test_retry_selection as selector
import test_scoped_predecessor_accounting as predecessor

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_cutover, retry_ledger, retry_routes, retry_selection
from boxferry_ci import retry_accounting as accounting
from boxferry_ci import retry_ledger_sqlite as disk
from boxferry_ci.retry_ledger_records import State


class LocalControllerFixture(selector.ControllerFixture):
    """Test policy and coverage facts for a local SQLite placement."""

    def __init__(self, directory: Path) -> None:
        super().__init__()
        self.generation = "e" * 64
        self.genesis = accounting.Checkpoint(0, "0" * 64, "9" * 64)
        self.placement = disk.Placement(
            directory / "journal", directory / "witness", 891, self.genesis, 32
        )
        self.admin_meter = retry_routes.RequestMeter(lambda: 2.0, lambda: None)
        self.pin = disk.initialize(
            self.placement, lambda place: place == self.placement, self.admin_meter
        )
        self.approved: accounting.Admission | None = None
        self.active: recovery.ServiceContext | None = None
        self.commits: list[accounting.ClaimAck] = []
        self.pending_at_claim: list[tuple[int, int]] = []
        self.physical_claim_hops: list[float] = []
        self.close: accounting.CloseRecord | None = None
        self.minimum: accounting.Checkpoint | None = None
        self.publish_close = False
        self.observer_reads: list[tuple[int, accounting.Checkpoint, accounting.Checkpoint]] = []
        self.covered_senders: list[tuple[accounting.Writer, str]] = []
        self.statuses = predecessor.StatusWitness()
        self.limits = routes.LIMITS
        control = retry_ledger.Controller(self.reopen(), self.admin_meter)
        assert control.set_policy(retry_ledger.Policy(self.generation)) is not None

    def reopen(self) -> disk.Storage:
        return disk.Storage(
            self.placement,
            self.pin,
            lambda placement, pin: placement == self.placement and pin == self.pin,
            disk.ControllerAuthority(
                lambda policy: policy == retry_ledger.Policy(self.generation),
                lambda admission: admission == self.approved,
                lambda scope: self.approved is not None and scope == self.approved.writer.scope,
                lambda _scope: False,
                lambda: False,
                self.claim_authority,
            ),
        )

    def claim_authority(
        self, approved: accounting.Admission, request: accounting.ClaimRequest
    ) -> bool:
        # Runs at real SQLite authorization, before either durable commit.
        assert self.active is not None and approved == self.approved
        assert accounting.matches_admission(request, approved)
        scope = request.writer.scope
        frontier = retry_selection.observer_frontier(self.active)
        assert frontier["pending"] == [{"run_id": scope.run, "run_attempt": scope.attempt}]
        assert frontier["authority"] is False
        self.pending_at_claim.append((scope.run, scope.attempt))
        return True

    def charge_count(self) -> int:
        return len(self.commits)

    def admit(
        self,
        interval: retry_cutover.VerifiedPredecessorInterval,
        route: retry_routes.RouteProof,
        meter: retry_routes.RequestMeter,
    ) -> retry_routes.QualifiedAdmission:
        assert interval.writer == route.scope and interval.checkpoint.run == 2002
        assert interval.lineage == self.genesis.lineage and interval.generation == self.generation
        storage = self.reopen()

        def authorize(
            exact: retry_routes.RouteProof, grant: retry_routes.RequestMeter
        ) -> retry_ledger.Approval:
            assert exact == route and self.approved is None
            assert grant.charge() > 0
            now = datetime.now(UTC)
            approved = accounting.Admission(
                accounting.Writer(route.scope, 900 + route.scope.run),
                f"{route.scope.run:064x}",
                exact.binding,
                self.generation,
                now + timedelta(seconds=120),
                now + timedelta(seconds=140),
            )
            self.approved = approved
            assert retry_ledger.Controller(storage, grant).enroll(approved) is not None
            return retry_ledger.Approval(approved, exact.cutover, self.limits, 1.0)

        host = retry_ledger.HostAdmission(
            storage, authorize, retry_ledger.AdmissionBounds(3, 5, 1, self.limits)
        )
        result = host.admit(route, meter)
        assert result is not None
        return result

    def read(
        self, writer: accounting.RunScope, record: str, meter: retry_routes.RequestMeter
    ) -> retry_selection.EnrollmentRead:
        choice = super().read(writer, record, meter)
        enrollment = replace(
            choice.enrollment, generation=self.generation, lineage=self.genesis.lineage
        )
        if not self.publish_close:
            return replace(choice, enrollment=enrollment)

        close, minimum, approved = self.close, self.minimum, self.approved
        assert close is not None and minimum is not None and approved is not None
        # The independent minimum is the retained committed charge entry,
        # not the current head of the reopened database being examined.
        state = self.reopen().snapshot(retry_ledger.bounded_meter(meter, 2, 2))
        assert (
            state.includes(minimum)
            and minimum.sequence < close.entry.sequence <= state.tip.sequence
        )
        assert state.closed.get(close.scope) == close
        self.observer_reads.append((writer.run, minimum, state.tip))
        read = False

        def local_snapshot(_meter: retry_routes.RequestMeter) -> State:
            nonlocal read
            assert not read, "the current visit's snapshot is single-use"
            read = True
            return state

        def coverage(
            scope: accounting.RunScope, sender: tuple[accounting.Writer, str] | None
        ) -> bool:
            if scope != close.scope or sender != (approved.writer, approved.invocation):
                return False
            assert sender is not None
            assert tuple(state.charges.get(scope, ())) == (self.commits[0].charge,)
            self.covered_senders.append(sender)
            return True

        # The real verifier checks the exact close and sender evidence and
        # binds the fresh challenge to this visit's pre-acquired local read.
        witness = retry_ledger.IndependentWitness(local_snapshot, meter, coverage)
        proof = retry_cutover.PredecessorAccounting(
            minimum, (close,), witness, self.statuses, self.generation
        )
        return replace(choice, enrollment=enrollment, predecessor=proof)


class SelectedHostRoundtrip(unittest.TestCase):
    def test_confirmed_response_restores_the_closed_sqlite_debit(self) -> None:
        self.roundtrip(lost=False)

    def test_lost_commit_response_restores_the_closed_sqlite_debit_without_send(self) -> None:
        self.roundtrip(lost=True)

    def roundtrip(self, *, lost: bool) -> None:
        home = self.enterContext(tempfile.TemporaryDirectory())
        controller = LocalControllerFixture(Path(home))
        selection = selector.ProtectedSelectionTests()
        self.addCleanup(selection.doCleanups)
        callback = predecessor.ScopedPredecessorTests()
        original_lane = selection.boxferry_lane
        original_select = retry_selection.select
        original_claim = disk.Storage.claim

        def capture_lane() -> fixture.CutoverTests:
            callback.case = original_lane()
            return callback.case

        def selected(
            api: core.GitHub,
            current: dict[str, Any],
            previous: dict[str, Any] | None,
            implementation: str,
            branch: str,
            now: datetime,
            floor: datetime,
            cutover: retry_cutover.Cutover,
            *,
            observations: core.ObservationHistory | None,
        ) -> recovery.ServiceContext:
            result = original_select(
                api,
                current,
                previous,
                implementation,
                branch,
                now,
                floor,
                cutover,
                observations=observations,
            )
            controller.active = result
            return result

        def claim(
            storage: disk.Storage,
            request: accounting.ClaimRequest,
            meter: retry_routes.RequestMeter,
        ) -> accounting.ClaimAck:
            def count_hop() -> float:
                timeout = meter.charge()
                controller.physical_claim_hops.append(timeout)
                return timeout

            ack = original_claim(storage, request, replace(meter, charge=count_hop))
            controller.commits.append(ack)
            if lost:
                raise sqlite3.OperationalError("fixture lost response after both durable commits")
            return ack

        with (
            patch.object(selection, "boxferry_lane", side_effect=capture_lane),
            patch.object(retry_selection, "select", side_effect=selected),
            patch.object(disk.Storage, "claim", claim),
        ):
            first, sends, _ = selection.trace("", controller=controller)
        self.assertEqual(controller.pending_at_claim, [(2008, 1)])
        self.assertEqual(len(controller.physical_claim_hops), 2)
        self.assertTrue(all(timeout > 0 for timeout in controller.physical_claim_hops))
        (ack,) = controller.commits
        scope = ack.request.writer.scope
        self.assertEqual(
            first["recovery_frontier"]["pending"], [{"run_id": 2008, "run_attempt": 1}]
        )
        self.assertEqual(bool(first["reruns"]), not lost)
        self.assertEqual(sends, [] if lost else [routes.EFFECT[0]])

        reopened = controller.reopen()
        self.assertEqual(reopened.snapshot(controller.admin_meter).charges[scope], [ack.charge])
        controller.minimum = ack.entry
        close = retry_ledger.Controller(reopened, controller.admin_meter).close_writer(scope)
        assert close is not None
        controller.close = close
        controller.statuses.closed[close] = controller.cutover, "0" * 64

        lane = callback.case
        original_pr = lane.api.responses["pulls/17"]
        with patch.object(retry_selection, "_controller", return_value=controller):
            missing = callback.completed_callback(
                9, now=fixture.NOW + timedelta(hours=75, seconds=9)
            )
            self.assertEqual(
                missing["recovery_frontier"]["pending"], first["recovery_frontier"]["pending"]
            )
            self.assertEqual(missing["reruns"], first["reruns"])
            self.assertFalse(missing["recovery_frontier"]["authority"])
            self.assertEqual(controller.observer_reads, [])

            controller.publish_close = True
            recovered = callback.completed_callback(
                10, now=fixture.NOW + timedelta(hours=75, seconds=10)
            )
            self.assertEqual(recovered["recovery_frontier"]["pending"], [])
            self.assertFalse(recovered["recovery_frontier"]["authority"])
            self.assertEqual(controller.observer_reads, [(2010, ack.entry, close.entry)])

            lane.api.responses["pulls/17"] = original_pr
            lane.api.responses[fixture.PR_LIST] = [original_pr]
            approved = controller.approved
            assert approved is not None
            binding = approved.binding
            (original_receipt,) = binding.receipts
            original_confirm = core.confirm_or_publish_candidate_pass
            confirmed: list[int] = []

            def confirm(
                api: core.GitHub,
                report: dict[str, Any],
                service_run: int,
                before: tuple[core.StatusIdentity, ...],
                receipt: core.VerifiedCandidateReceipt | None,
                *,
                stage: Callable[[tuple[core.StatusIdentity, ...]], None] | None = None,
            ) -> tuple[bool, core.VerifiedCandidateReceipt | None]:
                publish, ready = original_confirm(
                    api, report, service_run, before, receipt, stage=stage
                )
                self.assertEqual(service_run, 2011)
                # The actual selected service restored these maps before it
                # evaluated this candidate and reached the outer spent guard.
                context = controller.active
                assert context is not None and context.previous is not None
                self.assertEqual((context.run_id, context.attempt), (2011, 1))
                self.assertTrue(context.can_effect and context.can_prepare)
                self.assertIsNone(context.frontier.get("fence"))
                self.assertTrue(context.frontier["authority"])
                mode = context.retry_accounting
                assert mode is not None
                self.assertTrue(callable(mode.independent_admission))
                archived = retry_selection.observer_frontier(context)
                self.assertFalse(archived["authority"])
                self.assertTrue(archived["observation_only"])
                self.assertEqual(archived["pending"], [])
                self.assertEqual(context.previous["reruns"], {fixture.N: 50})
                self.assertEqual(
                    context.previous["ordinary_subjects"],
                    {recovery.ordinary_subject(17, fixture.H): 50},
                )
                self.assertTrue(publish)
                assert ready is not None
                self.assertEqual(
                    (ready.run_id, ready.run_attempt, ready.artifact_id),
                    (
                        original_receipt.publisher_run,
                        original_receipt.publisher_attempt,
                        original_receipt.artifact,
                    ),
                )
                self.assertEqual(accounting.report_digest(ready.report), original_receipt.report)
                self.assertLess(ready.run_id, service_run)
                publisher = lane.api.get(f"actions/runs/{ready.run_id}")
                self.assertEqual(
                    (publisher["status"], publisher["conclusion"], publisher["run_attempt"]),
                    ("completed", "success", 1),
                )
                self.assertEqual(
                    ready.publisher_identity, core.receipt_publisher_identity(publisher)
                )
                graph = {
                    "status": "pass",
                    "candidate_sha": binding.original.tested,
                    "base_sha": binding.original.base,
                    "source_head_sha": binding.original.source,
                    "pull_request": binding.original.pr,
                    "scope": "pull_request",
                }
                for key, value in graph.items():
                    self.assertEqual(report[key], value)
                    self.assertEqual(ready.report[key], value)
                for path in ("actions/runs/50", "actions/runs/50/attempts/1"):
                    original = lane.api.get(path)
                    self.assertEqual(
                        (
                            original["id"],
                            original["run_attempt"],
                            original["status"],
                            original["conclusion"],
                        ),
                        (50, 1, "completed", "failure"),
                    )
                    self.assertEqual(retry_routes.attempt_digest(original), binding.failure_proof)
                confirmed.append(ready.run_id)
                return publish, ready

            with (
                patch.object(core, "changed_paths", return_value=["Cargo.lock"]),
                patch.object(core, "snapshot", side_effect=observer.snapshot),
                patch.object(core, "registry_fetch", side_effect=observer.registry),
                patch.object(retry_selection, "select", side_effect=selected),
                patch.object(core, "confirm_or_publish_candidate_pass", side_effect=confirm),
                patch.object(core, "rerun_ready", wraps=core.rerun_ready) as ordinary_retry,
                patch.object(controller, "admit", wraps=controller.admit) as admission,
                patch.object(
                    disk.Storage, "claim", autospec=True, side_effect=original_claim
                ) as durable_claim,
                patch.object(lane.api, "post", wraps=lane.api.post) as post,
            ):
                later = lane.visit(11, mature=True)
            self.assertEqual(confirmed, [original_receipt.publisher_run])
            self.assertEqual(later["reports"][fixture.N]["status"], "pass")
            self.assertFalse(later["recovery_frontier"]["authority"])
            self.assertTrue(later["recovery_frontier"]["observation_only"])
            ordinary_retry.assert_not_called()
            admission.assert_not_called()
            durable_claim.assert_not_called()
            post.assert_not_called()

        for state in (recovered, later):
            self.assertEqual(state["reruns"], {fixture.N: 50})
            self.assertEqual(
                state["ordinary_subjects"], {recovery.ordinary_subject(17, fixture.H): 50}
            )
            self.assertEqual(state["dependency_state"], first["dependency_state"])
            self.assertEqual(state["recovery_frontier"]["pending"], [])
        self.assertEqual(
            controller.observer_reads,
            [(2010, ack.entry, close.entry), (2011, ack.entry, close.entry)],
        )
        self.assertEqual(
            controller.covered_senders, [(ack.request.writer, ack.request.invocation)] * 2
        )
        self.assertEqual(
            controller.reopen().snapshot(controller.admin_meter).charges[scope], [ack.charge]
        )
        self.assertEqual(controller.pending_at_claim, [(2008, 1)])
        self.assertEqual(
            [path for path, _ in lane.api.posts if path.endswith("rerun-failed-jobs")], sends
        )
