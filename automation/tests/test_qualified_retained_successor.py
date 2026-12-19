"""Second detached proposal for the stock qualified retained successor."""

from __future__ import annotations

import io
import json
import secrets
import time
import unittest
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass, replace
from datetime import datetime
from email.message import Message
from pathlib import Path
from threading import Event, Thread
from typing import Any, cast
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.request import Request

import retained_service_fixture as retained
import test_joined_ordinary_service as joined
from test_optimized_route_transition import (
    COVERAGE_REFUSAL,
    PRICE_REFUSAL,
    RETAINED_REFUSAL,
    SPEND_REFUSAL,
    ClosedOrdinary,
    RejectedWriterProbe,
    RetainedSuccessorLane,
)

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retained_quote, retry_routes, retry_selection, scoped_retry
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_ledger_approval_source as approval
from boxferry_ci import retry_ledger_local_custody as local
from boxferry_ci import retry_ledger_scoped_bridge as bridge
from boxferry_ci import retry_ledger_sqlite as disk
from boxferry_ci import retry_subject_selection as subject
from boxferry_ci.retry_ledger_records import Policy

CAP = 468
W_TOKEN = "inert-qualified-retained-W"
RECEIVER_DEFERRED = "Retained successor receiver deferred: "
SCHEDULED_DEFERRAL = "PR 17: scheduled proof deferred at the visit budget"


@dataclass(frozen=True)
class WAuthority:
    """Independent, synthetic modeled inputs for the pending host binding."""

    client: core.GitHub
    principal: bridge.Principal
    approval_source: approval.ApprovalSource
    owner: bridge.RetainedExecutionOwner


class QualifiedRetainedSuccessorLane(RetainedSuccessorLane):
    qualify_cold = True
    appointment_fault = ""
    revoke_after_ordered_cutoff = False
    replace_credential_after_ordered_cutoff = False
    credential_changed = False
    revoke_receiver_after_ordered_cutoff = False
    receiver_revoked = False
    owner_revoked = False
    owner_current_calls = 0
    w_allocation: bridge.RetainedOwnerAllocation | None = None
    appointed_client: core.GitHub | None = None
    authorized_execution: bridge.LocalExecution | None = None
    host_authority: bridge.RetainedSuccessorAuthority
    w_authority: WAuthority | None = None
    observed_receiver: recovery.ServiceContext | None = None

    def successor_authority(self) -> bridge.RetainedSuccessorAuthority:
        self.host_authority = bridge.RetainedSuccessorAuthority()
        return self.host_authority

    def make_bridge(
        self,
        place: disk.Placement,
        anchor: Path,
        lifetime: float,
        bounds: local.LocalBounds,
        policy: Policy,
        deadline: float,
    ) -> bridge.ScopedLocalHostBridge:
        # The new W appointment uses its own stricter issue limit inside the
        # same hard lifetime. Its approval row is written before W runs.
        self._w_issue_deadline = lifetime - 12.0
        return super().make_bridge(place, anchor, lifetime, bounds, policy, deadline)

    def appointed_issue_deadline(self) -> float:
        return self._w_issue_deadline

    def route_for_visit(self) -> scoped_retry.ScopedRetry:
        route = super().route_for_visit()
        assert route.retained is not None
        if not self.qualify_cold:
            return route
        return replace(route, retained=replace(route.retained, cold_read_cost=ledger.Cost(1, 1)))

    def use_stock_receiver(self) -> bool:
        return self.moved

    def retained_approval_receiver(self) -> recovery.ServiceContext | None:
        return (
            self.host_authority.receiver() if self.moved else super().retained_approval_receiver()
        )

    def observe_retained_dispatch(self, _context: recovery.ServiceContext) -> None:
        if not self.moved:
            return
        authority = self.w_authority
        assert authority is not None
        writer = authority.principal.scope.proposer
        self.assertEqual(
            (_context.run_id, _context.attempt), (writer.scope.run, writer.scope.attempt)
        )
        observer = _context.claim_observer
        assert observer is not None
        self.assertEqual(observer.writer, writer.scope)
        self.assertIs(_context.can_effect, False)
        self.assertIs(_context.can_prepare, False)
        self.assertIsNone(self.observed_receiver)
        self.assertNotIsInstance(retry_selection.select, Mock)
        # Evidence only. Approval and owner verification read the stock slot.
        self.observed_receiver = self.receiver = _context

    def new_receiver_client(self) -> core.GitHub:
        if not self.moved:
            return super().new_receiver_client()
        self.assertIsNone(self.appointed_client)
        self.assertIsNone(self.w_authority)
        appointment = self.appointment
        prior_client = self.client
        assert appointment is not None and prior_client is not None
        client = core.GitHub(self.api.repository, W_TOKEN)
        self.assertNotEqual(prior_client.token, client.token)
        principal = self.retained_principal(appointment)
        self.appointed_client = client
        source = approval.ApprovalSource(
            approval.ApprovalPorts(self.read_approval, self.host_authority.receiver),
            issue_deadline=appointment.issue_deadline,
            cost=ledger.Cost(1, 0.5),
        )
        self.assertIsNone(self.host_authority.receiver())
        authority = WAuthority(client, principal, source, self.independent_owner(principal))
        self.w_authority = authority
        if self.appointment_fault == "substitute-receiver":
            preceding_receiver = self.receiver
            assert preceding_receiver is not None
            self.assertNotEqual(preceding_receiver.run_id, appointment.writer.scope.run)
            foreign = approval.ApprovalSource(
                approval.ApprovalPorts(self.read_approval, lambda: preceding_receiver),
                issue_deadline=appointment.issue_deadline,
                cost=ledger.Cost(1, 0.5),
            )
            with self.assertRaisesRegex(
                ledger.Refused,
                "protected retained staging lacks its exact writer, transport, or approval source",
            ):
                self.stage_w(replace(authority, approval_source=foreign))
            raise RejectedWriterProbe
        if self.appointment_fault == "old-principal":
            prior = self.ordinary_execution()
            with self.assertRaisesRegex(
                ledger.Refused, "protected retained staging lacks its exact writer"
            ):
                self.stage_w(replace(authority, principal=prior.principal))
            raise RejectedWriterProbe
        staging_refusals = {
            "old-execution": "retained owner lacks an ordered withdrawal allocation",
            "missing-allocation": "retained owner lacks the slot's ordered withdrawal allocation",
            "foreign-allocation": "retained owner lacks the slot's ordered withdrawal allocation",
            "withdrawn-allocation": "retained authority staging is unavailable",
        }
        if self.appointment_fault == "old-execution":
            # Deliberately pass the old ordinary-only owner to the new W port.
            old_owner = cast(bridge.RetainedExecutionOwner, self.ordinary_execution().owner)
            authority = replace(authority, owner=old_owner)
        if self.appointment_fault in staging_refusals:
            with self.assertRaisesRegex(
                ledger.Refused, f"^{staging_refusals[self.appointment_fault]}$"
            ):
                self.stage_w(authority)
            self.assertIsNone(self.host_authority._expected)
            self.assertIsNone(self.host_authority._claimed)
            raise RejectedWriterProbe
        self.stage_w(authority)
        if self.appointment_fault == "substitute-client":
            return core.GitHub(self.api.repository, W_TOKEN)
        return client

    def retained_successor(
        self, close: ledger.CloseRecord, admission: ledger.Admission
    ) -> dict[str, Any]:
        self.allocate(present=self.appointment_fault != "unapproved-reader")
        return self.visit_joined(close, admission)

    def ordered_cutoff_completed(self, witness: ledger.VerifiedClaim, /) -> None:
        if not (
            self.revoke_after_ordered_cutoff
            or self.replace_credential_after_ordered_cutoff
            or self.revoke_receiver_after_ordered_cutoff
        ):
            return
        self.assertIs(self.witness, witness)
        self.assertEqual(witness.admission.writer.scope.run, retained.W)
        self.assertEqual(self.provider.debits, [witness.charge])
        self.assertEqual(self.requests_opened, [])
        if self.revoke_after_ordered_cutoff:
            self.withdraw_w_owner()
        elif self.revoke_receiver_after_ordered_cutoff:
            self.host_authority.revoke()
            self.assertIsNone(self.host_authority.receiver())
            self.receiver_revoked = True
        else:
            assert self.appointed_client is not None
            self.appointed_client.token = "replaced-inert-qualified-retained-W"
            self.credential_changed = True

    def ordinary_execution(self) -> bridge.LocalExecution:
        assert self.ordinary is not None and self.ordinary.stock_execution is not None
        return self.ordinary.stock_execution

    def independent_owner(self, principal: bridge.Principal) -> bridge.RetainedExecutionOwner:
        owner = Mock(spec=bridge.RetainedExecutionOwner)
        allocation = self.host_authority.owner_allocation
        self.w_allocation = allocation
        appointed = allocation
        if self.appointment_fault == "foreign-allocation":
            appointed = bridge.RetainedSuccessorAuthority().owner_allocation
        if self.appointment_fault == "withdrawn-allocation":
            allocation.withdraw()
        if self.appointment_fault == "missing-allocation":
            # The owner implements the protocol but cannot prove a coupled lease.
            owner.retained_allocation.return_value = None
        else:
            owner.retained_allocation.side_effect = lambda expected: (
                appointed if expected is principal else None
            )
        nonce = secrets.token_hex(32)
        reply = bridge.Reply(nonce, b"separately appointed inert W owner")
        bound: bridge.Visit | None = None

        def current(execution: bridge.LocalExecution) -> bridge.Principal:
            self.owner_current_calls += 1
            if not allocation.is_current():
                raise ledger.Refused("independent retained writer revoked at ordered cutoff")
            if self.appointment_fault == "unapproved-owner":
                return self.ordinary_execution().principal
            self.assertIs(execution.owner, owner)
            self.assertIs(execution.principal, principal)
            self.assertIsNotNone(self.observed_receiver)
            self.assertIs(self.host_authority.receiver(), self.observed_receiver)
            if self.authorized_execution is None:
                self.authorized_execution = execution
                self.retained_execution = execution
                self.addCleanup(execution.fence)
            self.assertIs(execution, self.authorized_execution)
            return principal

        def challenge(execution: bridge.LocalExecution, visit: bridge.Visit) -> str:
            nonlocal bound
            current(execution)
            self.assertIsNone(bound)
            self.assertIs(visit.receiver, self.observed_receiver)
            self.assertEqual(visit.selection.admission.writer, principal.scope.proposer)
            bound = visit
            return nonce

        def answer(
            execution: bridge.LocalExecution, value: str, visit: bridge.Visit
        ) -> bridge.Reply:
            current(execution)
            self.assertIs(visit, bound)
            self.assertEqual(value, nonce)
            return reply

        def verify(
            execution: bridge.LocalExecution, result: bridge.Reply, value: str, visit: bridge.Visit
        ) -> bridge.Reply:
            self.assertIs(result, reply)
            return answer(execution, value, visit)

        owner.require_current.side_effect = current
        owner.challenge.side_effect = challenge
        owner.answer.side_effect = answer
        owner.verify.side_effect = verify
        return owner

    def withdraw_w_owner(self) -> None:
        allocation = self.w_allocation
        assert allocation is not None
        self.assertTrue(allocation.is_current())
        allocation.withdraw()
        self.assertFalse(allocation.is_current())
        self.owner_revoked = True

    def stage_w(self, authority: WAuthority) -> None:
        authority.approval_source.stage_retained_successor(
            self.host_authority,
            authority.owner,
            authority.principal,
            authority.client,
            retained.B,
            self.history.scopes[retained.S],
            approve_cold=retained_quote.approve_cold_retained if self.qualify_cold else None,
        )

    def assert_cold_quote(self, *, at: int) -> None:
        self.assertEqual(self.phases("full-quote"), [])
        (quote,) = self.phases("cold-quote")
        self.assertEqual((quote["at"], quote["cap"]), (at, CAP))
        self.assertEqual(quote["receipt_service_cap"], 500)
        self.assertGreaterEqual(quote["receipt_seconds_reserved"], core.RECEIPT_SERVICE_SECONDS)
        self.assertEqual(
            quote["offered"],
            {
                "setup": {
                    "requests": retained_quote.SETUP.requests,
                    "seconds": retained_quote.SETUP.seconds,
                },
                "before_claim": {
                    "requests": retained_quote.LIMITS.before_claim.requests,
                    "seconds": retained_quote.LIMITS.before_claim.seconds,
                },
            },
        )
        self.assertEqual(
            (
                quote["offered"]["setup"]["requests"],
                quote["offered"]["before_claim"]["requests"],
            ),
            (13, 152),
        )

    def record_price_evidence(
        self, case: str, phase: str, *, opener_budget: tuple[int, int, int] | None = None
    ) -> None:
        """Emit only measured budget and effect counts from this offline visit."""
        (quote,) = self.phases(phase)
        assert self.client is not None
        print(
            "DETACHED_RETAINED_PRICE "
            + json.dumps(
                {
                    "case": case,
                    "prefix": quote["at"],
                    "cap": quote["cap"],
                    "setup": quote["offered"]["setup"]["requests"],
                    "before_claim": quote["offered"]["before_claim"]["requests"],
                    "actual_requests": self.client.requests,
                    "paid_approvals": len(self.approvals),
                    "debits": len(self.provider.debits),
                    "witness_costs": [
                        row["at"] - row["before"] for row in self.phases("debit-witness")
                    ],
                    "cutoffs": len(self.signals),
                    "opens": len(self.requests_opened),
                    "paid_opener_requests": self.requests_opened,
                    "opener_budget": None
                    if opener_budget is None
                    else {
                        "requests": opener_budget[0],
                        "proof_cap": opener_budget[1],
                        "scheduled_cap": opener_budget[2],
                    },
                    "send_hops": len(self.provider.send_hops),
                },
                sort_keys=True,
            ),
            flush=True,
        )

    def assert_no_retained_effect(self) -> None:
        self.assertEqual(self.writes, [])
        self.assertEqual(self.pending, [])
        self.assertEqual(self.provider.debits, [])
        self.assert_no_retained_open()

    def assert_no_retained_open(self) -> None:
        self.assertEqual(self.signals, [])
        self.assertEqual(self.requests_opened, [])
        self.assertEqual(self.provider.send_hops, [])
        self.assertEqual(self.api.posts, [])

    def assert_w_approval_paid_once(self, *, quote: int) -> None:
        self.assertEqual(len(self.approvals), 1)
        (view,) = self.phases("owner-view")
        self.assertEqual((view["before"], view["at"]), (quote, quote + 1))
        self.assertIs(view["found"], True)
        self.assertGreater(view["seconds_left"], 0)

    def assert_w_debit_closed(self) -> ledger.ChargeRecord:
        """Read the exact committed W debit from the same real store after refusal."""
        (debit,) = self.provider.debits
        scope = debit.request.writer.scope
        self.assertEqual(scope, self.scope(retained.W))
        self.assertIn(scope, self.appointed)
        self.known[scope] = self.appointed[scope]
        close = self.store.close(scope, self.maintenance)
        self.assertEqual(self.store.settle(close, self.maintenance), (debit,))
        return debit


class QualifiedRetainedSuccessorTests(unittest.TestCase):
    def begin(
        self,
        *,
        lost_reply: bool = False,
        fault: str = "",
        require_cold: bool = True,
        settle: bool = True,
    ) -> tuple[QualifiedRetainedSuccessorLane, ClosedOrdinary]:
        lane = QualifiedRetainedSuccessorLane(self)
        lane.qualify_cold = require_cold
        earlier = lane.close_optimized_ordinary(lost_reply=lost_reply, settle=settle)
        lane.fault = fault
        return lane, earlier

    def assert_cold_send(
        self, lane: QualifiedRetainedSuccessorLane, earlier: ClosedOrdinary
    ) -> None:
        lane.assert_closed_settlement(earlier)
        lane.assert_cold_quote(at=303)
        lane.assert_w_approval_paid_once(quote=303)
        self.assertEqual(lane.writes, ["admit", "intent", "charge"])
        (witness,) = lane.signals
        self.assertIs(lane.witness, witness)
        self.assertEqual(lane.provider.debits, [witness.charge])
        self.assertEqual(
            [witness["at"] - witness["before"] for witness in lane.phases("debit-witness")],
            [3, 3],
        )
        (initial,) = lane.phases("W-proof")
        (final,) = lane.phases("W-reproof")
        self.assertEqual(
            (final["commitment"], final["checkpoint"]),
            (initial["commitment"], initial["checkpoint"]),
        )
        self.assertEqual((final["receipt"], final["artifact"]), (retained.R, lane.r.archive_id))
        final_reads = {
            path for method, path, status in final["physical"] if (method, status) == ("GET", 200)
        }
        prefix = f"/repos/{lane.api.repository}"
        for archive in (lane.s, lane.r):
            run = archive.observation.publisher.run
            self.assertIn(f"{prefix}/actions/runs/{run}/attempts/1", final_reads)
            self.assertIn(f"{prefix}/actions/runs/{run}/artifacts?per_page=100", final_reads)
            self.assertIn(f"{prefix}/actions/artifacts/{archive.archive_id}", final_reads)
        self.assertIn(
            f"{prefix}/commits/{lane.boundary.original.tested}/statuses?per_page=100", final_reads
        )
        self.assertEqual(lane.api.posts, [joined.RAW_POST])
        self.assertEqual(lane.requests_opened, lane.provider.send_hops)
        (opened,) = lane.requests_opened
        self.assertLessEqual(opened, CAP)
        lane.assert_one_accepted_post()
        self.assertIsNone(lane.host_authority.receiver())

        admission = witness.admission
        self.assertIs(admission.binding.route, ledger.Route.RETAINED_ORIGINAL)
        self.assertEqual(admission.binding.live_base, retained.B)
        self.assertEqual(admission.binding.original, earlier.admission.binding.original)
        self.assertEqual(admission.binding.allowance_keys, earlier.admission.binding.allowance_keys)
        self.assertEqual(admission.binding.preparation, lane.commitment.digest)
        (receipt,) = admission.binding.receipts
        self.assertEqual((receipt.publisher_run, receipt.artifact), (retained.R, lane.r.archive_id))

        execution = lane.retained_execution
        assert execution is not None and lane.ordinary is not None
        prior_execution = lane.ordinary.stock_execution
        assert prior_execution is not None
        self.assertIsNot(execution, prior_execution)
        self.assertIsNot(execution.owner, prior_execution.owner)
        self.assertNotEqual(execution.invocation, prior_execution.invocation)
        self.assertNotEqual(execution.scope.deadline, prior_execution.scope.deadline)
        self.assertEqual(execution.scope.proposer, admission.writer)
        self.assertIs(lane.client, lane.appointed_client)
        assert execution.selected is not None
        self.assertEqual(execution.selected.admission, admission)
        with self.assertRaisesRegex(ledger.Refused, "local execution is fenced"):
            execution.require_current()
        assert lane.w_authority is not None
        with self.assertRaisesRegex(ledger.Refused, "retained authority staging is unavailable"):
            lane.stage_w(lane.w_authority)
        lane.assert_one_accepted_post()

    def assert_budget_refusal(
        self, lane: QualifiedRetainedSuccessorLane, state: dict[str, Any]
    ) -> None:
        (deferral,) = lane.phases("retained-deferral")
        self.assertIn(SCHEDULED_DEFERRAL, state["infrastructure_errors"])
        self.assertIn(
            deferral["cause_kind"], ("AccountingPreclaimDeferred", "ScheduledBudgetDeferred")
        )
        if deferral["cause_kind"] == "AccountingPreclaimDeferred":
            self.assertEqual(
                deferral["cause"],
                "accounting cannot leave the receipt service reserve for enrollment and claim",
            )
        self.assert_no_admission_after_budget_refusal(lane)

    def assert_no_admission_after_budget_refusal(
        self, lane: QualifiedRetainedSuccessorLane
    ) -> None:
        self.assertEqual(lane.approvals, [])
        self.assertEqual(lane.phases("owner-view"), [])
        self.assertEqual(lane.phases("cold-host"), [])
        self.assertEqual(lane.phases("ordered-enrollment"), [])
        self.assertEqual(lane.phases("debit-witness"), [])
        lane.assert_no_retained_effect()

    def assert_staging_refusal_preserves_predecessor(
        self, lane: QualifiedRetainedSuccessorLane, earlier: ClosedOrdinary
    ) -> None:
        (prior,) = lane.pending
        preceding_client = lane.client
        self.assertEqual(prior.writer, earlier.admission.writer)
        self.assertNotEqual(prior.writer.scope.run, retained.W)
        self.assertTrue(ledger.matches_admission(prior, earlier.admission))
        # S/R preparation legitimately advances the anchor before any W staging.
        lane.advance_main()
        before = lane.custody.read(lane.maintenance)
        self.assertIsNone(before.pending)
        assert earlier.settled_checkpoint is not None
        self.assertTrue(before.pin.minimum.covers(earlier.settled_checkpoint))
        self.assertTrue(before.pin.minimum.covers(lane.preparation_close.entry))
        wire = len(lane.provider.requests_seen)
        batches = len(lane.api.immutable_batches)
        with self.assertRaises(RejectedWriterProbe):
            lane.retained_successor(earlier.close, earlier.admission)
        self.assertEqual(len(lane.provider.requests_seen), wire)
        self.assertEqual(len(lane.api.immutable_batches), batches)
        (after,) = lane.pending
        self.assertIs(after, prior)
        self.assertIs(lane.client, preceding_client)
        self.assertEqual(lane.events, [])
        self.assertEqual(lane.close_challenges, [])
        self.assertEqual(lane.approvals, [])
        self.assertEqual(lane.writes, [])
        self.assertEqual(lane.provider.debits, [])
        lane.assert_no_retained_open()
        anchored = lane.custody.read(lane.maintenance)
        self.assertEqual(anchored.pin, before.pin)
        self.assertIsNone(anchored.pending)

    def visit_with_opener_census(
        self,
        lane: QualifiedRetainedSuccessorLane,
        earlier: ClosedOrdinary,
        *,
        redirect_logs: bool = False,
    ) -> tuple[int, int, int]:
        paid_open = lane.api.open
        opened: list[tuple[int, int, int]] = []
        first_hops: dict[str, int] = {}
        second_hops: list[str] = []
        log_prefix = f"/repos/{lane.api.repository}/actions/jobs/"

        def observe(request: Request, timeout: float) -> io.BytesIO:
            client = lane.client
            assert client is not None
            path = request.selector
            if request.host == "retained-logs.example.invalid":
                self.assertIsNone(request.get_header("Authorization"))
                self.assertNotIn(path, second_hops)
                self.assertEqual(client.requests, first_hops[path] + 1)
                second_hops.append(path)
                _, _, job, step = path.split("/")
                return io.BytesIO(lane.api.step_log(int(job), int(step)))

            profile = client._retained_quote
            if (
                redirect_logs
                and profile is not None
                and profile.final
                and request.host == "api.github.com"
                and path.startswith(log_prefix)
                and path.endswith("/logs")
            ):
                job, _, step, _ = path.removeprefix(log_prefix).split("/")
                follow = f"/retained-log/{job}/{step}"
                self.assertNotIn(follow, first_hops)
                first_hops[follow] = client.requests
                header = Message()
                header["Location"] = f"https://retained-logs.example.invalid{follow}"
                raise HTTPError(request.full_url, 302, "fixture retained log", header, None)

            if request.get_method() == "POST" and path.endswith("/rerun-failed-jobs"):
                work = client._scheduled_work
                assert work is not None
                opened.append((client.requests, client.request_limit, work.request_limit))
            return paid_open(request, timeout)

        with patch.object(lane.api, "open", side_effect=observe):
            lane.visit_unbatched_retained(earlier)
        (budget,) = opened
        self.assertEqual(lane.requests_opened, [budget[0]])
        self.assertEqual((budget[1], budget[2]), (CAP, 500))
        self.assertEqual(len(first_hops), 2 if redirect_logs else 0)
        self.assertEqual(list(first_hops), second_hops)
        return budget

    def test_covered_empty_close_allows_one_stock_cold_send_at_303(self) -> None:
        lane, earlier = self.begin(fault="exact-fit")
        self.assertEqual(earlier.charges, ())
        self.assertIsNotNone(earlier.settled_checkpoint)
        budget = self.visit_with_opener_census(lane, earlier)
        lane.record_price_evidence("cold-303", "cold-quote", opener_budget=budget)
        self.assert_cold_send(lane, earlier)

    def test_two_paid_final_log_redirects_use_the_last_proof_slot(self) -> None:
        lane, earlier = self.begin(fault="exact-fit")
        budget = self.visit_with_opener_census(lane, earlier, redirect_logs=True)
        lane.record_price_evidence("cold-303-two-redirects", "cold-quote", opener_budget=budget)
        self.assertEqual(budget, (468, 468, 500))
        self.assert_cold_send(lane, earlier)

    def test_closed_intent_without_settlement_refuses_paid_closure_before_approval(self) -> None:
        lane, earlier = self.begin(fault="exact-fit", settle=False)
        self.assertEqual(earlier.charges, ())
        self.assertIsNone(earlier.settled_checkpoint)
        state = lane.visit_unbatched_retained(earlier)
        assert lane.receiver is not None and lane.receiver.claim_observer is not None
        self.assertIsNone(lane.receiver.claim_observer.subject_settlement)
        self.assertEqual(len(lane.close_challenges), 1)
        self.assertEqual(lane.subject_coverage_reads, 1)
        (closure,) = [row for row in lane.hops if row[0] == "closure"]
        self.assertGreater(closure[2], closure[1])
        self.assertIsNone(lane.retained_execution)
        self.assertIn(
            RECEIVER_DEFERRED + "retained successor lacks the exact covered custody",
            state["infrastructure_errors"],
        )
        self.assertIn(
            ("Refused", "retained predecessor intent is not durably settled"),
            [cause for name, causes, _ in lane.failures if name == "closure" for cause in causes],
        )
        lane.assert_no_retained_send()

    def test_stock_cold_quote_at_304_defers_before_owner_read(self) -> None:
        lane, earlier = self.begin(fault="one-short")
        state = lane.visit_unbatched_retained(earlier)
        lane.assert_closed_settlement(earlier)
        lane.assert_cold_quote(at=304)
        self.assertIsNotNone(lane.retained_execution)
        lane.record_price_evidence("cold-304", "cold-quote")
        self.assert_budget_refusal(lane, state)

    def test_full_price_control_preserves_the_195_request_reserve(self) -> None:
        lane, earlier = self.begin(require_cold=False)
        check_scheduled = core.GitHub.check_scheduled_work
        dispatch = scoped_retry.dispatch_retained
        guard_refusals: list[tuple[int, int, int, core.ScheduledBudgetDeferred]] = []
        proof_refusals: list[recovery.RecoveryProofDeferred] = []
        offered_requests = 13 + 195

        def observe_price_guard(
            client: core.GitHub,
            *,
            reserve_requests: int = 0,
            reserve_seconds: int = 0,
            state: dict[str, Any] | None = None,
        ) -> None:
            try:
                check_scheduled(
                    client,
                    reserve_requests=reserve_requests,
                    reserve_seconds=reserve_seconds,
                    state=state,
                )
            except core.ScheduledBudgetDeferred as error:
                if client is lane.client and reserve_requests == offered_requests - 1:
                    self.assertEqual(reserve_seconds, 102)
                    work = client._scheduled_work
                    assert work is not None
                    self.assertFalse(work.deferred)
                    self.assertGreaterEqual(client.requests, work.request_limit - reserve_requests)
                    guard_refusals.append(
                        (client.requests, client.request_limit, work.request_limit, error)
                    )
                raise

        def observe_retained_deferral(
            api: core.GitHub,
            scoped: scoped_retry.ScopedRetry,
            context: recovery.ServiceContext,
            implementation: str,
            now: datetime,
            state: dict[str, Any],
            record_spend: Callable[[], None],
        ) -> dict[str, Any]:
            try:
                return dispatch(api, scoped, context, implementation, now, state, record_spend)
            except recovery.RecoveryProofDeferred as error:
                proof_refusals.append(error)
                raise

        with (
            patch.object(core.GitHub, "check_scheduled_work", observe_price_guard),
            patch.object(scoped_retry, "dispatch_retained", observe_retained_deferral),
        ):
            state = lane.visit_unbatched_retained(earlier)
        lane.assert_closed_settlement(earlier)
        (quote,) = lane.phases("full-quote")
        self.assertEqual(quote["cap"], CAP)
        self.assertEqual(quote["offered"]["setup"]["requests"], 13)
        self.assertEqual(quote["offered"]["before_claim"]["requests"], 195)
        self.assertEqual(lane.phases("cold-quote"), [])
        lane.record_price_evidence("full-retained", "full-quote")
        self.assertEqual(quote["at"], 297)
        self.assertEqual(quote["at"] + offered_requests, 505)
        ((prefix, proof_cap, scheduled_cap, guard),) = guard_refusals
        self.assertEqual((prefix, proof_cap, scheduled_cap), (quote["at"], CAP, 500))
        self.assertEqual(str(guard), "scheduled eligibility budget exhausted")
        (deferred,) = proof_refusals
        wrapper = deferred.__cause__
        self.assertIs(type(wrapper), recovery.AccountingPreclaimDeferred)
        assert wrapper is not None
        self.assertIs(wrapper.__cause__, guard)
        self.assertEqual(str(wrapper), "independent retry admission is unavailable")
        self.assertEqual(str(deferred), str(wrapper))
        self.assertIn(SCHEDULED_DEFERRAL, state["infrastructure_errors"])
        self.assert_no_admission_after_budget_refusal(lane)

    def test_full_price_meter_reserves_proof_and_scheduled_caps_in_order(self) -> None:
        # Exercise only the actual reserve, without constructing a service,
        # claimant, authority or sender for these isolated prefixes.
        setup = subject._ORDINARY_SETUP
        claim = subject.RETAINED_LIMITS.before_claim
        quote = ledger.Cost(setup.requests + claim.requests, setup.seconds + claim.seconds)
        self.assertEqual((quote.requests, quote.seconds), (208, 101.5))
        for prefix, outcome in (
            (260, "fits"),
            (261, "proof"),
            (292, "proof"),
            (293, "scheduled"),
        ):
            with self.subTest(prefix=prefix):
                client = core.GitHub("Strukturpiloten/boxferry", W_TOKEN)
                with (
                    client.scheduled_work(),
                    retry_routes.scoped_proof_window(client, client.deadline),
                ):
                    work = client._scheduled_work
                    assert work is not None
                    meter = retry_routes.request_meter(client)
                    reserve = meter.require_headroom
                    assert reserve is not None
                    self.assertEqual((client.request_limit, work.request_limit), (CAP, 500))
                    for _ in range(prefix):
                        self.assertGreater(meter.charge(), 0)
                    self.assertEqual(client.requests, prefix)
                    if outcome == "fits":
                        reserve(quote)
                    elif outcome == "proof":
                        with self.assertRaisesRegex(
                            recovery.AccountingPreclaimDeferred,
                            "^accounting cannot leave required headroom$",
                        ):
                            reserve(quote)
                    else:
                        with self.assertRaisesRegex(
                            core.ScheduledBudgetDeferred, "^scheduled eligibility budget exhausted$"
                        ):
                            reserve(quote)
                    self.assertEqual(client.requests, prefix)
                    print(
                        "DETACHED_RETAINED_RESERVE "
                        + json.dumps(
                            {
                                "prefix": prefix,
                                "setup": setup.requests,
                                "before_claim": claim.requests,
                                "actual_requests": client.requests,
                                "proof_cap": client.request_limit,
                                "scheduled_cap": work.request_limit,
                                "outcome": outcome,
                            },
                            sort_keys=True,
                        ),
                        flush=True,
                    )

    def test_lost_ordinary_reply_denies_stock_cold_before_quote(self) -> None:
        lane, earlier = self.begin(lost_reply=True)
        self.assertEqual(len(earlier.charges), 1)
        state = lane.visit_unbatched_retained(earlier)
        lane.assert_closed_settlement(earlier)
        self.assertIn(SPEND_REFUSAL, state["infrastructure_errors"])
        self.assertNotIn(PRICE_REFUSAL, state["infrastructure_errors"])
        self.assertNotIn(COVERAGE_REFUSAL, state["infrastructure_errors"])
        self.assertIsNotNone(lane.retained_execution)
        self.assertEqual(
            state["reruns"], {lane.boundary.original.tested: lane.boundary.original_run}
        )
        lane.assert_no_retained_send()
        lane.assert_one_accepted_post()

    def test_missing_coverage_prevents_stock_cold_appointment(self) -> None:
        lane, earlier = self.begin()
        lane.omit_exclusion_coverage = True
        state = lane.visit_unbatched_retained(earlier)
        self.assertIn(
            RECEIVER_DEFERRED + "retained successor lacks the exact covered custody",
            state["infrastructure_errors"],
        )
        assert lane.receiver is not None and lane.receiver.claim_observer is not None
        self.assertIsNone(lane.receiver.claim_observer.subject_settlement)
        self.assertIsNone(lane.retained_execution)
        self.assertEqual(lane.subject_coverage_reads, 1)
        self.assertEqual(lane.subject_status_reads, 0)
        self.assertEqual(lane.close_challenges, [])
        lane.assert_no_retained_send()

    def test_rejects_old_execution_owner_and_old_principal_with_valid_w_setup(self) -> None:
        lane, earlier = self.begin(lost_reply=True)
        lane.appointment_fault = "old-execution"
        with self.assertRaisesRegex(ledger.Refused, "local execution is fenced"):
            lane.ordinary_execution().require_current()
        self.assert_staging_refusal_preserves_predecessor(lane, earlier)
        self.assertIsNotNone(lane.w_authority)
        self.assertIsNone(lane.retained_execution)
        lane.assert_one_accepted_post()

        lane, earlier = self.begin()
        lane.appointment_fault = "old-principal"
        self.assert_staging_refusal_preserves_predecessor(lane, earlier)
        self.assertIsNotNone(earlier.settled_checkpoint)
        self.assertIsNotNone(lane.w_authority)
        self.assertIsNone(lane.retained_execution)
        self.assertEqual(lane.close_challenges, [])

    def test_staging_refuses_missing_foreign_or_withdrawn_owner_allocation(self) -> None:
        for fault in ("missing-allocation", "foreign-allocation", "withdrawn-allocation"):
            with self.subTest(fault=fault):
                lane, earlier = self.begin()
                lane.appointment_fault = fault
                self.assert_staging_refusal_preserves_predecessor(lane, earlier)
                self.assertIsNone(lane.retained_execution)
                self.assertIsNone(lane.host_authority.receiver())
                self.assertEqual(lane.owner_current_calls, 0)

    def test_rejects_unapproved_owner_and_substitute_client(self) -> None:
        for fault, phase, reason in (
            ("unapproved-owner", RETAINED_REFUSAL, "local owner channel is unavailable"),
            (
                "substitute-client",
                RECEIVER_DEFERRED,
                "retained successor lost its independently appointed transport",
            ),
        ):
            with self.subTest(fault=fault):
                lane, earlier = self.begin()
                lane.appointment_fault = fault
                state = lane.visit_unbatched_retained(earlier)
                lane.assert_closed_settlement(earlier)
                self.assertIn(phase + reason, state["infrastructure_errors"])
                self.assertIsNotNone(lane.appointed_client)
                if fault == "substitute-client":
                    assert lane.client is not None and lane.appointed_client is not None
                    self.assertIsNot(lane.client, lane.appointed_client)
                    self.assertEqual(lane.client.repository, lane.appointed_client.repository)
                    self.assertEqual(lane.client.token, lane.appointed_client.token)
                self.assertIsNone(lane.retained_execution)
                lane.assert_no_retained_send()

    def test_host_stage_rejects_substituted_receiver_accessor(self) -> None:
        lane, earlier = self.begin()
        lane.appointment_fault = "substitute-receiver"
        self.assert_staging_refusal_preserves_predecessor(lane, earlier)
        self.assertIsNotNone(earlier.settled_checkpoint)
        self.assertIsNotNone(lane.w_authority)
        self.assertIsNone(lane.host_authority.receiver())
        self.assertEqual(lane.close_challenges, [])
        self.assertIsNone(lane.retained_execution)

    def test_paid_independent_reader_with_no_w_approval_refuses(self) -> None:
        lane, earlier = self.begin()
        lane.appointment_fault = "unapproved-reader"
        state = lane.visit_unbatched_retained(earlier)
        lane.assert_closed_settlement(earlier)
        self.assertIsNotNone(lane.retained_execution)
        (quote,) = lane.phases("cold-quote")
        self.assertLessEqual(quote["at"], 303, state["infrastructure_errors"])
        self.assertEqual(len(lane.approvals), 1)
        (view,) = lane.phases("owner-view")
        self.assertEqual((view["before"], view["at"]), (quote["at"], quote["at"] + 1))
        self.assertIs(view["found"], False)
        lane.assert_no_retained_effect()

    def test_credential_substitution_after_ordered_cutoff_preserves_debit(self) -> None:
        lane, earlier = self.begin()
        lane.replace_credential_after_ordered_cutoff = True
        state = lane.visit_unbatched_retained(earlier)
        lane.assert_closed_settlement(earlier)
        self.assertTrue(lane.credential_changed, (state["infrastructure_errors"], lane.failures))
        self.assertEqual(lane.writes, ["admit", "intent", "charge"])
        self.assertEqual(len(lane.phases("debit-witness")), 2)
        self.assertIn(
            "retained successor lost its independently appointed transport",
            " ".join(state["infrastructure_errors"]),
        )
        lane.assert_no_retained_open()
        debit = lane.assert_w_debit_closed()
        self.assertEqual(debit.request.allowance_keys, earlier.admission.binding.allowance_keys)

    def test_revocation_after_real_ordered_cutoff_preserves_debit(self) -> None:
        lane, earlier = self.begin()
        lane.revoke_after_ordered_cutoff = True
        state = lane.visit_unbatched_retained(earlier)
        lane.assert_closed_settlement(earlier)
        self.assertTrue(lane.owner_revoked, (state["infrastructure_errors"], lane.failures))
        self.assertEqual(lane.writes, ["admit", "intent", "charge"])
        self.assertEqual(len(lane.phases("debit-witness")), 2)
        self.assertIn(
            RETAINED_REFUSAL + "local execution lacks the exact live receiver",
            state["infrastructure_errors"],
        )
        lane.assert_no_retained_open()
        debit = lane.assert_w_debit_closed()
        self.assertEqual(debit.request.allowance_keys, earlier.admission.binding.allowance_keys)

    def test_receiver_revocation_at_cutoff_and_after_sink_preserves_debit(self) -> None:
        take_sink = bridge.LocalExecution.take_sink
        for after_sink in (False, True):
            with self.subTest(after_sink=after_sink):
                lane, earlier = self.begin()
                lane.revoke_receiver_after_ordered_cutoff = not after_sink

                def withdraw(
                    execution: bridge.LocalExecution,
                    receiver: recovery.ServiceContext | None,
                    lane: QualifiedRetainedSuccessorLane = lane,
                ) -> None:
                    take_sink(execution, receiver)
                    if execution is lane.retained_execution:
                        self.assertIs(lane.host_authority.receiver(), receiver)
                        self.assertIsNotNone(receiver)
                        self.assertEqual(lane.requests_opened, [])
                        lane.host_authority.revoke()
                        self.assertIsNone(lane.host_authority.receiver())
                        lane.receiver_revoked = True

                injection = (
                    patch.object(bridge.LocalExecution, "take_sink", withdraw)
                    if after_sink
                    else nullcontext()
                )
                with injection:
                    state = lane.visit_unbatched_retained(earlier)
                lane.assert_closed_settlement(earlier)
                self.assertTrue(
                    lane.receiver_revoked, (state["infrastructure_errors"], lane.failures)
                )
                self.assertIsNone(lane.host_authority.receiver())
                self.assertEqual(lane.writes, ["admit", "intent", "charge"])
                self.assertEqual(len(lane.phases("debit-witness")), 2)
                self.assertIn(
                    "retained-original recovery refused", " ".join(state["infrastructure_errors"])
                )
                self.assertEqual(lane.requests_opened, [])
                self.assertEqual(lane.provider.send_hops, [])
                self.assertEqual(lane.api.posts, [])
                if not after_sink:
                    self.assertEqual(lane.signals, [])
                debit = lane.assert_w_debit_closed()
                self.assertEqual(
                    debit.request.allowance_keys, earlier.admission.binding.allowance_keys
                )

    def test_late_retained_archive_withdrawal_preserves_debit(self) -> None:
        lane, earlier = self.begin(fault="late-R")
        state = lane.visit_unbatched_retained(earlier)
        lane.assert_closed_settlement(earlier)
        self.assertTrue(lane.late_changed, (state["infrastructure_errors"], lane.failures))
        self.assertEqual(lane.writes, ["admit", "intent", "charge"])
        self.assertEqual(len(lane.phases("debit-witness")), 1)
        self.assertEqual(lane.phases("W-reproof"), [])
        self.assertIn(
            "receipt archive detail or owner changed", " ".join(state["infrastructure_errors"])
        )
        lane.assert_no_retained_open()
        debit = lane.assert_w_debit_closed()
        self.assertEqual(debit.request.allowance_keys, earlier.admission.binding.allowance_keys)

    def assert_consumed_request(
        self,
        lane: QualifiedRetainedSuccessorLane,
        authority: bridge.RetainedSuccessorAuthority,
        expected: bridge._RetainedExpectation,
        execution: bridge.LocalExecution,
        window: core._RetryPostWindow,
        bearer: str,
    ) -> None:
        self.assertIs(authority, lane.host_authority)
        self.assertIs(execution, lane.authorized_execution)
        self.assertIs(execution._retained, expected)
        self.assertIs(window.client, lane.appointed_client)
        self.assertIs(core._RETAINED_RETRY_WINDOW.get(), window)
        self.assertIs(execution._consumed_stock_window, window)
        self.assertEqual(window.path, f"/repos/{lane.api.repository}/{joined.RAW_POST[0]}")
        self.assertEqual(bearer, f"Bearer {W_TOKEN}")
        (witness,) = lane.signals
        self.assertIs(witness, lane.witness)
        self.assertEqual(lane.provider.debits, [witness.charge])
        (initiation,) = lane.phases("initiation")
        self.assertEqual(initiation["at"], window.client.requests)
        self.assertEqual(lane.provider.send_hops, [])
        self.assertEqual(lane.requests_opened, [])

    def assert_precommit_refusal(
        self,
        lane: QualifiedRetainedSuccessorLane,
        earlier: ClosedOrdinary,
        state: dict[str, Any],
        reason: str,
    ) -> None:
        lane.assert_closed_settlement(earlier)
        lane.assert_cold_quote(at=303)
        lane.assert_w_approval_paid_once(quote=303)
        self.assertEqual(lane.writes, ["admit", "intent", "charge"])
        self.assertEqual(len(lane.phases("debit-witness")), 2)
        self.assertEqual(len(lane.phases("W-reproof")), 1)
        self.assertIn(RETAINED_REFUSAL + reason, state["infrastructure_errors"])
        self.assertIsNone(lane.host_authority.receiver())
        (witness,) = lane.signals
        self.assertIs(lane.witness, witness)
        self.assertEqual(lane.requests_opened, [])
        self.assertEqual(lane.provider.send_hops, [])
        self.assertEqual(lane.api.posts, [])
        debit = lane.assert_w_debit_closed()
        self.assertEqual(debit, witness.charge)
        self.assertEqual(debit.request.allowance_keys, earlier.admission.binding.allowance_keys)

    def test_consumed_retained_commit_cannot_replay_and_survives_later_revoke(self) -> None:
        self.assert_commit_wins_before_withdrawal(owner_only=False)

    def test_retained_commit_wins_before_owner_only_withdrawal(self) -> None:
        self.assert_commit_wins_before_withdrawal(owner_only=True)

    def assert_commit_wins_before_withdrawal(self, *, owner_only: bool) -> None:
        lane, earlier = self.begin(fault="exact-fit")
        stock_commit = bridge.RetainedSuccessorAuthority._commit_send
        committed: list[float] = []

        def commit_and_revoke(
            authority: bridge.RetainedSuccessorAuthority,
            expected: bridge._RetainedExpectation,
            execution: bridge.LocalExecution,
            window: core._RetryPostWindow,
            bearer: str,
        ) -> float:
            self.assert_consumed_request(lane, authority, expected, execution, window, bearer)
            before = window.client.requests
            owner_reads = lane.owner_current_calls
            timeout = stock_commit(authority, expected, execution, window, bearer)
            self.assertGreater(timeout, 0)
            committed.append(timeout)
            # Replay before revocation, on the same live window and credential.
            with self.assertRaisesRegex(ledger.Refused, "^retained send was already attempted$"):
                stock_commit(authority, expected, execution, window, bearer)
            self.assertEqual(window.client.requests, before)
            self.assertEqual(lane.provider.send_hops, [])
            # Revocation orders after the real commit, outside its lock.
            revoked = Event()

            def revoke() -> None:
                if owner_only:
                    lane.withdraw_w_owner()
                else:
                    authority.revoke()
                revoked.set()

            withdraw = Thread(target=revoke, daemon=True)
            withdraw.start()
            withdraw.join(2)
            self.assertFalse(withdraw.is_alive())
            self.assertTrue(revoked.is_set())
            self.assertIsNone(authority.receiver())
            self.assertEqual(lane.owner_current_calls, owner_reads)
            return timeout

        with patch.object(bridge.RetainedSuccessorAuthority, "_commit_send", commit_and_revoke):
            lane.visit_unbatched_retained(earlier)
        self.assert_cold_send(lane, earlier)
        (opened,) = lane.phases("opener")
        self.assertEqual(committed, [opened["timeout"]])

    def test_owner_only_withdrawal_after_sink_fences_send_and_replay(self) -> None:
        lane, earlier = self.begin(fault="exact-fit")
        stock_sink = bridge.LocalExecution.take_sink
        stock_commit = bridge.RetainedSuccessorAuthority._commit_send
        withdrawals: list[tuple[int, int]] = []

        def withdraw_after_sink(
            execution: bridge.LocalExecution, receiver: recovery.ServiceContext | None
        ) -> None:
            stock_sink(execution, receiver)
            if execution is lane.authorized_execution:
                window = core._RETAINED_RETRY_WINDOW.get()
                assert window is not None
                self.assertIs(execution._consumed_stock_window, window)
                self.assertIsNotNone(receiver)
                self.assertIs(lane.host_authority.receiver(), receiver)
                self.assertEqual(lane.requests_opened, [])
                withdrawals.append((window.client.requests, lane.owner_current_calls))
                lane.withdraw_w_owner()
                self.assertIsNone(lane.host_authority.receiver())

        def observe_commit_refusal(
            authority: bridge.RetainedSuccessorAuthority,
            expected: bridge._RetainedExpectation,
            execution: bridge.LocalExecution,
            window: core._RetryPostWindow,
            bearer: str,
        ) -> float:
            self.assert_consumed_request(lane, authority, expected, execution, window, bearer)
            ((paid, owner_reads),) = withdrawals
            self.assertEqual(window.client.requests, paid)
            self.assertEqual(lane.owner_current_calls, owner_reads)
            try:
                return stock_commit(authority, expected, execution, window, bearer)
            except ledger.Refused:
                with self.assertRaisesRegex(
                    core.EligibilityError, "^scoped failed-jobs POST was already attempted$"
                ):
                    window.client.request("POST", window.path, {})
                raise
            finally:
                self.assertEqual(window.client.requests, paid)
                self.assertEqual(lane.owner_current_calls, owner_reads)

        with (
            patch.object(bridge.LocalExecution, "take_sink", withdraw_after_sink),
            patch.object(bridge.RetainedSuccessorAuthority, "_commit_send", observe_commit_refusal),
        ):
            state = lane.visit_unbatched_retained(earlier)
        ((_, owner_reads),) = withdrawals
        self.assertEqual(lane.owner_current_calls, owner_reads)
        self.assertTrue(lane.owner_revoked)
        self.assert_precommit_refusal(
            lane, earlier, state, "retained send lacks the exact live consumed cutoff"
        )

    def test_ordered_commit_refuses_while_other_thread_holds_authority(self) -> None:
        lane, earlier = self.begin(fault="exact-fit")
        stock_commit = bridge.RetainedSuccessorAuthority._commit_send
        attempts: list[int] = []

        def contend(
            authority: bridge.RetainedSuccessorAuthority,
            expected: bridge._RetainedExpectation,
            execution: bridge.LocalExecution,
            window: core._RetryPostWindow,
            bearer: str,
        ) -> float:
            self.assert_consumed_request(lane, authority, expected, execution, window, bearer)
            held, release = Event(), Event()

            def hold_authority() -> None:
                with authority._lock:
                    held.set()
                    release.wait(5)

            holder = Thread(target=hold_authority, daemon=True)
            holder.start()
            try:
                try:
                    self.assertTrue(held.wait(2))
                    attempts.append(window.client.requests)
                    return stock_commit(authority, expected, execution, window, bearer)
                finally:
                    release.set()
                    holder.join(2)
                    self.assertFalse(holder.is_alive())
            except ledger.Refused:
                with self.assertRaisesRegex(
                    core.EligibilityError, "^scoped failed-jobs POST was already attempted$"
                ):
                    window.client.request("POST", window.path, {})
                self.assertEqual(window.client.requests, attempts[-1])
                raise

        with patch.object(bridge.RetainedSuccessorAuthority, "_commit_send", contend):
            state = lane.visit_unbatched_retained(earlier)
        self.assertEqual(len(attempts), 1)
        self.assert_precommit_refusal(lane, earlier, state, "retained authority staging is busy")

    def assert_live_observation_at(
        self, lane: QualifiedRetainedSuccessorLane, deadline: float
    ) -> None:
        context = lane.observed_receiver
        assert context is not None
        observer = context.claim_observer
        assert observer is not None and observer.subject_settlement is not None
        settlement = observer.subject_settlement
        self.assertLess(deadline, settlement.visit_deadline)
        self.assertLess(bridge._utc_now(), min(observer.deadline, settlement.expires_at))

    def test_w_only_expiry_makes_the_bound_slot_unavailable_before_cleanup(self) -> None:
        lane, earlier = self.begin(fault="exact-fit")
        stock_commit = bridge.RetainedSuccessorAuthority._commit_send
        unavailable: list[float] = []

        def observe_expired_slot(
            authority: bridge.RetainedSuccessorAuthority,
            expected: bridge._RetainedExpectation,
            execution: bridge.LocalExecution,
            window: core._RetryPostWindow,
            bearer: str,
        ) -> float:
            self.assert_consumed_request(lane, authority, expected, execution, window, bearer)
            self.assertIs(authority.receiver(), lane.observed_receiver)
            deadline = execution.scope.deadline
            self.assertEqual(deadline, lane.appointed_issue_deadline())
            self.assertLess(time.monotonic(), deadline)
            self.assertLess(deadline, lane.bridge.issue_deadline)
            self.assert_live_observation_at(lane, deadline)
            with patch.object(time, "monotonic", return_value=deadline):
                self.assertIsNone(authority.receiver())
                unavailable.append(deadline)
                return stock_commit(authority, expected, execution, window, bearer)

        with patch.object(bridge.RetainedSuccessorAuthority, "_commit_send", observe_expired_slot):
            state = lane.visit_unbatched_retained(earlier)
        self.assertEqual(unavailable, [lane.appointed_issue_deadline()])
        self.assert_precommit_refusal(
            lane, earlier, state, "retained send lacks the exact live consumed cutoff"
        )

    def test_last_retained_bearer_check_can_revoke_before_ordered_commit(self) -> None:
        self.assert_retained_last_check_refusal("revoke")

    def test_retained_commit_rechecks_request_deadline_at_exact_equality(self) -> None:
        self.assert_retained_last_check_refusal("deadline")

    def assert_retained_last_check_refusal(self, fault: str) -> None:
        lane, earlier = self.begin(fault="exact-fit")
        stock_compare = bridge._RetainedExpectation.matches_bearer
        stock_commit = bridge.RetainedSuccessorAuthority._commit_send
        monotonic = time.monotonic
        injected: list[float] = []
        equality_samples: list[float] = []

        def instrument_commit(
            authority: bridge.RetainedSuccessorAuthority,
            expected: bridge._RetainedExpectation,
            execution: bridge.LocalExecution,
            window: core._RetryPostWindow,
            bearer: str,
        ) -> float:
            self.assert_consumed_request(lane, authority, expected, execution, window, bearer)
            self.assertIs(authority.receiver(), lane.observed_receiver)
            deadline = window.deadline
            scope = execution.scope
            work = window.client._scheduled_work
            assert scope.retained is not None and work is not None
            self.assertLess(monotonic(), deadline)
            self.assertLessEqual(
                deadline, min(window.client.deadline, scope.deadline, work.deadline)
            )
            self.assertLess(
                core.datetime.now(core.UTC),
                min(window.expires_at, scope.expires, scope.retained.archive_expires_at),
            )
            self.assert_live_observation_at(lane, deadline)
            requests = window.client.requests
            comparisons = 0

            def compare(expectation: bridge._RetainedExpectation, value: str) -> bool:
                nonlocal comparisons
                matched = stock_compare(expectation, value)
                self.assertIs(expectation, expected)
                self.assertEqual(value, bearer)
                self.assertTrue(matched)
                comparisons += 1
                if comparisons == 2:
                    # Both the current client and the serialized request bearer have
                    # matched. Inject before returning the final comparison result.
                    self.assertEqual(window.client.requests, requests)
                    self.assertEqual(lane.requests_opened, [])
                    if fault == "revoke":
                        authority.revoke()
                    injected.append(deadline)
                return matched

            def now() -> float:
                if fault == "deadline" and injected:
                    equality_samples.append(deadline)
                    return deadline
                return monotonic()

            with (
                patch.object(bridge._RetainedExpectation, "matches_bearer", compare),
                patch.object(time, "monotonic", now),
            ):
                try:
                    return stock_commit(authority, expected, execution, window, bearer)
                finally:
                    self.assertEqual(window.client.requests, requests)

        with patch.object(bridge.RetainedSuccessorAuthority, "_commit_send", instrument_commit):
            state = lane.visit_unbatched_retained(earlier)
        self.assertEqual(len(injected), 1)
        if fault == "deadline":
            self.assertTrue(equality_samples)
            self.assertEqual(set(equality_samples), set(injected))
        self.assert_precommit_refusal(
            lane,
            earlier,
            state,
            "retained receiver was revoked before send commitment"
            if fault == "revoke"
            else "retained retry authorization expired before send commitment",
        )
