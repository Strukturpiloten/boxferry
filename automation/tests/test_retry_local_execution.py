"""Narrow fail-closed controls for the inactive local execution contract."""

import secrets
import time
import unittest
from collections.abc import Callable, Generator
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock, patch
from urllib.request import Request

import test_joined_ordinary_service as ordinary
import test_retry_accounting as stock

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_selection
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_ledger_local_custody as custody
from boxferry_ci import retry_ledger_scoped_bridge as scoped_bridge
from boxferry_ci.retry_cutover import SubjectBoundary
from boxferry_ci.retry_routes import RequestMeter


@contextmanager
def authorize_stock_transport(
    client: Callable[[], core.GitHub | None], consume: Callable[[], None]
) -> Generator[None]:
    """Place the fixture's final guard within stock precharged authorization."""
    stock = core.GitHub.scoped_retry_post

    def post(
        api: core.GitHub, original_run: int, authorize: Callable[[], None], /
    ) -> Callable[[datetime], object]:
        if api is not client():
            return stock(api, original_run, authorize)

        def finish() -> None:
            authorize()
            consume()

        return stock(api, original_run, finish)

    with patch.object(core.GitHub, "scoped_retry_post", post):
        yield


class LocalExecutionTests(unittest.TestCase):
    def setUp(self) -> None:
        now = datetime.now(UTC)
        boundary = SubjectBoundary(
            replace(stock.SCOPE, run=99),
            1,
            now,
            "1" * 64,
            stock.GENERATION,
            stock.START,
            "2" * 64,
            stock.graph(),
            300,
            301,
            1,
            "main",
            "3" * 64,
            "4" * 64,
        )
        self.principal = scoped_bridge.Principal(
            scoped_bridge.LocalScope(
                stock.WRITER, boundary, now + timedelta(seconds=60), time.monotonic() + 60
            ),
            b"test boot",
            "5" * 64,
        )
        self.owner = Mock(spec=scoped_bridge.ExecutionOwner)
        self.owner.require_current.return_value = self.principal
        self.execution = scoped_bridge.LocalExecution(self.owner, self.principal, None)

    def test_owner_boolean_cannot_authenticate_current_principal(self) -> None:
        self.owner.require_current.return_value = True
        with self.assertRaisesRegex(ledger.Refused, "local owner channel is unavailable"):
            self.execution.require_current()
        self.owner.require_current.return_value = self.principal
        with self.assertRaisesRegex(ledger.Refused, "local execution is fenced"):
            self.execution.require_current()
        self.owner.require_current.assert_called_once_with(self.execution)

    def test_swallowed_reentry_fences_the_original_operation(self) -> None:
        def reenter(_execution: scoped_bridge.LocalExecution) -> scoped_bridge.Principal:
            with self.assertRaisesRegex(ledger.Refused, "operation is already in progress"):
                self.execution.require_current()
            return self.principal

        self.owner.require_current.side_effect = reenter
        with self.assertRaisesRegex(ledger.Refused, "local execution is fenced"):
            self.execution.require_current()
        self.owner.require_current.assert_called_once_with(self.execution)

    def test_unbound_approval_has_no_charge_or_consumption(self) -> None:
        charge = Mock()
        meter = RequestMeter(charge, lambda: None)
        with self.assertRaisesRegex(ledger.Refused, "local protected approval is unavailable"):
            self.execution.read_approval("6" * 64, None, meter)
        with self.assertRaisesRegex(ledger.Refused, "sink lacks the ordered cutoff"):
            self.execution.take_sink(None)
        charge.assert_not_called()
        self.owner.answer.assert_not_called()


class StockLocalExecutionTests(unittest.TestCase):
    def exercise(self, fault: str = "") -> None:
        integrated = fault not in {"meter reentry", "copied approval"}
        case = ordinary.OrdinaryJoinedTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        sender = case.sender
        sender.allocate()
        allocated = sender.appointment
        assert allocated is not None
        self.assertEqual(allocated.minimum, case.boundary.minimum)
        principal = scoped_bridge.Principal(
            scoped_bridge.LocalScope(
                allocated.writer, case.boundary, allocated.expires, allocated.deadline
            ),
            b"disconnected stock owner",
            allocated.invocation,
        )
        bridge = sender.lane.bridge
        owner = Mock(spec=scoped_bridge.ExecutionOwner)
        paid_completed = False
        reentries = 0
        revoked = False
        finalizing = False
        transport_late = False
        selection_elapsed = False
        post_read_owner_checks = 0
        receiver_changes: list[scoped_bridge.Visit] = []
        replacement: recovery.ServiceContext | None = None

        def live_receiver() -> recovery.ServiceContext | None:
            return replacement if receiver_changes else case.receiver

        def protected_read(
            challenge: str, meter: RequestMeter
        ) -> scoped_bridge.ApprovedSelection | None:
            nonlocal paid_completed
            approved = sender.lane.approval.authenticate(challenge, meter)
            paid_completed = True
            return approved

        execution = scoped_bridge.LocalExecution(
            owner,
            principal,
            bridge.execution_ports()
            if integrated
            else scoped_bridge.ExecutionPorts(protected_read, bridge.owner),
        )
        self.addCleanup(execution.fence)

        def current(candidate: scoped_bridge.LocalExecution) -> scoped_bridge.Principal:
            nonlocal selection_elapsed, post_read_owner_checks
            self.assertIs(candidate, execution)
            if fault == "short approval window" and sender.lane.approval_reads:
                self.assertLess(time.monotonic(), principal.scope.deadline)
                post_read_owner_checks += 1
                selection_elapsed = post_read_owner_checks == 2
            if revoked:
                raise ledger.Refused("fixture owner revoked the exact allocation")
            return principal

        owner.require_current.side_effect = current
        nonce = secrets.token_hex(32)
        reply = scoped_bridge.Reply(nonce, b"private fixture owner reply")
        expected: scoped_bridge.Visit | None = None
        witnesses: list[ledger.VerifiedClaim] = []
        refusals: dict[str, str] = {}
        consumed: list[str] = []
        inert_open = case.api.open
        outer_policy = retry_selection.source_policy(case.api.repository)

        def authenticate(challenge: str, meter: RequestMeter) -> scoped_bridge.ApprovedSelection:
            nonlocal expected
            receiver = case.receiver
            assert receiver is not None
            nonlocal reentries
            if fault == "meter reentry":
                stock_check = meter.check_deadline

                def reenter() -> None:
                    nonlocal reentries
                    stock_check()
                    if paid_completed:
                        reentries += 1
                        with self.assertRaisesRegex(
                            ledger.Refused, "operation is already in progress"
                        ):
                            execution.require_current()

                meter = replace(meter, check_deadline=reenter)
            try:
                approved = execution.read_approval(challenge, receiver, meter)
            except ledger.Refused as error:
                refusals["read"] = str(error)
                raise
            assert approved is not None
            expected = scoped_bridge.bind_visit(principal, approved, receiver, challenge)
            proposed = replace(approved) if fault == "copied approval" else approved
            try:
                execution.authorize(proposed, receiver, challenge, nonce)
            except ledger.Refused as error:
                refusals["answer"] = str(error)
                raise
            return approved

        def owner_challenge(
            current: scoped_bridge.LocalExecution, visit: scoped_bridge.Visit
        ) -> str:
            nonlocal expected
            self.assertIs(current, execution)
            self.assertIs(visit.receiver, case.receiver)
            expected = visit
            return nonce

        def answer(
            current: scoped_bridge.LocalExecution, challenge: str, visit: scoped_bridge.Visit
        ) -> scoped_bridge.Reply:
            self.assertIs(current, execution)
            self.assertEqual(challenge, nonce)
            assert expected is not None
            self.assertIs(visit.receiver, expected.receiver)
            self.assertIs(visit.settlement, expected.settlement)
            self.assertEqual(visit, expected)
            return reply

        def verify(
            current: scoped_bridge.LocalExecution,
            returned: scoped_bridge.Reply,
            challenge: str,
            visit: scoped_bridge.Visit,
        ) -> scoped_bridge.Reply:
            nonlocal replacement, revoked, transport_late
            self.assertIs(returned, reply)
            verified = answer(current, challenge, visit)
            if (
                (finalizing and fault in {"slot cleared at cutoff", "slot rebound at cutoff"})
                or (fault == "slot rebound before enrollment" and execution.attestation is reply)
                or (fault == "slot cleared before debit" and case.writes == ["admit", "intent"])
            ):
                self.assertEqual(receiver_changes, [])
                self.assertIs(live_receiver(), visit.receiver)
                self.assertIs(case.receiver, visit.receiver)
                if finalizing:
                    self.assertIsNotNone(core._RETAINED_RETRY_WINDOW.get())
                    cutoff = execution._cutoff
                    assert cutoff is not None
                    self.assertIs(cutoff.consumed, True)
                if "rebound" in fault:
                    replacement = replace(visit.receiver)
                    self.assertIsNot(replacement, visit.receiver)
                visit.require_receiver()
                receiver_changes.append(visit)
                # Rebinding the appointment's slot leaves the stock receiver and
                # settlement valid while their original visit is still live.
                self.assertIsNot(live_receiver(), visit.receiver)
                visit.require_receiver()
            if finalizing:
                if fault == "receiver drift":
                    visit.receiver.frontier["observation_only"] = False
                elif fault == "owner revoke":
                    revoked = True
                elif fault == "transport deadline":
                    transport_late = True
            return verified

        take_sink = execution.take_sink

        def consume(receiver: recovery.ServiceContext | None) -> None:
            nonlocal finalizing
            assert receiver is not None
            original_flag = receiver.frontier["observation_only"]
            finalizing = True
            try:
                if fault == "transport deadline":
                    window = core._RETAINED_RETRY_WINDOW.get()
                    assert window is not None
                    earlier = time.monotonic() + 2.0
                    self.assertLess(
                        earlier,
                        min(window.deadline, window.client.deadline, principal.scope.deadline),
                    )
                    clock = Mock(wraps=time)
                    clock.monotonic.side_effect = lambda: (
                        earlier if transport_late else time.monotonic()
                    )
                    with window.client.proof_window(earlier), patch.object(core, "time", clock):
                        take_sink(receiver)
                    self.fail("elapsed transport deadline allowed consumption")
                take_sink(replace(receiver) if fault == "receiver mismatch" else receiver)
            except (ledger.Refused, recovery.RecoveryRefused, core.ProofDeadline) as error:
                refusals["consume"] = str(error)
                raise
            finally:
                finalizing = False
                if fault == "receiver drift":
                    receiver.frontier["observation_only"] = original_flag

        def opener(request: Request, timeout: float) -> object:
            if request.get_method() == "POST" and request.selector.endswith("/rerun-failed-jobs"):
                consumed.append(request.selector)
            return inert_open(request, timeout)

        owner.challenge.side_effect = owner_challenge
        owner.answer.side_effect = answer
        owner.verify.side_effect = verify
        if integrated:
            verify_local = execution.witness

            def observe_witness(
                decision: custody._Initiation,
                ack: ledger.ClaimAck,
                minimum: ledger.Checkpoint,
                challenge: str,
                evidence: ledger.VerifiedClaim,
                receiver: recovery.ServiceContext | None,
            ) -> None:
                witnesses.append(evidence)
                if fault == "stale minimum" and len(witnesses) == 2:
                    self.assertNotEqual(minimum, case.boundary.minimum)
                    minimum = case.boundary.minimum
                try:
                    verify_local(decision, ack, minimum, challenge, evidence, receiver)
                except ledger.Refused as error:
                    refusals["witness"] = str(error)
                    raise

            clock = Mock(wraps=time)
            clock.monotonic.side_effect = lambda: time.monotonic() + (2 if selection_elapsed else 0)
            bridge.appoint_local_execution(execution, live_receiver)
            sender.stock_execution = execution
            with (
                patch.object(execution, "witness", side_effect=observe_witness),
                patch.object(execution, "take_sink", side_effect=consume),
                patch.object(custody, "time", clock)
                if fault == "short approval window"
                else nullcontext(),
                patch.object(case.api, "open", side_effect=opener),
            ):
                state = case.visit()
        else:
            with (
                patch.object(bridge, "_auth", side_effect=authenticate),
                patch.object(case.api, "open", side_effect=opener),
            ):
                state = case.visit()

        ((approval_challenge, before, after),) = sender.lane.approval_reads
        self.assertNotEqual(approval_challenge, nonce)
        self.assertEqual(after - before, 1)
        if fault.startswith("slot "):
            (original_visit,) = receiver_changes
            self.assertIs(case.receiver, original_visit.receiver)
            self.assertIsNot(live_receiver(), original_visit.receiver)
            # The scoped fixture must restore the policy of the enclosing source.
            self.assertIs(retry_selection.source_policy(case.api.repository), outer_policy)
            with self.assertRaisesRegex(
                recovery.RecoveryRefused, "^subject reconciliation lacks the exact live receiver$"
            ):
                original_visit.require_receiver()
            owner.answer.assert_called_once()
            self.assertIs(execution.attestation, reply)
            cause = "local execution lacks the exact live receiver"
            self.assertIn(
                f"PR {case.boundary.original.pr}: {cause}", state["infrastructure_errors"]
            )
            # Restoring the live slot cannot re-arm this invocation.
            receiver_changes.clear()
            self.assertIs(live_receiver(), original_visit.receiver)
            with self.assertRaisesRegex(ledger.Refused, "^local execution is fenced$"):
                execution.require_current()
        if fault == "short approval window":
            self.assertTrue(selection_elapsed)
            self.assertEqual(post_read_owner_checks, 2)
            owner.challenge.assert_not_called()
            owner.answer.assert_not_called()
            self.assertTrue(
                any(
                    "qualified ledger window expired" == detail
                    for _, chain, _ in case.failures
                    for _, detail in chain
                ),
                case.failures,
            )
            self.assertIsNone(execution.attestation)
            self.assertEqual(case.writes, [])
            self.assertEqual(witnesses, [])
            sender.lane.protected_enrollment.assert_not_called()
            sender.lane.protected_intent.assert_not_called()
            sender.lane.protected_debit.assert_not_called()
        elif fault in {"meter reentry", "copied approval"}:
            owner.answer.assert_not_called()
            self.assertEqual(
                refusals,
                {"read": "local execution is fenced"}
                if fault == "meter reentry"
                else {
                    "answer": "local protected approval or receiver differed from the current read"
                },
            )
            self.assertEqual(reentries, int(fault == "meter reentry"))
            self.assertIsNone(execution.attestation)
            self.assertEqual(case.writes, [])
            self.assertEqual(witnesses, [])
            for event in (
                sender.lane.protected_enrollment,
                sender.lane.protected_intent,
                sender.lane.protected_debit,
            ):
                event.assert_not_called()
        elif fault in {"slot rebound before enrollment", "slot cleared before debit"}:
            enrolled = fault == "slot cleared before debit"
            self.assertEqual(case.writes, ["admit", "intent"] if enrolled else [])
            self.assertEqual(witnesses, [])
            self.assertEqual(sender.confirmed, [])
            self.assertEqual(refusals, {})
            for event in (sender.lane.protected_enrollment, sender.lane.protected_intent):
                self.assertEqual(event.call_count, int(enrolled))
            sender.lane.protected_debit.assert_not_called()
            self.assertEqual(state["reruns"], {})
            phase_name = "debit" if enrolled else "protected-host"
            self.assertEqual(
                [chain for phase, chain, _ in case.failures if phase == phase_name],
                [[("Refused", "local execution lacks the exact live receiver")]],
            )
        else:
            owner.answer.assert_called_once()
            first, final = witnesses
            self.assertNotEqual(first.challenge, final.challenge)
            self.assertEqual(first.charge, final.charge)
            self.assertEqual(case.writes, ["admit", "intent", "charge"])
            for event in (
                sender.lane.protected_enrollment,
                sender.lane.protected_intent,
                sender.lane.protected_debit,
            ):
                event.assert_called_once()
            if fault == "stale minimum":
                self.assertEqual(sender.confirmed, [])
            else:
                (confirmed,) = sender.confirmed
                self.assertIs(confirmed, final)
            if fault:
                self.assertEqual(
                    refusals,
                    {
                        "stale minimum": {
                            "witness": "local execution lacks a fresh paired witness "
                            "for this decision"
                        },
                        "receiver mismatch": {
                            "consume": "local assignment no longer has the exact receiver "
                            "and admission"
                        },
                        "receiver drift": {
                            "consume": "subject reconciliation retains a denial "
                            "or changed restriction"
                        },
                        "owner revoke": {"consume": "fixture owner revoked the exact allocation"},
                        "transport deadline": {
                            "consume": "GitHub metadata request/time budget exhausted"
                        },
                        "slot cleared at cutoff": {
                            "consume": "local execution lacks the exact live receiver"
                        },
                        "slot rebound at cutoff": {
                            "consume": "local execution lacks the exact live receiver"
                        },
                    }[fault],
                )
                scope = final.admission.writer.scope
                case.known[scope] = allocated.writer, allocated.invocation
                close = case.store.close(scope, case.maintenance)
                self.assertEqual(case.store.settle(close, case.maintenance), (final.charge,))

        if fault:
            self.assertEqual(consumed, [])
            self.assertEqual(case.api.posts, [])
            self.assertEqual(case.provider.send_hops, [])
        else:
            case.assert_cold_send(state)
            self.assertEqual(refusals, {})
            self.assertEqual(consumed, [f"/repos/{case.api.repository}/{ordinary.RAW_POST[0]}"])
        with self.assertRaisesRegex(ledger.Refused, "sink lacks the ordered cutoff"):
            execution.take_sink(case.receiver)

    def test_stock_witnesses_allow_one_consumption(self) -> None:
        self.exercise()

    def test_moved_receiver_at_consumption_keeps_exact_debit(self) -> None:
        self.exercise("receiver mismatch")

    def test_cleared_live_slot_at_consumption_keeps_exact_debit(self) -> None:
        self.exercise("slot cleared at cutoff")

    def test_rebound_live_slot_at_consumption_keeps_exact_debit(self) -> None:
        self.exercise("slot rebound at cutoff")

    def test_rebound_live_slot_before_enrollment_refuses_without_writes(self) -> None:
        self.exercise("slot rebound before enrollment")

    def test_cleared_live_slot_before_debit_stops_at_intent(self) -> None:
        self.exercise("slot cleared before debit")

    def test_in_place_receiver_drift_at_consumption_keeps_exact_debit(self) -> None:
        self.exercise("receiver drift")

    def test_stale_second_witness_minimum_keeps_exact_debit(self) -> None:
        self.exercise("stale minimum")

    def test_revocation_as_final_verification_returns_keeps_exact_debit(self) -> None:
        self.exercise("owner revoke")

    def test_earlier_stock_transport_deadline_keeps_exact_debit(self) -> None:
        self.exercise("transport deadline")

    def test_swallowed_final_meter_reentry_cannot_return_approval(self) -> None:
        self.exercise("meter reentry")

    def test_copied_approval_cannot_use_owner_answer(self) -> None:
        self.exercise("copied approval")

    def test_shorter_approval_meter_expires_as_owner_returns(self) -> None:
        self.exercise("short approval window")

    def test_selected_missing_invocation_cannot_fall_back(self) -> None:
        case = ordinary.OrdinaryJoinedTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        bridge = case.sender.lane.bridge
        with self.assertRaisesRegex(ledger.Refused, "lacks the exact bridge"):
            bridge.appoint_local_execution(None, lambda: case.receiver)
        with self.assertRaisesRegex(ledger.Refused, "already selected"):
            bridge.appoint_local_execution(None, lambda: case.receiver)
        state = case.visit()
        self.assertIn("no appointed local execution", " ".join(state["infrastructure_errors"]))
        self.assertEqual(case.sender.lane.approval_reads, [])
        self.assertEqual(case.writes, [])
        self.assertEqual(case.api.posts, [])

    def test_wrong_boot_minimum_cannot_install_invocation(self) -> None:
        case = ordinary.OrdinaryJoinedTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        bridge = case.sender.lane.bridge
        case.sender.allocate()
        allocated = case.sender.appointment
        assert allocated is not None
        wrong = replace(case.boundary.minimum, digest="f" * 64)
        scope = scoped_bridge.LocalScope(
            allocated.writer,
            replace(case.boundary, minimum=wrong),
            allocated.expires,
            allocated.deadline,
        )
        principal = scoped_bridge.Principal(scope, b"fixture boot", allocated.invocation)
        owner = Mock(spec=scoped_bridge.ExecutionOwner)
        execution = scoped_bridge.LocalExecution(owner, principal, bridge.execution_ports())
        with self.assertRaisesRegex(ledger.Refused, "lacks the exact bridge"):
            bridge.appoint_local_execution(execution, lambda: case.receiver)
        state = case.visit()
        self.assertIn("no appointed local execution", " ".join(state["infrastructure_errors"]))
        owner.require_current.assert_not_called()
        self.assertEqual(case.sender.lane.approval_reads, [])
        self.assertEqual(case.writes, [])
        self.assertEqual(case.api.posts, [])

    def test_used_stock_bridge_cannot_switch_to_local_execution(self) -> None:
        case = ordinary.OrdinaryJoinedTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        bridge = case.sender.lane.bridge
        case.assert_cold_send(case.visit())
        with self.assertRaisesRegex(ledger.Refused, "before the first scoped selection"):
            bridge.appoint_local_execution(None, lambda: case.receiver)
        self.assertEqual(case.api.posts, [ordinary.RAW_POST])
