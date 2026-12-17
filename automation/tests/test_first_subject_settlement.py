"""Exact subject accounting through disconnected service callbacks."""

import hashlib
import json
import pickle
import unittest
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import test_retry_cutover as fixture
import test_retry_selection as selection
import test_scoped_predecessor_accounting as predecessor

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_accounting, retry_cutover, retry_routes, retry_selection

SCOPED_DECODER: Callable[[dict[str, Any]], dict[str, Any]] | None = None


def typed_observation(
    stage: str,
    state: dict[str, Any],
    writer: retry_accounting.RunScope,
    boundary: retry_cutover.SubjectBoundary,
) -> None:
    report = {
        "status": "pass",
        "scope": "pull_request",
        "pull_request": 17,
        "candidate_sha": fixture.N,
        "base_sha": boundary.original.base,
        "source_head_sha": fixture.H,
        "evidence_kind": "independently-evaluated-historical-hint",
        "protected_queue_required": True,
        "admission_receipt_context": f"boxferry admission v2/pr/{fixture.C}/17",
    }
    state["reports"] = {} if stage == "preparation" else {fixture.N: report}
    state["scoped_retained_observation"] = {
        "stage": stage,
        "binding": {
            "birth": {
                "repository": writer.repository,
                "repository_id": writer.repository_id,
                "pr": 17,
                "node": "R_test",
                "ref": "renovate/lock",
                "head": fixture.H,
                "base": boundary.original.base,
                "tested": fixture.N,
                "run": 50,
                "attempt": 1,
            },
            "target": writer.caller_sha,
            "record": boundary.record,
            "cutover": boundary.cutover,
            "generation": boundary.generation,
            "lineage": boundary.minimum.lineage,
            "history": "7" * 64,
            "original_attempt": "8" * 64,
            "pr_identity": "9" * 64,
            "protection": "a" * 64,
        },
        "publisher": {
            "repository": writer.repository,
            "repository_id": writer.repository_id,
            "workflow": writer.workflow,
            "workflow_id": writer.workflow_id,
            "caller_sha": writer.caller_sha,
            "implementation": writer.implementation,
            "run": writer.run,
            "attempt": writer.attempt,
        },
        "observed_at": state["observed_at"],
        "preparation": None if stage == "preparation" else "b" * 64,
        "report": None
        if stage == "preparation"
        else hashlib.sha256(
            json.dumps([report], sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        ).hexdigest(),
    }
    if SCOPED_DECODER is not None:
        assert SCOPED_DECODER(state) == state["scoped_retained_observation"]


class SubjectWitnessFixture:
    """Authenticate against the fixture's independent retained inventory."""

    def __init__(
        self, boundary: retry_cutover.SubjectBoundary, actor: retry_accounting.RunScope | None
    ) -> None:
        self.boundary = boundary
        self.actor = actor
        self.admissions: tuple[retry_accounting.Admission, ...] = ()
        self.historical: tuple[retry_accounting.RunScope, ...] = ()
        self.expected: dict[
            int, tuple[retry_accounting.RunScope, str, tuple[retry_accounting.RunScope, ...]]
        ] = {}
        self.reads: list[str] = []
        self.failure = ""

    def verify_subject(
        self,
        boundary: retry_cutover.SubjectBoundary,
        receiver: retry_accounting.RunScope,
        inventory: str,
        challenge: str,
        meter: retry_routes.RequestMeter,
    ) -> retry_cutover.SubjectCoverage | None:
        meter.charge()
        self.reads.append(challenge)
        expected = self.expected.get(receiver.run)
        if (
            boundary != self.boundary
            or expected is None
            or expected[:2] != (receiver, inventory)
            or self.failure == "shared"
        ):
            return None
        return retry_cutover.SubjectCoverage(
            boundary.digest(),
            receiver,
            inventory,
            "0" * 64 if self.failure == "stale" else challenge,
            "5" * 64,
            () if self.actor is None else (self.actor,),
            () if self.failure == "omitted" else expected[2],
            self.admissions,
            self.historical,
        )


class SubjectStatusFixture:
    def __init__(self) -> None:
        self.expected: dict[int, tuple[str, str, str, str]] = {}
        self.reads: list[str] = []
        self.failure = ""
        self.late: Callable[[], None] | None = None

    def verify_subject_quiescence(
        self,
        boundary: retry_cutover.SubjectBoundary,
        receiver: retry_accounting.RunScope,
        inventory: str,
        challenge: str,
        meter: retry_routes.RequestMeter,
    ) -> retry_cutover.SubjectStatusQuiescence | None:
        meter.charge()
        self.reads.append(challenge)
        expected = self.expected.get(receiver.run)
        if expected != (boundary.digest(), inventory, boundary.pr_role, boundary.queue_role):
            return None
        if self.failure in {"missing-status", "late-publisher"}:
            return None
        if self.late is not None:
            self.late()
        return retry_cutover.SubjectStatusQuiescence(
            boundary.digest(),
            receiver,
            inventory,
            boundary.pr_role,
            boundary.pr_role if self.failure == "wrong-queue-role" else boundary.queue_role,
            "0" * 64 if self.failure == "stale-status" else challenge,
            "a" * 64,
        )


def denial_budgets(case: str, prior: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Construct two individually valid snapshots and the coherent retained view."""
    shared_head, other_head, spare_head = "3" * 40, "5" * 40, "6" * 40
    subject, other_subject = "a" * 64, "b" * 64
    unrelated_debit = 152
    earlier = fixture.NOW - timedelta(hours=1)
    first_seen = prior["dependency_state"]["first_seen"]
    prior["recoveries"]["c" * 64] = {
        "kind": "retained-graph",
        "phase": "attempted" if case == "conflict-reverse" else "prepared",
        "original_run_id": 153,
        "original_attempt": 1,
        "pull_request": 22,
        "source_head_sha": "1" * 40,
        "authority": fixture.C,
        "prepared_service_run": 2003,
        "hinted_candidate_sha": "4" * 40,
        "hinted_base_sha": fixture.B,
        "prepared_at": prior["observed_at"],
    }
    incoming = {
        "reruns": {spare_head: unrelated_debit},
        "ordinary_subjects": {},
        "recoveries": {
            "c" * 64: {
                **prior["recoveries"]["c" * 64],
                "phase": ("prepared" if case == "conflict-reverse" else "attempted"),
            }
        },
        "dependency_state": {
            "schema_version": 1,
            "first_seen": {"4" * 64: earlier.isoformat(), "5" * 64: fixture.NOW.isoformat()},
        },
    }

    if case.startswith("conflict"):
        old_run, new_run = (150, 151) if case == "conflict-forward" else (151, 150)
        prior["reruns"][shared_head] = old_run
        prior["ordinary_subjects"] = {subject: old_run}
        incoming["reruns"][shared_head] = new_run
        incoming["ordinary_subjects"][other_subject] = new_run
    else:
        prior["ordinary_subjects"] = {subject: 67}
        if case == "capacity-heads":
            # 4095 prior tested heads. A two-head group cannot take one slot
            # while leaving its peer or subject alias behind.
            prior["reruns"].update({f"{index:040x}": 20000 + index for index in range(1, 4095)})
            incoming["reruns"][shared_head] = 151
            incoming["reruns"][other_head] = 151
        else:
            prior["ordinary_subjects"].update({f"{index:064x}": 67 for index in range(1, 4096)})
            incoming["reruns"][other_head] = 151
        incoming["ordinary_subjects"][other_subject] = 151
    expected = {
        "reruns": {**prior["reruns"], spare_head: unrelated_debit},
        "ordinary_subjects": dict(prior["ordinary_subjects"]),
        "recoveries": {"c" * 64: {**prior["recoveries"]["c" * 64], "phase": "attempted"}},
        "dependency_state": {
            "schema_version": 1,
            "first_seen": {**first_seen, **incoming["dependency_state"]["first_seen"]},
        },
    }
    return incoming, expected


class FirstSubjectSettlementTests(unittest.TestCase):
    def exercise(
        self,
        *,
        charge: bool,
        first_fault: str = "",
        late_archive: str = "",
        closure_fault: str = "",
        budget_case: str = "",
    ) -> None:
        fixture_owner = selection.ProtectedSelectionTests()
        self.addCleanup(fixture_owner.doCleanups)
        callback = predecessor.ScopedPredecessorTests()
        callback.case = lane = fixture_owner.boxferry_lane(selected=False)
        lane.enable()
        controller = selection.ControllerFixture()
        fixture_owner.install_record(lane, controller)
        model = controller.backend.ledger
        minimum = model.head
        scopes: dict[int, retry_accounting.RunScope] = {}
        captured: dict[int, retry_cutover.SubjectSettlement | None] = {}
        admissions: list[retry_accounting.Admission] = []
        typed = late_archive in {"preparation", "historical"}
        graph = retry_accounting.Graph(17, fixture.H, fixture.N, fixture.P if typed else fixture.B)
        record = "3" * 64
        proof: retry_cutover.SubjectAccounting | None = None
        original_reconcile = retry_cutover.context
        late_read: Callable[[recovery.ServiceContext], None] | None = None
        controller_read = controller.read
        select_receiver = retry_selection.select

        def read(
            writer: retry_accounting.RunScope,
            enrolled_record: str,
            meter: retry_routes.RequestMeter,
        ) -> retry_selection.EnrollmentRead:
            scopes[writer.run] = writer
            readback = controller_read(writer, enrolled_record, meter)
            return replace(readback, subject=proof)

        def observe(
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
            def track_context(
                api: core.GitHub,
                current: dict[str, Any],
                previous: dict[str, Any] | None,
                implementation: str,
                branch: str,
                now: datetime,
                floor: datetime,
                cutover: retry_cutover.Cutover,
                *,
                observations: core.ObservationHistory | None = None,
                accounting_enrollment: retry_cutover.AccountingEnrollment | None = None,
                accounting_proof: retry_cutover.PredecessorAccounting | None = None,
                accounting_result: Callable[[retry_cutover.VerifiedPredecessorInterval], None]
                | None = None,
            ) -> recovery.ServiceContext:
                context = original_reconcile(
                    api,
                    current,
                    previous,
                    implementation,
                    branch,
                    now,
                    floor,
                    cutover,
                    observations=observations,
                    accounting_enrollment=accounting_enrollment,
                    accounting_proof=accounting_proof,
                    accounting_result=accounting_result,
                )
                if late_read is not None:
                    late_read(context)
                return context

            with patch.object(retry_cutover, "context", side_effect=track_context):
                context = select_receiver(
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
            self.assertFalse(context.can_effect or context.can_prepare)
            self.assertIsNone(context.retry_accounting)
            self.assertFalse(context.frontier["authority"])
            observer = context.claim_observer
            assert observer is not None
            captured[context.run_id] = observer.subject_settlement
            self.assertFalse(
                context.checkpoint_run is not None
                and previous is not None
                and retry_cutover.authoritative(previous, cutover)
            )
            result = observer.subject_settlement
            if proof is not None:
                check = retry_selection.require_subject_settlement
                if result is None or result.spent_aliases:
                    with self.assertRaises(recovery.RecoveryRefused):
                        check(context, proof.boundary, observer.writer)
                else:
                    self.assertIs(check(context, proof.boundary, observer.writer), result)
                    self.assertIs(
                        check(context, proof.boundary, observer.writer, prior=result), result
                    )
                    for wrong_context, wrong_boundary in (
                        (replace(context), proof.boundary),
                        (context, replace(proof.boundary, queue_role="d" * 64)),
                        (
                            context,
                            replace(proof.boundary, minimum=replace(minimum, digest="f" * 64)),
                        ),
                    ):
                        with self.assertRaises(recovery.RecoveryRefused):
                            check(wrong_context, wrong_boundary, observer.writer, prior=result)
                    with patch.object(
                        retry_selection.time, "monotonic", return_value=result.visit_deadline
                    ):
                        with self.assertRaises(recovery.RecoveryRefused):
                            check(context, proof.boundary, observer.writer, prior=result)
                    assert context.previous is not None
                    with patch.dict(context.previous["reruns"], {fixture.N: 50}):
                        with self.assertRaises(recovery.RecoveryRefused):
                            check(context, proof.boundary, observer.writer, prior=result)
            if context.run_id != 2003 or first_fault:
                return context
            assert result is not None
            # This disconnected transaction supplies the predecessor under test.
            # The receiver receives no admission or send callback.
            route_binding = retry_accounting.Binding(
                retry_accounting.Route.RETAINED_ORIGINAL
                if typed
                else retry_accounting.Route.ORDINARY,
                50,
                1,
                1,
                graph,
                fixture.B,
                branch,
                None,
                (
                    retry_accounting.ReceiptBinding(
                        graph, fixture.C, 4511, 1, 4512, "4" * 64, "5" * 64
                    ),
                ),
                "4" * 64,
                "5" * 64,
                "6" * 64,
                "7" * 64,
                "8" * 64,
                "9" * 64 if typed else None,
            )
            route = retry_routes.RouteProof(observer.writer, route_binding, record, "4" * 64)
            qualified = controller.backend.admit(route, retry_routes.request_meter(api))
            assert qualified is not None
            admission = qualified.admission
            admissions.append(admission)
            request = retry_accounting.ClaimRequest(
                admission.writer,
                admission.invocation,
                "9" * 64,
                route_binding.digest,
                route_binding.allowance_keys,
                admission.deadline,
                admission.generation,
            )
            stage = retry_selection.bind_scoped_claim(
                context,
                route,
                qualified,
                enrollment_cutover=controller.cutover,
                subject_record=record,
                subject_lineage=minimum.lineage,
            )
            stage(request)
            self.assertIs(
                retry_selection.require_subject_settlement(
                    context, result.boundary, observer.writer, prior=result
                ),
                result,
            )
            if charge:
                model.lost_reply = True
                self.assertIsNone(model.claim(request))
                self.assertEqual(len(model.charges), 1)
            return context

        historical_start = fixture.NOW + timedelta(hours=2)
        create_service_run = lane.fixture.service_run

        def create_later_run(
            identifier: int,
            created: datetime,
            *,
            status: str = "completed",
            conclusion: str | None = "success",
            attempt: int = 1,
            implementation: str = fixture.C,
        ) -> dict[str, Any]:
            return create_service_run(
                identifier,
                created + timedelta(hours=2),
                status=status,
                conclusion=conclusion,
                attempt=attempt,
                implementation=implementation,
            )

        def call(number: int) -> dict[str, Any]:
            return callback.completed_callback(
                number, now=historical_start + timedelta(minutes=number, seconds=20)
            )

        with (
            patch.object(
                retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.SINGLE_ORIGINAL
            ),
            patch.object(retry_selection, "_controller", return_value=controller),
            patch.object(controller, "read", side_effect=read),
            patch.object(retry_selection, "select", side_effect=observe),
            patch.object(lane.fixture, "service_run", side_effect=create_later_run),
        ):
            edge = call(2)
            self.assertFalse(edge["recovery_frontier"]["authority"])
            boundary = retry_cutover.SubjectBoundary(
                scopes[2002],
                2,
                historical_start + timedelta(minutes=2, seconds=25),
                controller.cutover,
                model.generation,
                minimum,
                record,
                graph,
                50,
                1,
                1,
                "main",
                "6" * 64,
                "7" * 64,
            )
            statuses = predecessor.StatusWitness()
            subject_status = SubjectStatusFixture()
            first = replace(scopes[2002], run=2003)
            initial_inventory = retry_cutover._subject_digest(
                "inventory",
                [
                    (
                        retry_cutover._scope_binding(scope),
                        index,
                        (historical_start + timedelta(minutes=index)).isoformat(),
                        "workflow_run",
                        "success" if index == 2 else None,
                    )
                    for index, scope in ((2, scopes[2002]), (3, first))
                ],
            )
            first_witness = SubjectWitnessFixture(boundary, None)
            first_witness.expected[first.run] = first, initial_inventory, ()
            subject_status.expected[first.run] = (
                boundary.digest(),
                initial_inventory,
                boundary.pr_role,
                boundary.queue_role,
            )
            subject_status.failure = first_fault
            proof = retry_cutover.SubjectAccounting(
                boundary,
                retry_cutover.PredecessorAccounting(
                    minimum, (), controller.backend.witness, statuses, model.generation
                ),
                first_witness,
                datetime.now(UTC) + timedelta(seconds=60),
                subject_status,
            )
            if first_fault:
                first_state = call(3)
                self.assertIsNone(captured[2003])
                self.assertEqual(len(subject_status.reads), 1)
                self.assertFalse(first_state["recovery_frontier"]["authority"])
                self.assertEqual(controller.backend.call_count, 0)
                self.assertEqual(model.claim_attempts, 0)
                return
            writer = call(3)
            own_pair = {"run_id": 2003, "run_attempt": 1}
            # This is the known pre-edge legacy writer, deliberately outside the exact
            # subject coverage approved by the disconnected witness.
            self.assertEqual(lane.api.runs[2001]["run_number"], 1)
            disjoint = {"run_id": 2001, "run_attempt": 1}
            self.assertIn(own_pair, writer["recovery_frontier"]["pending"])
            self.assertNotIn(fixture.N, writer["reruns"])
            writer["reruns"]["0" * 40] = 67
            writer["dependency_state"]["first_seen"]["4" * 64] = fixture.NOW.isoformat()
            if budget_case:
                incoming_budget, expected_budget = denial_budgets(budget_case, writer)
            callback.save_frontier(
                writer, pending=[disjoint, own_pair], legacy_fence="older unrelated legacy route"
            )

            closer = model.close_writer(scopes[2003])
            assert closer is not None
            witness = SubjectWitnessFixture(boundary, scopes[2003])
            witness.historical = (replace(scopes[2002], run=2001, caller_sha=fixture.OBSERVER),)
            witness.admissions = tuple(admissions)
            accounting = retry_cutover.PredecessorAccounting(
                minimum, (closer,), controller.backend.witness, statuses, model.generation
            )
            proof = None
            denied = call(4)
            self.assertIn(own_pair, denied["recovery_frontier"]["pending"])
            self.assertIsNone(captured[2004])

            def prepare(number: int, failure: str) -> retry_cutover.SubjectAccounting:
                receiver = replace(scopes[2003], run=2000 + number)
                expected = []
                for item in range(2, number + 1):
                    scope = receiver if item == number else scopes[2000 + item]
                    expected.append(
                        (
                            retry_cutover._scope_binding(scope),
                            item,
                            (historical_start + timedelta(minutes=item)).isoformat(),
                            "workflow_run",
                            None if item == number else "success",
                        )
                    )
                inventory = retry_cutover._subject_digest("inventory", expected)
                witness.expected[receiver.run] = (
                    receiver,
                    inventory,
                    tuple(scopes[2000 + item] for item in range(4, number)),
                )
                status_scope = retry_cutover._subject_digest(
                    "status", boundary.digest(), retry_cutover._scope_binding(receiver), inventory
                )
                statuses.closed[closer] = (
                    status_scope if failure != "role" else controller.cutover,
                    "8" * 64,
                )
                witness.failure = failure
                subject_status.failure = failure
                subject_status.expected[receiver.run] = (
                    boundary.digest(),
                    inventory,
                    boundary.pr_role,
                    boundary.queue_role,
                )
                expiry = datetime.now(UTC) + timedelta(seconds=-1 if failure == "expired" else 60)
                supplied = (
                    replace(boundary, queue_role="1" * 64) if failure == "changed" else boundary
                )
                return retry_cutover.SubjectAccounting(
                    supplied, accounting, witness, expiry, subject_status
                )

            if closure_fault:
                proof = prepare(5, "")
                provider_row = lane.api.runs[2003]
                if closure_fault == "no-close":
                    proof = replace(proof, predecessor=replace(proof.predecessor, closes=()))
                if closure_fault == "other-close":
                    other = replace(closer, scope=boundary.observer)
                    proof = replace(proof, predecessor=replace(proof.predecessor, closes=(other,)))
                if closure_fault == "lineage":
                    wrong = replace(minimum, lineage="d" * 64)
                    proof = replace(proof, predecessor=replace(proof.predecessor, minimum=wrong))
                if closure_fault == "minimum":
                    wrong = replace(minimum, digest="d" * 64)
                    proof = replace(proof, predecessor=replace(proof.predecessor, minimum=wrong))
                if closure_fault == "live":
                    lane.api.add({**provider_row, "status": "in_progress", "conclusion": None})
                expire = False

                def subject_expired(deadline: datetime) -> bool:
                    return expire or datetime.now(UTC) >= deadline

                def after_status() -> None:
                    nonlocal expire
                    expire = True

                if closure_fault == "last-read":
                    subject_status.late = after_status
                with (
                    patch.object(
                        controller.backend.witness,
                        "complete_senders",
                        closure_fault != "incomplete",
                    ),
                    patch.object(retry_cutover, "_subject_expired", side_effect=subject_expired),
                ):
                    blocked = call(5)
                if closure_fault == "live":
                    lane.api.add(provider_row, writer)
                if closure_fault == "last-read":
                    self.assertTrue(expire)
                self.assertIsNone(captured[2005])
                self.assertIn(own_pair, blocked["recovery_frontier"]["pending"])
                self.assertEqual(controller.backend.call_count, 1)
                self.assertEqual(model.claim_attempts, 0)
                return

            if budget_case:
                original_fence: list[str] = []
                late_budget = {**writer, **incoming_budget}
                self.assertEqual(
                    recovery.validate_state(
                        writer,
                        repository=lane.api.repository,
                        run_id=2003,
                        implementation=fixture.C,
                        now=historical_start + timedelta(minutes=5),
                    ),
                    writer,
                )

                def install_budget(context: recovery.ServiceContext) -> None:
                    assert context.previous is not None
                    self.assertFalse(context.frontier.get("observation_gap_overflow", False))
                    original_fence.append(context.frontier["fence"])
                    for key in ("reruns", "ordinary_subjects", "recoveries", "dependency_state"):
                        self.assertEqual(context.previous[key], writer[key])
                    recovery.validate_state(
                        late_budget,
                        repository=lane.api.repository,
                        run_id=2003,
                        implementation=fixture.C,
                        now=historical_start + timedelta(minutes=5),
                    )
                    callback.save_frontier(late_budget)

                late_read = install_budget
                proof = prepare(5, "")
                first = call(5)
                self.assertEqual(original_fence, [first["recovery_frontier"]["fence"]])
                late_read = None
                proof = prepare(6, "")
                restored = call(6)
                for run, emitted in ((2005, first), (2006, restored)):
                    self.assertIsNone(captured[run])
                    archived = core.decode_artifact(lane.api.archives[run + 10000])
                    self.assertEqual(archived, emitted)
                    self.assertEqual(
                        recovery.validate_state(
                            archived,
                            repository=lane.api.repository,
                            run_id=run,
                            implementation=fixture.C,
                            now=historical_start + timedelta(minutes=7),
                        ),
                        emitted,
                    )
                    for key, value in expected_budget.items():
                        self.assertEqual(emitted[key], value, key)
                    frontier = emitted["recovery_frontier"]
                    self.assertFalse(frontier["authority"])
                    self.assertTrue(frontier["cutover_terminal"])
                    self.assertTrue(frontier["observation_gap_overflow"])
                    self.assertIn("observation_metadata_since", frontier)
                    self.assertIn(own_pair, frontier["pending"])
                    self.assertEqual(frontier["legacy_fence"], "older unrelated legacy route")
                    self.assertTrue(frontier["fence"])
                self.assertEqual(controller.backend.call_count, 1)
                self.assertEqual(model.claim_attempts, 0)
                self.assertFalse(any("rerun-failed-jobs" in str(row) for row in lane.api.posts))
                return

            if late_archive:

                def install(context: recovery.ServiceContext) -> None:
                    first_seen = writer["dependency_state"]["first_seen"]
                    first_seen["5" * 64] = historical_start.isoformat()
                    if late_archive == "late-status":

                        def add_after_read() -> None:
                            assert context.previous is not None
                            context.previous["reruns"][fixture.N] = 50
                            context.previous["dependency_state"]["first_seen"]["5" * 64] = (
                                historical_start.isoformat()
                            )

                        subject_status.late = add_after_read
                        return
                    if late_archive in {"preparation", "historical"}:
                        typed_observation(late_archive, writer, scopes[2003], boundary)
                    elif late_archive == "handoff":
                        writer["recoveries"]["d" * 64] = {
                            "kind": "handoff",
                            "phase": "uncertain",
                            "original_run_id": 77,
                            "original_attempt": 1,
                            "pull_request": 17,
                            "source_head_sha": "1" * 40,
                            "authority": fixture.C,
                            "prepared_service_run": 2003,
                            "hinted_candidate_sha": "2" * 40,
                            "hinted_base_sha": fixture.B,
                            "prepared_at": writer["observed_at"],
                        }
                    elif late_archive == "own-gap":
                        extra = {"run_id": 1998, "run_attempt": 1}
                        writer["recovery_frontier"].update(
                            pending=[extra, disjoint, own_pair],
                            observation_gaps=[2003, 1998],
                            observation_gap_overflow=True,
                            cutover_terminal=True,
                            pending_overflow={"count": 101, "sha256": "e" * 64},
                            observation_metadata_since=historical_start.isoformat(),
                        )
                    elif late_archive == "unknown":
                        writer["recovery_frontier"]["observation_gaps"] = []
                    callback.save_frontier(writer)

                late_read = install
                proof = prepare(5, "")
                state = call(5)
                frontier = state["recovery_frontier"]
                if late_archive in {"preparation", "historical"}:
                    self.assertIsNotNone(captured[2005])
                    self.assertNotIn(own_pair, frontier["pending"])
                    self.assertEqual(state["recoveries"], {})
                else:
                    self.assertIsNone(captured[2005])
                    self.assertIn(own_pair, frontier["pending"])
                if late_archive == "own-gap":
                    self.assertIn({"run_id": 1998, "run_attempt": 1}, frontier["pending"])
                    self.assertIn(2003, frontier["observation_gaps"])
                    self.assertTrue(frontier["observation_gap_overflow"])
                    self.assertEqual(frontier["pending_overflow"]["count"], 101)
                    self.assertIn("observation_metadata_since", frontier)
                if late_archive == "unknown":
                    self.assertIn("observation_metadata_since", frontier)
                if late_archive == "handoff":
                    self.assertIn("d" * 64, state["recoveries"])
                if late_archive == "late-status":
                    self.assertEqual(state["reruns"][fixture.N], 50)
                self.assertEqual(
                    state["dependency_state"]["first_seen"]["5" * 64], historical_start.isoformat()
                )
                self.assertEqual(controller.backend.call_count, 1)
                self.assertEqual(model.claim_attempts, 0)
                return

            sequence = 5
            for failure in ("expired", "changed", "stale", "shared", "omitted", "role"):
                with self.subTest(failure=failure):
                    reads_before = len(witness.reads)
                    proof = prepare(sequence, failure)
                    denied = call(sequence)
                    self.assertIsNone(captured[2000 + sequence])
                    self.assertIn(own_pair, denied["recovery_frontier"]["pending"])
                    self.assertNotIn(fixture.N, denied["reruns"])
                    self.assertEqual(len(witness.reads) - reads_before, int(failure != "expired"))
                sequence += 1

            for number in (sequence, sequence + 1):
                proof = prepare(number, "")
                settled = call(number)
                result = captured[2000 + number]
                assert result is not None
                self.assertEqual(result.receiver, scopes[2000 + number])
                self.assertEqual(result.settled, (scopes[2003],))
                self.assertEqual(result.retirements[0].charges, tuple(model.charges.values()))
                self.assertEqual(result.boundary.minimum, minimum)
                self.assertEqual(result.expires_at, proof.deadline)
                self.assertNotEqual(
                    result.commitment, replace(result, status_evidence="e" * 64).commitment
                )
                with self.assertRaises(TypeError):
                    pickle.dumps(result)
                self.assertEqual(
                    result.spent_aliases, admissions[0].binding.allowance_keys if charge else ()
                )
                frontier = settled["recovery_frontier"]
                self.assertNotIn(own_pair, frontier["pending"])
                self.assertIn(disjoint, frontier["pending"])
                self.assertEqual(frontier["legacy_fence"], "older unrelated legacy route")
                self.assertFalse(frontier["authority"])
                self.assertNotIn("subject_settlement", frontier)
                self.assertEqual(
                    settled["reruns"], {"0" * 40: 67, **({fixture.N: 50} if charge else {})}
                )
                alias = recovery.ordinary_subject(17, fixture.H)
                self.assertEqual(settled["ordinary_subjects"], {alias: 50} if charge else {})
                self.assertEqual(
                    settled["dependency_state"]["first_seen"]["4" * 64], fixture.NOW.isoformat()
                )
                self.assertEqual(controller.backend.call_count, 1)
                self.assertEqual(model.claim_attempts, int(charge))
        self.assertEqual(len(set(witness.reads)), len(witness.reads))
        self.assertFalse(any("rerun-failed-jobs" in str(row) for row in lane.api.posts))

    def test_lost_reply_keeps_spend_and_no_admission_on_revisit(self) -> None:
        self.exercise(charge=True)

    def test_independent_empty_close_settles_only_its_exact_pair(self) -> None:
        self.exercise(charge=False)

    def test_empty_first_interval_requires_fresh_both_roles(self) -> None:
        for fault in ("missing-status", "stale-status", "wrong-queue-role", "late-publisher"):
            with self.subTest(fault=fault):
                self.exercise(charge=False, first_fault=fault)

    def test_late_authenticated_archive_obligations_are_retained(self) -> None:
        for archive in ("own-gap", "unknown", "handoff", "late-status"):
            with self.subTest(archive=archive):
                self.exercise(charge=False, late_archive=archive)

    def test_typed_preparation_and_historical_observation_are_inert(self) -> None:
        for archive in ("preparation", "historical"):
            with self.subTest(archive=archive):
                self.exercise(charge=False, late_archive=archive)

    def test_empty_successor_requires_exact_complete_closure_before_expiry(self) -> None:
        for fault in (
            "no-close",
            "other-close",
            "incomplete",
            "lineage",
            "minimum",
            "live",
            "last-read",
        ):
            with self.subTest(fault=fault):
                self.exercise(charge=False, closure_fault=fault)

    def test_conflicting_archives_retain_coherent_denials_in_both_phase_orders(self) -> None:
        for case in ("conflict-forward", "conflict-reverse"):
            with self.subTest(case=case):
                self.exercise(charge=False, budget_case=case)

    def test_capacity_preserves_whole_denial_groups_across_later_visit(self) -> None:
        for case in ("capacity-heads", "capacity-subjects"):
            with self.subTest(case=case):
                self.exercise(charge=False, budget_case=case)
