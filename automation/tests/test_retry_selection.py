"""Disconnected protected enrollment through the real serialized service entry."""

from __future__ import annotations

import hashlib
import unittest
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from unittest.mock import Mock, patch

import test_retry_accounting as model
import test_retry_cutover as fixture
import test_retry_routes as routes

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_cutover, retry_routes, retry_selection
from boxferry_ci import retry_accounting as accounting


class _EndTrace(Exception):
    """Stop the unchanged legacy fixture before its legacy-only postconditions."""


class ControllerFixture:
    cutover: str

    def __init__(self) -> None:
        self.backend = routes.AdmissionModel()
        self.fault = ""
        self.reads: list[accounting.RunScope] = []

    def charge_count(self) -> int:
        return len(self.backend.ledger.charges)

    def read(
        self, writer: accounting.RunScope, record: str, meter: retry_routes.RequestMeter
    ) -> retry_selection.EnrollmentRead:
        meter.charge()
        assert writer.repository == retry_selection.REPOSITORY
        assert writer.repository_id == 891
        assert writer.workflow_id == fixture.WORKFLOW
        assert writer.workflow == core.WORKFLOW_PATH
        assert writer.implementation == fixture.C
        assert writer.attempt == 1
        self.reads.append(writer)
        if self.fault == "wrong-writer":
            writer = replace(writer, caller_sha="9" * 40)
        deadline = datetime.now(UTC) + timedelta(seconds=175)
        if self.fault == "expired":
            deadline = datetime.now(UTC) - timedelta(seconds=1)
        enrollment = retry_cutover.AccountingEnrollment(
            self.cutover,
            self.backend.ledger.generation,
            self.backend.ledger.head.lineage,
            tuple(self.reads),
        )
        admit = self.admit if self.fault != "no-admission" else None
        if self.fault == "noncallable-admission":
            admit = cast(Callable[..., retry_routes.QualifiedAdmission], object())
        return retry_selection.EnrollmentRead(
            writer,
            record,
            enrollment,
            deadline,
            None,
            admit,
        )

    def admit(
        self,
        interval: retry_cutover.VerifiedPredecessorInterval,
        route: retry_routes.RouteProof,
        meter: retry_routes.RequestMeter,
    ) -> retry_routes.QualifiedAdmission:
        assert interval.writer == route.scope
        assert interval.checkpoint.run == 2002
        verdict = self.backend.admit(route, meter)
        assert verdict is not None
        if self.fault == "wrong-generation":
            return replace(verdict, admission=replace(verdict.admission, generation="9" * 64))
        return verdict


class ProtectedSelectionTests(unittest.TestCase):
    def install_record(
        self, lane: fixture.CutoverTests, controller: ControllerFixture, *, malformed: bool = False
    ) -> None:
        record = core.file_bytes(lane.api, retry_cutover.PATH, fixture.B)
        assert record is not None
        controller.cutover = hashlib.sha256(record).hexdigest()
        identity = "f" * 64 if malformed else controller.cutover
        enrolled = f'{{"schema":1,"cutover":"{identity}"}}\n'.encode()
        tree_path = f"git/trees/{fixture.B}?recursive=1"
        existing_tree = [
            row
            for row in lane.api.responses[tree_path]["tree"]
            if row["path"] != retry_selection.PATH
        ]
        lane.api.files(fixture.B, {retry_selection.PATH: enrolled})
        lane.api.responses[tree_path]["tree"][:0] = existing_tree

    def boxferry_lane(self, *, selected: bool = True) -> fixture.CutoverTests:
        if selected:
            self.enterContext(
                patch.object(
                    retry_selection,
                    "_PRODUCER_POLICY",
                    retry_selection.ProducerPolicy.CLEAN_ENROLLMENT,
                )
            )
        # The borrowed checkpoint fixture models ComposeLens unless all of its
        # service metadata suppliers agree on this exact repository.
        self.enterContext(patch.object(fixture, "REPOSITORY", retry_selection.REPOSITORY))
        self.enterContext(patch.object(fixture.authored, "REPOSITORY", retry_selection.REPOSITORY))
        lane = fixture.CutoverTests()
        lane.setUp()
        self.addCleanup(lane.doCleanups)
        self.assertEqual(lane.api.repository, retry_selection.REPOSITORY)
        self.assertEqual(lane.api.responses[""]["full_name"], lane.api.repository)
        return lane

    def trace(
        self, fault: str, *, controller: ControllerFixture | None = None
    ) -> tuple[dict[str, Any], list[str], ControllerFixture]:
        lane = self.boxferry_lane()
        if controller is None:
            controller = ControllerFixture()
        visit = lane.visit
        states = []
        post = lane.api.post
        reconcile = retry_cutover.context
        install = fixture.install_ordinary_provider

        def install_rules(
            api: fixture.CutoverAPI, run: dict[str, Any], graph: core.Candidate
        ) -> None:
            install(api, run, graph)
            for rule in api.responses["rules/branches/main?per_page=100&page=1"]:
                rule["ruleset_id"] = 9
            api.responses["rulesets/9?includes_parents=true"] = {
                "id": 9,
                "bypass_actors": [
                    {"actor_type": "OrganizationAdmin", "actor_id": None, "bypass_mode": "always"}
                ],
            }

        def visit_prefix(
            seq: int, *, mature: bool = False, head: str | None = None
        ) -> dict[str, Any]:
            if seq == 2:
                # Replay the existing, trusted legacy checkpoint fixture. This
                # seeds history only; no PR or queue candidate exists here.
                with patch.object(retry_selection, "select", side_effect=reconcile):
                    state = visit(seq, mature=mature, head=head)
                self.assertTrue(state["recovery_frontier"]["authority"])
                self.assertFalse(state["reruns"])
                self.install_record(lane, controller)
                return state
            if seq != 8:
                state = visit(seq, mature=mature, head=head)
                if seq == 7 and fault == "roundtrip-gap":
                    frontier = state["recovery_frontier"]
                    frontier["observation_gaps"] = [2003]
                    frontier["observation_metadata_since"] = fixture.NOW.isoformat()
                    frontier["observation_metadata_through"] = (
                        fixture.NOW + timedelta(minutes=7, seconds=30)
                    ).isoformat()
                    lane.api.add(lane.api.runs[2007], state)
                    archive = lane.api.responses["actions/runs/2007/artifacts?per_page=100"]
                    archive["artifacts"][0]["digest"] = (
                        "sha256:" + hashlib.sha256(lane.api.archives[12007]).hexdigest()
                    )
                return state
            controller.fault = fault
            if fault == "no-record":
                lane.api.responses[f"git/trees/{fixture.B}?recursive=1"]["tree"].pop()
            if fault == "malformed-record":
                self.install_record(lane, controller, malformed=True)
            if fault == "lost-reply":
                controller.backend.ledger.lost_reply = True
            if fault == "unrelated-job":
                lane.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]["jobs"][2][
                    "conclusion"
                ] = "failure"
            state = visit(seq, mature=mature, head=head)
            if fault == "roundtrip-gap":
                # The next real service restores this successful earlier archive.
                lane.api.responses[fixture.PR_LIST] = []
                later = visit(9, mature=True)
                self.assertEqual(later["reruns"], {})
                self.assertIn(2003, later["recovery_frontier"]["observation_gaps"])
            states.append(state)
            raise _EndTrace

        def debit_first(path: str, data: dict[str, object]) -> object:
            if path.endswith("rerun-failed-jobs"):
                self.assertEqual(controller.charge_count(), 1)
            return post(path, data)

        def controller_for() -> ControllerFixture | None:
            return (
                None
                if fault in {"no-controller", "roundtrip-gap"} and 2008 in lane.api.runs
                else controller
            )

        returned = []

        select = retry_selection.select

        def check_selected_routes(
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
            context = select(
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
            if current["id"] == 2008 and fault == "":
                self.assertTrue(context.can_effect)
                self.assertIsNotNone(context.retry_accounting)
                queue = core.Candidate(
                    fixture.B, fixture.N, 17, fixture.H, "renovate[bot]", "Bot", "merge_group"
                )
                ledger: dict[str, int] = {}
                posts_before = list(lane.api.posts)
                core.rerun_ready(api, queue, ledger, branch, effect_context=context)
                recovery.native_handoff(
                    api,
                    {"id": 50},
                    queue,
                    {},
                    None,
                    {},
                    "fixture",
                    implementation=implementation,
                    service_run=current["id"],
                    branch=branch,
                    now=now,
                    context=context,
                )
                with self.assertRaisesRegex(recovery.RecoveryRefused, "does not admit"):
                    recovery.consume(
                        api,
                        {"id": 50},
                        replace(queue, scope="pull_request"),
                        {"prepared_service_run": 2007, "kind": "handoff"},
                        implementation,
                        current["id"],
                        branch,
                        now,
                        context,
                    )
                candidate = replace(queue, scope="pull_request")
                untouched: dict[str, Any] = {}
                reservations: dict[str, Any] = {}
                reports: dict[str, Any] = {}
                with (
                    patch.object(recovery, "original_run_identity", return_value={"id": 50}),
                    patch.object(recovery, "hint_artifact", return_value={"id": 81}),
                    patch.object(recovery, "candidate_hint", return_value={"base_sha": fixture.P}),
                    patch.object(
                        recovery,
                        "graph_proof",
                        return_value=(candidate, "handoff", implementation, frozenset()),
                    ) as classify,
                    patch.object(
                        core, "evaluate", side_effect=AssertionError("handoff evaluation")
                    ),
                    patch.object(
                        core,
                        "observe_receipt_status_page",
                        side_effect=AssertionError("handoff status"),
                    ),
                ):
                    self.assertIs(
                        recovery.recover_run(
                            api,
                            50,
                            candidate,
                            {},
                            untouched,
                            None,
                            reservations,
                            reports,
                            implementation=implementation,
                            service_run=current["id"],
                            branch=branch,
                            now=now,
                            context=context,
                        ),
                        untouched,
                    )
                classify.assert_called_once()
                self.assertEqual(reservations, {})
                self.assertEqual(reports, {})
                self.assertEqual(ledger, {})
                self.assertEqual(lane.api.posts, posts_before)
            return context

        def reconcile_with_fault(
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
            callback = accounting_result
            if current["id"] == 2008 and fault in {"duplicate-interval", "late-failure"}:
                self.assertIsNotNone(accounting_enrollment)
                assert callback is not None

                def capture(interval: retry_cutover.VerifiedPredecessorInterval) -> None:
                    returned.append(interval)
                    callback(interval)
                    if fault == "duplicate-interval":
                        callback(interval)

                accounting_result = capture
            observed = reconcile(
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
            if current["id"] == 2008 and fault == "late-failure":
                raise core.ProofDeadline("fixture reconciliation did not return normally")
            return observed

        with (
            patch.object(lane, "visit", side_effect=visit_prefix),
            patch.object(lane.api, "post", side_effect=debit_first),
            patch.object(fixture, "install_ordinary_provider", side_effect=install_rules),
            patch.object(retry_selection, "_controller", side_effect=controller_for),
            patch.object(retry_selection, "select", side_effect=check_selected_routes),
            patch.object(retry_cutover, "context", side_effect=reconcile_with_fault),
            self.assertRaises(_EndTrace),
        ):
            lane.ordinary_trace(cancel_pending=False)
        if fault in {"duplicate-interval", "late-failure"}:
            self.assertEqual(len(returned), 1)
        if fault in {"no-record", "malformed-record", "no-controller", "roundtrip-gap"}:
            self.assertNotIn(2008, [writer.run for writer in controller.reads])
        else:
            self.assertIn(2008, [writer.run for writer in controller.reads])
        (state,) = states
        sends = [path for path, _ in lane.api.posts if path.endswith("rerun-failed-jobs")]
        self.assertTrue(state["recovery_frontier"]["observation_only"])
        self.assertFalse(state["recovery_frontier"]["authority"])
        return state, sends, controller

    def test_one_clean_ordinary_effect_after_real_receipt_age_and_protection_proofs(self) -> None:
        state, sends, controller = self.trace("")
        self.assertEqual(sends, [routes.EFFECT[0]])
        self.assertEqual(controller.backend.call_count, 1)
        self.assertEqual(state["reruns"], {fixture.N: 50})
        self.assertEqual(
            state["recovery_frontier"]["pending"], [{"run_id": 2008, "run_attempt": 1}]
        )

    def test_missing_record_controller_or_exact_proof_cannot_fall_back(self) -> None:
        for fault in (
            "no-record",
            "malformed-record",
            "no-controller",
            "no-admission",
            "noncallable-admission",
            "wrong-writer",
            "expired",
            "duplicate-interval",
            "late-failure",
            "unrelated-job",
            "wrong-generation",
        ):
            with self.subTest(fault=fault):
                state, sends, controller = self.trace(fault)
                self.assertEqual(sends, [])
                self.assertEqual(state["reruns"], {})
                self.assertEqual(len(controller.backend.ledger.charges), 0)
                self.assertNotIn(
                    {"run_id": 2008, "run_attempt": 1}, state["recovery_frontier"]["pending"]
                )

    def test_lost_reply_keeps_the_charge_and_sends_nothing(self) -> None:
        state, sends, controller = self.trace("lost-reply")
        self.assertEqual(sends, [])
        self.assertEqual(len(controller.backend.ledger.charges), 1)
        self.assertEqual(state["reruns"], {})
        self.assertEqual(
            state["recovery_frontier"]["pending"], [{"run_id": 2008, "run_attempt": 1}]
        )
        observer = state["recovery_frontier"]["accounting_observer"]
        self.assertEqual(set(observer), {"generation", "lineage"})

    def test_selected_observers_cannot_bootstrap_their_own_clean_anchor(self) -> None:
        lane = self.boxferry_lane()
        controller = ControllerFixture()
        lane.enable()
        self.install_record(lane, controller)
        with patch.object(retry_selection, "_controller", return_value=controller):
            for sequence in (2, 3):
                state = lane.visit(sequence)
                self.assertFalse(state["recovery_frontier"]["authority"])
                self.assertTrue(state["recovery_frontier"]["observation_only"])
                self.assertEqual(state["reruns"], {})
        self.assertEqual([scope.run for scope in controller.reads], [2002, 2003])
        self.assertEqual(controller.backend.call_count, 0)

    def test_boxferry_legacy_source_preserves_the_route_with_an_accounting_sidecar(self) -> None:
        self.enterContext(
            patch.object(retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.LEGACY)
        )
        lane = self.boxferry_lane(selected=False)
        self.assertIs(
            retry_selection.source_policy(lane.api.repository),
            retry_selection.ProducerPolicy.LEGACY,
        )
        install = lane.visit
        controller = ControllerFixture()

        def visit(
            sequence: int, *, mature: bool = False, head: str | None = None
        ) -> dict[str, Any]:
            state = install(sequence, mature=mature, head=head)
            if sequence == 2:
                self.install_record(lane, controller)
            return state

        with (
            patch.object(lane, "visit", side_effect=visit),
            patch.object(retry_selection, "_controller") as get_controller,
        ):
            lane.ordinary_trace(cancel_pending=False)
        get_controller.assert_not_called()
        self.assertEqual(
            [request for request in lane.api.posts if request[0].endswith("rerun-failed-jobs")],
            [routes.EFFECT],
        )
        self.assertEqual(controller.backend.call_count, 0)

    def test_existing_composelens_policy_keeps_its_legacy_route(self) -> None:
        lane = fixture.CutoverTests()
        lane.setUp()
        self.addCleanup(lane.doCleanups)
        self.assertEqual(lane.api.repository, "Strukturpiloten/compose-lens")
        with (
            patch.object(
                retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.CLEAN_ENROLLMENT
            ),
            patch.object(retry_selection, "_controller") as controller,
        ):
            self.assertIs(
                retry_selection.source_policy(lane.api.repository),
                retry_selection.ProducerPolicy.LEGACY,
            )
            lane.ordinary_trace(cancel_pending=False)
        controller.assert_not_called()
        self.assertEqual(
            [request for request in lane.api.posts if request[0].endswith("rerun-failed-jobs")],
            [routes.EFFECT],
        )

    def test_missing_controller_roundtrips_an_earlier_uncovered_interval(self) -> None:
        state, sends, controller = self.trace("roundtrip-gap")
        frontier = state["recovery_frontier"]
        self.assertIn(2003, frontier["observation_gaps"])
        self.assertEqual(frontier["observation_metadata_since"], fixture.NOW.isoformat())
        self.assertNotIn("observation_metadata_through", frontier)
        restored = core.ObservationHistory()
        restored.read_metadata_frontier(frontier)
        self.assertEqual(restored.metadata_since, fixture.NOW)
        self.assertEqual(restored.metadata_through, core.utc(frontier["service_created_at"]))
        self.assertEqual(sends, [])
        self.assertFalse(controller.backend.ledger.charges)

    def test_direct_boxferry_without_mode_cannot_discover_or_send_an_effect(self) -> None:
        self.enterContext(
            patch.object(
                retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.CLEAN_ENROLLMENT
            )
        )
        api = core.GitHub(retry_selection.REPOSITORY, "fixture")
        candidate = core.Candidate(
            fixture.B, fixture.N, 17, fixture.H, "renovate[bot]", "Bot", "pull_request"
        )
        ledger: dict[str, int] = {}
        context = recovery.ServiceContext(None, {}, fixture.NOW, 2008, 1, True, True)
        with (
            patch.object(api, "get", side_effect=AssertionError("unexpected provider read")),
            patch.object(api, "post", side_effect=AssertionError("unexpected provider send")),
        ):
            core.rerun_ready(api, candidate, ledger, "main")
            core.rerun_ready(api, candidate, ledger, "main", effect_context=context)
            queue = replace(candidate, scope="merge_group")
            core.rerun_ready(api, queue, ledger, "main")
            core.rerun_ready(api, queue, ledger, "main", effect_context=context)
            admit = Mock()
            active = replace(
                context, retry_accounting=retry_routes.RequiredAccounting("fixture", admit)
            )
            core.rerun_ready(api, queue, ledger, "main", effect_context=active)
            admit.assert_not_called()
            recovery.native_handoff(
                api,
                {"id": 50},
                candidate,
                {},
                None,
                {},
                "fixture",
                implementation=fixture.C,
                service_run=2008,
                branch="main",
                now=fixture.NOW,
                context=context,
            )
            state: dict[str, Any] = {}
            self.assertIs(
                recovery.recover_run(
                    api,
                    50,
                    candidate,
                    {},
                    state,
                    None,
                    {},
                    {},
                    implementation=fixture.C,
                    service_run=2008,
                    branch="main",
                    now=fixture.NOW,
                    context=context,
                ),
                state,
            )
            with self.assertRaisesRegex(recovery.RecoveryRefused, "selected accounting mode"):
                recovery.consume(
                    api, {"id": 50}, candidate, {}, fixture.C, 2008, "main", fixture.NOW, context
                )
        self.assertEqual(ledger, {})

    def test_reader_closure_authenticates_the_immutable_selection_module(self) -> None:
        root = Path(recovery.__file__).resolve().parents[3]
        files = {path: (root / path).read_bytes() for path in recovery.READER_CLOSURE}
        selection_path = "automation/src/boxferry_ci/retry_selection.py"
        self.assertIn(selection_path, files)
        canonical = fixture.authored.API()
        canonical.files(fixture.C, files)
        with patch.object(core, "GitHub", return_value=canonical):
            recovery.reader_closure(canonical, fixture.C)

        for replacement in (None, b"_ENROLLED_SOURCE = True\n"):
            with self.subTest(replacement=replacement):
                altered = files.copy()
                if replacement is None:
                    del altered[selection_path]
                else:
                    altered[selection_path] = replacement
                canonical = fixture.authored.API()
                canonical.files(fixture.C, altered)
                with (
                    patch.object(core, "GitHub", return_value=canonical),
                    self.assertRaises(recovery.RecoveryRefused),
                ):
                    recovery.reader_closure(canonical, fixture.C)

    def fixture_observer(self, frontier: dict[str, Any]) -> retry_selection._ClaimObserver:
        return retry_selection._ClaimObserver(
            model.SCOPE, "a" * 64, "b" * 64, "c" * 64, datetime.now(UTC), frontier
        )

    def test_scoped_policy_stays_observation_only_with_clean_enrollment(self) -> None:
        lane = self.boxferry_lane(selected=False)
        controller = ControllerFixture()
        with patch.object(
            retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.LEGACY
        ):
            lane.enable()
            seeded = lane.visit(2)
        self.assertTrue(seeded["recovery_frontier"]["authority"])
        original = retry_selection.select
        restored: list[recovery.ServiceContext] = []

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
            context = original(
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
            self.assertFalse(context.can_prepare)
            self.assertFalse(context.can_effect)
            self.assertIsNone(context.retry_accounting)
            restored.append(context)
            if current["id"] == 2005:
                self.assert_scoped_stage(context, controller)
            return context

        with (
            patch.object(
                retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.SINGLE_ORIGINAL
            ),
            patch.object(retry_selection, "_controller", return_value=controller),
            patch.object(retry_selection, "select", side_effect=observe),
        ):
            absent = lane.visit(3)
            self.assertIsNone(restored[-1].claim_observer)
            self.assertFalse(absent["recovery_frontier"]["authority"])
            self.install_record(lane, controller)
            with patch.object(retry_selection, "_controller", return_value=None):
                no_adapter = lane.visit(4)
            self.assertIsNone(restored[-1].claim_observer)
            self.assertFalse(no_adapter["recovery_frontier"]["authority"])
            archived = lane.visit(5)
            self.assertIsNotNone(restored[-1].claim_observer)
            self.assertFalse(archived["recovery_frontier"]["authority"])
            self.assertTrue(archived["recovery_frontier"]["observation_only"])
            pending = [{"run_id": 2005, "run_attempt": 1}]
            self.assertEqual(archived["recovery_frontier"]["pending"], pending)
            self.assertEqual(lane.visit(6)["recovery_frontier"]["pending"], pending)
        self.assertEqual(controller.backend.call_count, 0)
        self.assertEqual(lane.api.posts, [])

    def assert_scoped_stage(
        self, context: recovery.ServiceContext, controller: ControllerFixture
    ) -> None:
        observer = context.claim_observer
        assert observer is not None
        record = "1" * 64
        binding = model.binding()
        binding = replace(
            binding,
            receipts=tuple(
                replace(receipt, reader=observer.writer.implementation)
                for receipt in binding.receipts
            ),
        )
        route = retry_routes.RouteProof(observer.writer, binding, record, binding.failure_proof)
        admitted = accounting.Admission(
            accounting.Writer(observer.writer, 4012),
            "2" * 64,
            binding,
            observer.generation,
            observer.deadline,
            observer.deadline,
        )
        qualified = retry_routes.QualifiedAdmission(
            admitted,
            controller.backend.ledger.head,
            routes.LIMITS,
            controller.backend.ledger,
            controller.backend.witness,
        )
        for field in ("enrollment_cutover", "subject_record", "subject_lineage"):
            identities = {
                "enrollment_cutover": observer.cutover,
                "subject_record": record,
                "subject_lineage": observer.lineage,
            }
            identities[field] = "3" * 64
            with self.subTest(field=field), self.assertRaises(recovery.RecoveryRefused):
                retry_selection.bind_scoped_claim(context, route, qualified, **identities)
        stage = retry_selection.bind_scoped_claim(
            context,
            route,
            qualified,
            enrollment_cutover=observer.cutover,
            subject_record=record,
            subject_lineage=observer.lineage,
        )
        request = accounting.ClaimRequest(
            admitted.writer,
            admitted.invocation,
            "4" * 64,
            binding.digest,
            binding.allowance_keys,
            admitted.deadline,
            admitted.generation,
        )
        self.assertEqual(retry_selection.observer_frontier(context)["pending"], [])
        with self.assertRaises(recovery.RecoveryRefused):
            stage(replace(request, generation="5" * 64))
        self.assertEqual(retry_selection.observer_frontier(context)["pending"], [])
        stage(request)

    def test_scoped_and_invalid_source_choices_refuse_generic_credentials(self) -> None:
        api = core.GitHub(retry_selection.REPOSITORY, "fixture")
        candidate = core.Candidate(
            fixture.B, fixture.N, 17, fixture.H, "renovate[bot]", "Bot", "pull_request"
        )
        ledger: dict[str, int] = {}
        context = recovery.ServiceContext(None, {}, fixture.NOW, 2008, 1, True, True)
        mode = retry_routes.RequiredAccounting("fixture", Mock())
        context.retry_accounting = mode
        for policy in (retry_selection.ProducerPolicy.SINGLE_ORIGINAL, "invalid"):
            with (
                self.subTest(policy=policy),
                patch.object(retry_selection, "_PRODUCER_POLICY", policy),
                patch.object(api, "get", side_effect=AssertionError("unexpected provider read")),
                patch.object(api, "post", side_effect=AssertionError("unexpected provider send")),
            ):
                self.assertFalse(retry_selection.allows_generic_retry(api.repository, mode))
                core.rerun_ready(api, candidate, ledger, "main", effect_context=context)
                with self.assertRaises(recovery.RecoveryRefused):
                    recovery.require_effect(api, context, fixture.C, "main")
        self.assertEqual(ledger, {})

    def test_archive_refuses_malformed_pending_in_either_frontier_view(self) -> None:
        for index in (0, 1):
            for bad in (
                None,
                False,
                {},
                [False],
                [{"run_id": 1}],
                [
                    {"run_id": True, "run_attempt": 1},
                ],
                [{"run_id": 1, "run_attempt": 0}],
            ):
                frontiers: list[dict[str, Any]] = [{"pending": []}, {"pending": []}]
                frontiers[index]["pending"] = bad
                context = recovery.ServiceContext(
                    None, frontiers[0], fixture.NOW, 2008, 1, True, True
                )
                context.claim_observer = self.fixture_observer(frontiers[1])
                with (
                    self.subTest(index=index, pending=bad),
                    self.assertRaises(recovery.RecoveryRefused),
                ):
                    retry_selection.observer_frontier(context)

    def test_archive_keeps_overflow_from_either_frontier_view(self) -> None:
        overflow = {"count": 101, "sha256": "a" * 64}
        for index in (0, 1):
            frontiers: list[dict[str, Any]] = [
                {"pending": [{"run_id": 2007, "run_attempt": 1}], "observation_gaps": [2006]},
                {"pending": [{"run_id": 2008, "run_attempt": 1}], "observation_gaps": [2005]},
            ]
            frontiers[index]["pending_overflow"] = overflow
            context = recovery.ServiceContext(None, frontiers[0], fixture.NOW, 2008, 1, True, True)
            context.claim_observer = self.fixture_observer(frontiers[1])
            archived = retry_selection.observer_frontier(context)
            with self.subTest(index=index):
                self.assertEqual(
                    archived["pending"],
                    [
                        {"run_id": 2007, "run_attempt": 1},
                        {"run_id": 2008, "run_attempt": 1},
                    ],
                )
                self.assertEqual(archived["observation_gaps"], [2005, 2006])
                self.assertEqual(archived["pending_overflow"], overflow)
                self.assertTrue(archived["observation_gap_overflow"])
                self.assertTrue(archived["cutover_terminal"])
                self.assertFalse(archived["authority"])
