"""Disconnected archive reception after the actual protected selector claims."""

import hashlib
import unittest
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import test_retry_cutover as fixture
import test_retry_selection as selection
import test_scoped_predecessor_accounting as predecessor

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_accounting, retry_cutover, retry_routes, retry_selection


def snapshot(_api: core.GitHub, head: str, destination: Path, *_args: object) -> None:
    (destination / "Cargo.toml").write_text('[workspace.dependencies]\nserde = "1.0"\n')
    version = "1.0.219" if head == fixture.B else "1.0.228"
    (destination / "Cargo.lock").write_text(
        "version = 4\n" + fixture.cargo_record("serde", version)
    )


def registry(_api: core.GitHub, url: str, _headers: object = None) -> bytes:
    name, version = url.rsplit("/", 2)[1:]
    return fixture.cargo_metadata(name, version, (fixture.NOW - timedelta(hours=1)).isoformat())


class ObserverArchiveTests(unittest.TestCase):
    def begin(
        self, fault: str = "lost-reply"
    ) -> tuple[predecessor.ScopedPredecessorTests, dict[str, Any], selection.ControllerFixture]:
        protected = selection.ProtectedSelectionTests()
        self.addCleanup(protected.doCleanups)
        callback = predecessor.ScopedPredecessorTests()
        original = protected.boxferry_lane

        def remember_lane() -> fixture.CutoverTests:
            callback.case = original()
            return callback.case

        with patch.object(protected, "boxferry_lane", side_effect=remember_lane):
            state, sends, controller = protected.trace(fault)
        self.assertEqual(callback.case.api.repository, core.PRODUCER_REPOSITORY)
        self.assertEqual(len(sends), int(fault != "lost-reply"))
        self.assertEqual(controller.backend.call_count, 1)
        self.assertEqual(controller.backend.ledger.claim_attempts, 1)
        self.assertEqual(len(controller.backend.ledger.charges), 1)
        return callback, state, controller

    def callback(self, lane: predecessor.ScopedPredecessorTests, sequence: int) -> dict[str, Any]:
        return lane.completed_callback(
            sequence, now=fixture.NOW + timedelta(hours=75, seconds=sequence)
        )

    def test_confirmed_and_lost_claims_require_proved_closure_on_later_callbacks(self) -> None:
        for fault in ("", "lost-reply"):
            with self.subTest(fault=fault):
                self.assert_claim_roundtrip(fault)

    def assert_claim_roundtrip(self, fault: str) -> None:
        callback, b, controller = self.begin(fault)
        api = callback.case.api
        participant = controller.backend.ledger
        (charge,) = participant.charges.values()
        writer = charge.request.writer.scope
        pair = {"run_id": writer.run, "run_attempt": writer.attempt}
        self.assertEqual(writer.run, 2008)
        self.assertEqual(b["recovery_frontier"]["pending"], [pair])
        self.assertEqual(bool(b["reruns"]), not fault)
        expected_tested = {
            key[7:]: 50 for key in charge.request.allowance_keys if key.startswith("tested:")
        }
        expected_subjects = {
            key[8:]: 50 for key in charge.request.allowance_keys if key.startswith("subject:")
        }
        self.assertTrue(expected_tested)
        self.assertTrue(expected_subjects)
        self.assertIn("run:50", charge.request.allowance_keys)
        statuses = predecessor.StatusWitness()
        original_read = controller.read
        reconcile = retry_cutover.reconcile
        intervals = []
        close = None

        def record_interval(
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
            assert accounting_result is not None

            def capture(interval: retry_cutover.VerifiedPredecessorInterval) -> None:
                intervals.append(interval.writer.run)
                accounting_result(interval)

            return reconcile(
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
                accounting_result=capture,
            )

        def read(
            writer: retry_accounting.RunScope,
            record: str,
            meter: retry_routes.RequestMeter,
        ) -> retry_selection.EnrollmentRead:
            decision = original_read(writer, record, meter)
            if writer.run == 2009:
                return decision
            assert close is not None
            proof = retry_cutover.PredecessorAccounting(
                participant.head,
                (close,),
                controller.backend.witness,
                statuses,
                participant.generation,
            )
            return replace(decision, predecessor=proof)

        # A successful provider completion and successful archive read
        # do not provide positive closure, including a confirmed send.
        before = list(api.posts)
        with (
            patch.object(controller, "read", side_effect=read),
            patch.object(retry_selection, "_controller", return_value=controller),
            patch.object(retry_cutover, "reconcile", side_effect=record_interval),
        ):
            c = self.callback(callback, 9)
            self.assertEqual(c["recovery_frontier"]["pending"], [pair])
            self.assertEqual(c["reruns"], b["reruns"])
            self.assertEqual(c["ordinary_subjects"], b["ordinary_subjects"])
            self.assertEqual(intervals, [])
            self.assertFalse(c["recovery_frontier"]["authority"])

            close = participant.close_writer(writer)
            assert close is not None
            statuses.closed[close] = controller.cutover, "0" * 64
            # A second callback reads the archive and independently
            # verifies the exact close and its aliases before removing B.
            d = self.callback(callback, 10)
            self.assertEqual(intervals, [2010])
        self.assertEqual(d["recovery_frontier"]["pending"], [])
        self.assertFalse(d["recovery_frontier"]["authority"])
        self.assertEqual(d["reruns"], expected_tested)
        self.assertEqual(d["ordinary_subjects"], expected_subjects)
        self.assertEqual(d["dependency_state"]["first_seen"], b["dependency_state"]["first_seen"])
        self.assertEqual(api.posts, before)
        self.assertEqual(controller.backend.call_count, 1)
        self.assertEqual(participant.claim_attempts, 1)

    def install_second_original(self, lane: fixture.CutoverTests) -> core.Candidate:
        api = lane.api
        source, tested = "8" * 40, "9" * 40
        candidate = core.Candidate(
            fixture.B, tested, 18, source, "renovate[bot]", "Bot", "pull_request"
        )
        old = api.responses["pulls/17"]
        pr = {
            **old,
            "number": candidate.number,
            "merge_commit_sha": tested,
            "head": {**old["head"], "sha": source, "ref": "renovate/second-lock-update"},
        }
        api.responses["pulls/18"] = pr
        api.responses[fixture.PR_LIST] = [pr]
        for ancestor in (fixture.B, source):
            api.responses[f"compare/{ancestor}...{tested}"] = {
                "status": "ahead",
                "merge_base_commit": {"sha": ancestor},
            }
        api.files(tested, {".github/workflows/ci.yml": b"permissions: read-all\n"})
        run = {
            **api.responses["actions/runs/50"],
            "id": 51,
            "check_suite_id": 551,
            "head_sha": source,
            "pull_requests": [{"number": 18, "base": {"sha": fixture.B}, "head": {"sha": source}}],
        }
        fixture.install_ordinary_provider(api, run, candidate)
        api.responses[f"actions/workflows/ci.yml/runs?head_sha={source}&per_page=20"] = {
            "workflow_runs": [run]
        }
        api.responses["actions/runs/51/artifacts?per_page=100"] = {
            "artifacts": [],
            "total_count": 0,
        }
        return candidate

    def test_disjoint_consecutive_accounted_writers_settle_with_ordered_prior_spend(self) -> None:
        callback, first, controller = self.begin("")
        lane = callback.case
        participant = controller.backend.ledger
        (first_debit,) = participant.charges.values()
        first_close = participant.close_writer(first_debit.request.writer.scope)
        assert first_close is not None
        first_pair = {"run_id": 2008, "run_attempt": 1}
        second_pair = {"run_id": 2010, "run_attempt": 1}
        self.assertEqual(first["recovery_frontier"]["pending"], [first_pair])
        statuses = predecessor.StatusWitness()
        observation = (controller.cutover, "0" * 64)
        statuses.closed[first_close] = observation
        closes = (first_close,)
        original_read = controller.read

        def read(
            writer: retry_accounting.RunScope, record: str, meter: retry_routes.RequestMeter
        ) -> retry_selection.EnrollmentRead:
            proof = retry_cutover.PredecessorAccounting(
                participant.head,
                closes,
                controller.backend.witness,
                statuses,
                participant.generation,
            )
            return replace(original_read(writer, record, meter), predecessor=proof)

        second_candidate = self.install_second_original(lane)
        with (
            patch.object(controller, "read", side_effect=read),
            patch.object(retry_selection, "_controller", return_value=controller),
            patch.object(core, "changed_paths", return_value=["Cargo.lock"]),
            patch.object(core, "snapshot", side_effect=snapshot),
            patch.object(core, "registry_fetch", side_effect=registry),
        ):
            # Publish the completed, mature ordinary receipt for the distinct PR
            # first. This actual service run never claims or sends.
            receipt = lane.visit(9, mature=True)
            self.assertEqual(receipt["reports"][second_candidate.head]["status"], "pass")
            self.assertEqual(receipt["recovery_frontier"]["pending"], [])
            self.assertEqual(participant.claim_attempts, 1)

            second = lane.visit(10, mature=True)
            self.assertEqual(second["recovery_frontier"]["pending"], [second_pair])
            lead_debit, second_debit = participant.charges.values()
            self.assertEqual(lead_debit, first_debit)
            self.assertEqual(second_debit.request.writer.scope.run, second_pair["run_id"])
            self.assertTrue(
                set(first_debit.request.allowance_keys).isdisjoint(
                    second_debit.request.allowance_keys
                )
            )
            self.assertLess(first_close.entry.sequence, second_debit.entry.sequence)
            second_close = participant.close_writer(second_debit.request.writer.scope)
            assert second_close is not None
            statuses.closed[second_close] = observation

            # A complete, independently read close without status quiescence
            # still cannot lend authenticated prior provenance.
            del statuses.closed[first_close]
            closes = (first_close, second_close)
            refused = self.callback(callback, 11)
            self.assertEqual(refused["recovery_frontier"]["pending"], [first_pair, second_pair])
            statuses.closed[first_close] = observation
            closes = (second_close, first_close)
            verify_closed = controller.backend.witness.verify_closed
            # Supply a counterfactual, independently witnessed journal in
            # which the first retirement came after the second debit. Both
            # scopes are closed, but their earlier closure order is unproved.
            late_entry = replace(
                second_close.entry,
                sequence=second_close.entry.sequence + 1,
                digest="d" * 64,
            )
            late_close = replace(first_close, entry=late_entry)

            def late_retirement(
                close: retry_accounting.CloseRecord,
                minimum: retry_accounting.Checkpoint,
                challenge: str,
            ) -> retry_accounting.VerifiedClosed | None:
                if close == late_close:
                    return retry_accounting.VerifiedClosed(
                        late_close, late_entry, (first_debit,), True, challenge
                    )
                return verify_closed(close, minimum, challenge)

            statuses.closed[late_close] = observation
            closes = (late_close, second_close)
            with patch.object(
                controller.backend.witness, "verify_closed", side_effect=late_retirement
            ):
                unordered = self.callback(callback, 12)
            self.assertEqual(unordered["recovery_frontier"]["pending"], [second_pair])
            closes = (second_close, first_close)
            old_generation = "9" * 64
            observer = dict(first["recovery_frontier"]["accounting_observer"])

            def historical_generation(
                close: retry_accounting.CloseRecord,
                minimum: retry_accounting.Checkpoint,
                challenge: str,
            ) -> retry_accounting.VerifiedClosed | None:
                result = verify_closed(close, minimum, challenge)
                if close != first_close or result is None:
                    return result
                prior = replace(
                    first_debit, request=replace(first_debit.request, generation=old_generation)
                )
                return replace(result, charges=(prior,))

            # An independently closed older generation is still a denial.
            # It may settle under its own exact archive, but cannot lend a
            # causal boundary to the current-generation successor.
            callback.save_frontier(
                first, accounting_observer={**observer, "generation": old_generation}
            )
            with patch.object(
                controller.backend.witness, "verify_closed", side_effect=historical_generation
            ):
                mixed = self.callback(callback, 13)
            self.assertEqual(mixed["recovery_frontier"]["pending"], [second_pair])
            callback.save_frontier(first, accounting_observer=observer)
            final = self.callback(callback, 14)

        expected_reruns = {fixture.N: 50, second_candidate.head: 51}
        expected_subjects = {
            recovery.ordinary_subject(17, fixture.H): 50,
            recovery.ordinary_subject(18, second_candidate.source_head): 51,
        }
        for state in (second, refused, unordered, mixed, final):
            self.assertEqual(state["reruns"], expected_reruns)
            self.assertEqual(state["ordinary_subjects"], expected_subjects)
            self.assertEqual(state["dependency_state"], first["dependency_state"])
            self.assertEqual(state["recoveries"], first["recoveries"])
            self.assertEqual(state["recovery_frontier"]["predecessor_run_id"], 2002)
            self.assertTrue(state["recovery_frontier"]["observation_only"])
            self.assertFalse(state["recovery_frontier"]["authority"])
        self.assertEqual(final["recovery_frontier"]["pending"], [])
        self.assertNotIn("observation_gaps", final["recovery_frontier"])
        self.assertEqual(participant.claim_attempts, 2)
        self.assertEqual(
            [path for path, _ in lane.api.posts if path.endswith("rerun-failed-jobs")],
            ["actions/runs/50/rerun-failed-jobs", "actions/runs/51/rerun-failed-jobs"],
        )

    def test_closed_empty_success_restores_only_verified_prior_denials(self) -> None:
        self.assert_continuation_after_prior_charge(first_cancelled=False, second_empty=True)

    def test_charged_cancelled_predecessor_supplies_prior_denials_without_archive(self) -> None:
        self.assert_continuation_after_prior_charge(first_cancelled=True, second_empty=False)

    def assert_continuation_after_prior_charge(
        self, *, first_cancelled: bool, second_empty: bool
    ) -> None:
        callback, first, controller = self.begin("")
        lane = callback.case
        ledger = controller.backend.ledger
        (first_debit,) = ledger.charges.values()
        first_scope = first_debit.request.writer.scope
        first_close = ledger.close_writer(first_scope)
        assert first_close is not None
        first_pending = {"run_id": first_scope.run, "run_attempt": first_scope.attempt}
        second_pending = {"run_id": 2010, "run_attempt": 1}

        if first_cancelled:
            # Model the completed provider visit ending in cancellation
            # before upload, after the actual route committed its debit.
            lane.api.add({**lane.api.runs[first_scope.run], "conclusion": "cancelled"})
            del lane.api.archives[12008]
            lane.api.responses["actions/runs/2008/artifacts?per_page=100"] = {
                "total_count": 0,
                "artifacts": [],
            }

        statuses = predecessor.StatusWitness()
        observation = controller.cutover, "0" * 64
        statuses.closed[first_close] = observation
        closes = (first_close,)
        read_enrollment = controller.read

        def read(
            writer: retry_accounting.RunScope, record: str, meter: retry_routes.RequestMeter
        ) -> retry_selection.EnrollmentRead:
            enrollment = read_enrollment(writer, record, meter)
            proof = retry_cutover.PredecessorAccounting(
                ledger.head, closes, controller.backend.witness, statuses, ledger.generation
            )
            return replace(enrollment, predecessor=proof if closes else None)

        second_candidate = self.install_second_original(lane)
        with (
            patch.object(controller, "read", side_effect=read),
            patch.object(retry_selection, "_controller", return_value=controller),
            patch.object(core, "changed_paths", return_value=["Cargo.lock"]),
            patch.object(core, "snapshot", side_effect=snapshot),
            patch.object(core, "registry_fetch", side_effect=registry),
        ):
            receipt = lane.visit(9, mature=True)
            self.assertEqual(receipt["reports"][second_candidate.head]["status"], "pass")
            self.assertEqual(receipt["reruns"], first["reruns"])
            self.assertEqual(receipt["recovery_frontier"]["pending"], [])
            self.assertEqual(ledger.claim_attempts, 1)
            if second_empty:
                # The actual selected route reaches claim. The transaction's
                # lease check refuses it before any debit or provider send.
                with patch.object(
                    ledger, "now", return_value=datetime.now(UTC) + timedelta(days=1)
                ):
                    second = lane.visit(10, mature=True)
            else:
                second = lane.visit(10, mature=True)
            self.assertEqual(ledger.claim_attempts, 2)
            self.assertEqual(second["recovery_frontier"]["pending"], [second_pending])
            self.assertEqual(len(ledger.charges), 1 if second_empty else 2)
            second_scope = controller.backend.bindings[-1].scope
            self.assertEqual((second_scope.run, second_scope.attempt), (2010, 1))
            second_close = ledger.close_writer(second_scope)
            assert second_close is not None
            self.assertLess(first_close.entry.sequence, second_close.entry.sequence)
            statuses.closed[second_close] = observation

            closes = ()
            proofless = self.callback(callback, 11)
            self.assertEqual(
                proofless["recovery_frontier"]["pending"], [first_pending, second_pending]
            )
            self.assertEqual(proofless["reruns"], second["reruns"])

            del statuses.closed[first_close]
            closes = (second_close, first_close)
            missing_status = self.callback(callback, 12)
            self.assertEqual(
                missing_status["recovery_frontier"]["pending"], [first_pending, second_pending]
            )
            statuses.closed[first_close] = observation
            complete = []
            for sequence, order in (
                (13, (first_close, second_close)),
                (14, (second_close, first_close)),
            ):
                closes = order
                state = self.callback(callback, sequence)
                self.assertEqual(state["recovery_frontier"]["pending"], [])
                self.assertNotIn("observation_gaps", state["recovery_frontier"])
                complete.append(state)

        expected_reruns = dict(first["reruns"])
        expected_subjects = dict(first["ordinary_subjects"])
        if not second_empty:
            expected_reruns[second_candidate.head] = 51
            expected_subjects[
                recovery.ordinary_subject(second_candidate.number, second_candidate.source_head)
            ] = 51
        for state in (second, proofless, missing_status, *complete):
            self.assertEqual(state["reruns"], expected_reruns)
            self.assertEqual(state["ordinary_subjects"], expected_subjects)
            self.assertEqual(state["dependency_state"], first["dependency_state"])
            self.assertEqual(state["recoveries"], first["recoveries"])
            self.assertTrue(state["recovery_frontier"]["observation_only"])
            self.assertFalse(state["recovery_frontier"]["authority"])
        paths = ["actions/runs/50/rerun-failed-jobs"]
        if not second_empty:
            paths.append("actions/runs/51/rerun-failed-jobs")
        self.assertEqual(
            [path for path, _ in lane.api.posts if path.endswith("rerun-failed-jobs")], paths
        )
        self.assertEqual(ledger.claim_attempts, 2)

    def test_a_closed_empty_result_cannot_contradict_a_confirmed_mirror(self) -> None:
        callback, b, controller = self.begin("")
        participant = controller.backend.ledger
        (charge,) = participant.charges.values()
        close = participant.close_writer(charge.request.writer.scope)
        assert close is not None
        statuses = predecessor.StatusWitness()
        statuses.closed[close] = controller.cutover, "0" * 64
        original_read = controller.read
        verify_closed = controller.backend.witness.verify_closed

        def without_charge(
            close: retry_accounting.CloseRecord,
            minimum: retry_accounting.Checkpoint,
            challenge: str,
        ) -> retry_accounting.VerifiedClosed:
            real = verify_closed(close, minimum, challenge)
            assert real is not None and real.charges == (charge,)
            return replace(real, charges=())

        def read(
            writer: retry_accounting.RunScope, record: str, meter: retry_routes.RequestMeter
        ) -> retry_selection.EnrollmentRead:
            proof = retry_cutover.PredecessorAccounting(
                participant.head,
                (close,),
                controller.backend.witness,
                statuses,
                participant.generation,
            )
            return replace(original_read(writer, record, meter), predecessor=proof)

        with (
            patch.object(controller, "read", side_effect=read),
            patch.object(controller.backend.witness, "verify_closed", side_effect=without_charge),
            patch.object(retry_selection, "_controller", return_value=controller),
        ):
            c = self.callback(callback, 9)
        self.assertEqual(c["recovery_frontier"]["pending"], b["recovery_frontier"]["pending"])
        self.assertEqual(c["reruns"], b["reruns"])
        self.assertEqual(c["ordinary_subjects"], b["ordinary_subjects"])
        self.assertEqual(controller.backend.call_count, 1)
        self.assertFalse(c["recovery_frontier"]["authority"])

    def test_replayed_success_without_a_self_pair_cannot_clear_a_carried_pair(self) -> None:
        callback, b, controller = self.begin()
        with patch.object(retry_selection, "_controller", return_value=controller):
            c = self.callback(callback, 9)
            # Even an internally valid archive of the exact old execution
            # cannot silently remove a pair independently carried by C.
            pending = b["recovery_frontier"]["pending"].copy()
            callback.save_frontier(b, pending=[])
            d = self.callback(callback, 10)
        self.assertEqual(c["recovery_frontier"]["pending"], pending)
        self.assertEqual(d["recovery_frontier"]["pending"], pending)
        self.assertEqual(d["reruns"], c["reruns"])
        self.assertEqual(controller.backend.ledger.claim_attempts, 1)
        self.assertFalse(d["recovery_frontier"]["authority"])

    def callback_with_unbound_charged_owner(
        self,
        lane: predecessor.ScopedPredecessorTests,
        controller: selection.ControllerFixture,
    ) -> dict[str, Any]:
        participant = controller.backend.ledger
        (charge,) = participant.charges.values()
        close = participant.close_writer(charge.request.writer.scope)
        assert close is not None
        statuses = predecessor.StatusWitness()
        statuses.closed[close] = controller.cutover, "0" * 64
        read = controller.read

        def supply_proof(
            writer: retry_accounting.RunScope, record: str, meter: retry_routes.RequestMeter
        ) -> retry_selection.EnrollmentRead:
            proof = retry_cutover.PredecessorAccounting(
                participant.head,
                (close,),
                controller.backend.witness,
                statuses,
                participant.generation,
            )
            return replace(read(writer, record, meter), predecessor=proof)

        with (
            patch.object(controller, "read", side_effect=supply_proof),
            patch.object(retry_selection, "_controller", return_value=controller),
            patch.object(
                controller.backend.witness,
                "verify_closed",
                wraps=controller.backend.witness.verify_closed,
            ) as verify,
        ):
            following = self.callback(lane, 9)
        verify.assert_not_called()
        self.assertEqual(list(participant.charges.values()), [charge])
        return following

    def test_missing_substituted_and_corrupt_archive_stays_unresolved_in_both_readers(self) -> None:
        for damage in ("absent owner", "substituted owner", "digest"):
            with self.subTest(damage=damage):
                callback, b, controller = self.begin()
                api = callback.case.api
                raw = api.archives[12008]
                archive = api.responses["actions/runs/2008/artifacts?per_page=100"]["artifacts"][0]
                self.assertEqual(archive["digest"], "sha256:" + hashlib.sha256(raw).hexdigest())
                if damage == "absent owner":
                    del archive["workflow_run"]
                elif damage == "substituted owner":
                    archive["workflow_run"] = {**archive["workflow_run"], "id": 2007}
                else:
                    archive["digest"] = "sha256:" + "0" * 64
                if damage != "digest":
                    self.assertEqual(archive["digest"], "sha256:" + hashlib.sha256(raw).hexdigest())
                now = fixture.NOW + timedelta(hours=75, seconds=9)
                failure = (
                    "enrolled observation lacks its exact authenticated archive owner"
                    if damage != "digest"
                    else "checkpoint artifact bytes do not match its authenticated digest"
                )
                refusal = (
                    core.UnboundAccountingArchive if damage != "digest" else core.EligibilityError
                )
                with patch.object(core, "build_opener", return_value=api):
                    client = core.GitHub(api.repository, "fixture-token")
                    registration = client.get(
                        f"actions/workflows/{core.WORKFLOW_PATH.split('/')[-1]}"
                    )
                    listener = client.get("actions/runs/2008")
                    self.assertEqual(
                        (registration["id"], registration["path"]),
                        (fixture.WORKFLOW, core.WORKFLOW_PATH),
                    )
                    self.assertEqual(listener["workflow_id"], registration["id"])
                    self.assertEqual(listener["repository"]["full_name"], api.repository)
                    self.assertTrue(core.trusted_run(client, listener, fixture.C, "main"))
                    before = api.redirects
                    with self.assertRaisesRegex(refusal, failure):
                        core.previous_run_state(
                            client,
                            2008,
                            fixture.C,
                            "main",
                            now,
                            history=core.ObservationHistory(),
                            run=listener,
                        )
                    with self.assertRaisesRegex(refusal, failure):
                        recovery.checkpoint_payload(
                            client, listener, fixture.C, "main", api.floor, now
                        )
                    self.assertEqual(api.redirects - before, 2)
                following = self.callback_with_unbound_charged_owner(callback, controller)
                self.assertIn(2008, following["recovery_frontier"]["observation_gaps"])
                self.assertIn(
                    {"run_id": 2008, "run_attempt": 1}, following["recovery_frontier"]["pending"]
                )
                self.assertEqual(
                    following["dependency_state"]["first_seen"], b["dependency_state"]["first_seen"]
                )
                self.assertFalse(following["recovery_frontier"]["authority"])
                self.assertEqual(controller.backend.call_count, 1)

    def test_a_successful_self_pair_cannot_disappear_in_a_bounded_pending_union(self) -> None:
        callback, b, controller = self.begin()
        inherited = [{"run_id": run, "run_attempt": 1} for run in range(4000, 4100)]
        callback.save_frontier(b, pending=[b["recovery_frontier"]["pending"][0], *inherited[:-1]])
        # A separate successful archive carries a distinct obligation. Nothing
        # can settle that actor simply because the newer writer has succeeded.
        earlier = core.decode_artifact(callback.case.api.archives[12007])
        callback.save_frontier(
            earlier,
            pending=[inherited[-1]],
        )
        with patch.object(retry_selection, "_controller", return_value=controller):
            c = self.callback(callback, 9)
            d = self.callback(callback, 10)
        pair = {"run_id": 2008, "run_attempt": 1}
        for state in (c, d):
            frontier = state["recovery_frontier"]
            self.assertEqual(frontier["pending"], [pair, *inherited[:-1]])
            self.assertEqual(frontier["pending_overflow"]["count"], 101)
            self.assertTrue(frontier["cutover_terminal"])
            self.assertFalse(frontier["authority"])
        self.assertEqual(
            c["recovery_frontier"]["pending_overflow"], d["recovery_frontier"]["pending_overflow"]
        )
        self.assertEqual(controller.backend.ledger.claim_attempts, 1)
