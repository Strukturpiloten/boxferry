"""Disconnected controls for accounting settlement in protected reconciliation."""

import hashlib
import json
import tempfile
import unittest
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, cast
from unittest.mock import ANY, patch

import test_retry_cutover as scenarios

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_cutover
from boxferry_ci import retry_accounting as ledger

C = scenarios.C
NOW = scenarios.NOW
LINEAGE = "a" * 64
GENERATION = "e" * 64
OLD_TESTED = "a" * 40
SECOND_TESTED = "b" * 40
THIRD_TESTED = "1" * 40


def checkpoint(sequence: int) -> ledger.Checkpoint:
    return ledger.Checkpoint(sequence, f"{sequence:064x}", LINEAGE)


@dataclass(frozen=True)
class CloseSnapshot:
    close: ledger.CloseRecord
    checkpoint: ledger.Checkpoint
    charges: tuple[ledger.ChargeRecord, ...]
    complete_senders: bool = True


class Witness:
    """Construct responses from an independent fixture state for each fresh read."""

    def __init__(self) -> None:
        self.closes: dict[ledger.RunScope, CloseSnapshot] = {}
        self.reads: list[tuple[ledger.CloseRecord, ledger.Checkpoint, str]] = []
        self.replay: ledger.VerifiedClosed | None = None

    def verify_closed(
        self, close: ledger.CloseRecord, minimum: ledger.Checkpoint, challenge: str
    ) -> ledger.VerifiedClosed | None:
        self.reads.append((close, minimum, challenge))
        if self.replay is not None:
            return self.replay
        snapshot = self.closes.get(close.scope)
        if snapshot is None:
            return None
        return ledger.VerifiedClosed(
            snapshot.close,
            snapshot.checkpoint,
            snapshot.charges,
            snapshot.complete_senders,
            challenge,
        )

    def verify_claim(
        self, ack: ledger.ClaimAck, minimum: ledger.Checkpoint, challenge: str
    ) -> None:
        raise AssertionError("reconciliation must never check or arm a live claim")


class StatusWitness:
    def __init__(self) -> None:
        self.closed: dict[ledger.CloseRecord, tuple[str, str]] = {}

    def verify_quiescence(
        self, close: ledger.CloseRecord, cutover: str, challenge: str
    ) -> retry_cutover.StatusQuiescence | None:
        observed = self.closed.get(close)
        if observed is None:
            return None
        proof_cutover, digest = observed
        return retry_cutover.StatusQuiescence(close, proof_cutover, digest, challenge)


class ScopedPredecessorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.case = scenarios.CutoverTests()
        self.case.setUp()
        self.case.enable()
        self.case.visit(2)
        self.anchor = self.case.visit(3)
        self.assertTrue(self.anchor["recovery_frontier"]["authority"])
        self.anchor["dependency_state"]["first_seen"]["4" * 64] = NOW.isoformat()
        old_subject = recovery.ordinary_subject(17, scenarios.H)
        self.anchor["reruns"] = {scenarios.N: 51}
        self.anchor["ordinary_subjects"] = {old_subject: 51}
        self.anchor["recoveries"] = {
            "6" * 64: {
                "kind": "retained-graph",
                "phase": "uncertain",
                "original_run_id": 62,
                "original_attempt": 1,
                "source_head_sha": scenarios.H,
                "hinted_candidate_sha": scenarios.N,
                "hinted_base_sha": scenarios.B,
                "authority": C,
                "prepared_service_run": 2002,
                "prepared_at": NOW.isoformat(),
            }
        }
        self.anchor["scan_cursor"] = 17
        self.case.api.add(self.case.api.runs[2003], self.anchor)
        archive = self.case.api.archives[12003]
        inventory = self.case.api.responses["actions/runs/2003/artifacts?per_page=100"]
        inventory["artifacts"][0]["digest"] = "sha256:" + hashlib.sha256(archive).hexdigest()
        self.cutover = self.anchor["recovery_frontier"]["cutover"]
        self.witness = Witness()
        self.status_witness = StatusWitness()
        self.actor: dict[str, Any] = self.case.fixture.service_run(2004, NOW + timedelta(minutes=4))
        self.actor.update(
            status="queued",
            conclusion=None,
            workflow_id=scenarios.WORKFLOW,
            run_number=4,
            repository={"id": 891, "full_name": self.case.api.repository},
        )
        self.case.api.add(self.actor)
        # Existing production caller records the unresolved execution before cancellation.
        pending = self.case.visit(5)
        self.assertEqual(pending["recovery_frontier"]["pending"], [self.pending_pair])
        self.assertFalse(pending["recovery_frontier"]["authority"])
        self.actor = {**self.actor, "status": "completed", "conclusion": "cancelled"}
        self.case.api.add(self.actor)
        scope = ledger.RunScope(
            self.case.api.repository,
            891,
            core.WORKFLOW_PATH,
            scenarios.WORKFLOW,
            self.actor["head_sha"],
            C,
            self.actor["id"],
            1,
        )
        self.close = ledger.CloseRecord(scope, checkpoint(20))
        self.minimum = checkpoint(25)
        self.members = [scope]
        self.results: list[retry_cutover.VerifiedPredecessorInterval] = []
        self.restored: dict[str, Any] | None = None

    @property
    def pending_pair(self) -> dict[str, int]:
        return {"run_id": 2004, "run_attempt": 1}

    def charge(
        self,
        sequence: int,
        original: int,
        pr: int,
        tested: str,
        *other_tested: str,
        writer: ledger.Writer | None = None,
        generation: str = "3" * 64,
        admitted_at: datetime = NOW,
    ) -> ledger.ChargeRecord:
        graph = ledger.Graph(pr, tested, tested, scenarios.B)
        live = ledger.Graph(pr, tested, other_tested[0], C) if other_tested else None
        route = ledger.Route.RETAINED_GRAPH if live else ledger.Route.ORDINARY
        receipts = tuple(
            ledger.ReceiptBinding(role, C, 4511, 1, 4512, "4" * 64, "5" * 64)
            for role in ((graph, live) if live else (graph,))
        )
        binding = ledger.Binding(
            route,
            original,
            1,
            1,
            graph,
            live.base if live else graph.base,
            "main",
            live,
            receipts,
            "4" * 64,
            "5" * 64,
            "6" * 64,
            "7" * 64,
            "8" * 64,
            "9" * 64 if live else None,
        )
        admission = ledger.Admission(
            writer if writer is not None else ledger.Writer(self.close.scope, 8001),
            "1" * 64,
            binding,
            generation,
            admitted_at + timedelta(minutes=5),
            admitted_at + timedelta(minutes=6),
        )
        request = ledger.ClaimRequest(
            admission.writer,
            admission.invocation,
            f"{original:064x}",
            binding.digest,
            binding.allowance_keys,
            admission.deadline,
            admission.generation,
        )
        self.assertTrue(ledger.matches_admission(request, admission))
        return ledger.ChargeRecord(request, checkpoint(sequence))

    def publish_proof(self, *charges: ledger.ChargeRecord, status: bool = True) -> None:
        self.witness.closes[self.close.scope] = CloseSnapshot(self.close, self.minimum, charges)
        if status:
            self.status_witness.closed[self.close] = self.cutover, "0" * 64

    def visit(
        self,
        sequence: int,
        *,
        closes: tuple[ledger.CloseRecord, ...] | None = None,
        history_gap: int | None = None,
        with_proof: bool = True,
        generation: str = GENERATION,
        callback: bool = False,
    ) -> dict[str, Any]:
        proof = (
            retry_cutover.PredecessorAccounting(
                self.minimum,
                (self.close,) if closes is None else closes,
                self.witness,
                self.status_witness,
                generation,
            )
            if with_proof
            else None
        )
        real_context = retry_cutover.context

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
            observations: core.ObservationHistory | None = None,
            accounting_enrollment: retry_cutover.AccountingEnrollment | None = None,
            accounting_proof: retry_cutover.PredecessorAccounting | None = None,
            accounting_result: Callable[[retry_cutover.VerifiedPredecessorInterval], None]
            | None = None,
        ) -> recovery.ServiceContext:
            self.restored = previous
            assert accounting_enrollment is None
            assert accounting_proof is None
            assert accounting_result is None
            current_scope = replace(
                self.members[0],
                caller_sha=current["head_sha"],
                run=current["id"],
                attempt=current["run_attempt"],
            )
            enrollment = retry_cutover.AccountingEnrollment(
                self.cutover, GENERATION, LINEAGE, (*self.members, current_scope)
            )
            if history_gap is not None:
                assert observations is not None
                observations.retained_gaps.add(history_gap)
            result = real_context(
                api,
                current,
                previous,
                implementation,
                branch,
                now,
                floor,
                cutover,
                observations=observations,
                accounting_enrollment=enrollment,
                accounting_proof=proof,
                accounting_result=self.results.append,
            )
            self.assertFalse(result.can_prepare)
            self.assertFalse(result.can_effect)
            assert result.checkpoint_run is not None
            self.assertEqual(result.checkpoint_run["id"], self.anchor["run_id"])
            return result

        with patch.object(retry_cutover, "context", side_effect=observe):
            state = self.completed_callback(sequence) if callback else self.case.visit(sequence)
        self.assertTrue(state["recovery_frontier"]["observation_only"])
        self.assertFalse(state["recovery_frontier"]["authority"])
        self.assertEqual(state["reports"], {})
        self.assertEqual(self.case.api.posts, [])
        return state

    def test_cancelled_leaf_charges_survive_later_checkpoint_restore(self) -> None:
        self.publish_proof(
            self.charge(13, 4101, 21, OLD_TESTED, SECOND_TESTED),
            self.charge(15, 4102, 22, THIRD_TESTED),
        )
        before = self.case.previous
        assert before is not None
        first = self.visit(6)
        second = self.visit(7)
        expected = {OLD_TESTED: 4101, SECOND_TESTED: 4101, THIRD_TESTED: 4102}
        for state in (first, second):
            self.assertEqual(state["reruns"], {**before["reruns"], **expected})
            self.assertEqual(
                state["ordinary_subjects"],
                {
                    **before["ordinary_subjects"],
                    recovery.ordinary_subject(21, OLD_TESTED): 4101,
                    recovery.ordinary_subject(22, THIRD_TESTED): 4102,
                },
            )
            self.assertEqual(state["dependency_state"], before["dependency_state"])
            self.assertEqual(state["recoveries"], before["recoveries"])
            self.assertEqual(state.get("scan_cursor"), before.get("scan_cursor"))
            self.assertEqual(state["recovery_frontier"]["pending"], [])
            self.assertEqual(state["recovery_frontier"]["predecessor_run_id"], 2003)
            self.assertFalse(state["recovery_frontier"]["cutover_terminal"])
            self.assertNotIn("observation_gaps", state["recovery_frontier"])
        self.assertEqual([row[:2] for row in self.witness.reads], [(self.close, self.minimum)] * 2)
        self.assertEqual(len({row[2] for row in self.witness.reads}), 2)
        candidate = core.Candidate(C, THIRD_TESTED, 22, THIRD_TESTED, "bot", "Bot", "pull_request")
        self.assertTrue(recovery.spent_ordinary(second, 4102, candidate))
        self.assertTrue(
            recovery.spent_ordinary(second, 9100, replace(candidate, head=SECOND_TESTED))
        )
        self.assertTrue(recovery.spent_ordinary(second, 9100, replace(candidate, head="8" * 40)))
        disjoint = replace(candidate, head="8" * 40, source_head="9" * 40, number=23)
        self.assertFalse(recovery.spent_ordinary(second, 9100, disjoint))
        self.witness.closes.clear()
        later = self.visit(8)
        # The authenticated prior real archive conserves all debits, even
        # when current accounting proof can no longer discharge the obligation.
        self.assertEqual(later["reruns"], second["reruns"])
        self.assertEqual(later["recovery_frontier"]["pending"], [self.pending_pair])

    def test_no_leaf_requires_scope_close_and_two_independent_proofs(self) -> None:
        self.publish_proof(status=False)
        stalled = self.visit(6)
        self.assertEqual(stalled["recovery_frontier"]["pending"], [self.pending_pair])
        self.assertIn("statuses", stalled["recovery_frontier"]["fence"])
        self.publish_proof()
        exact = self.visit(7)
        self.assertEqual(exact["recovery_frontier"]["pending"], [])
        self.assertEqual(exact["reruns"], self.anchor["reruns"])
        self.assertFalse(exact["recovery_frontier"]["cutover_terminal"])
        self.assertEqual(exact["recovery_frontier"]["predecessor_run_id"], 2003)

    def test_contradiction_or_wrong_attempt_never_settles(self) -> None:
        self.publish_proof(self.charge(13, 4101, 21, OLD_TESTED))
        wrong = replace(self.close, scope=replace(self.close.scope, attempt=2))
        self.assertEqual(
            self.visit(6, closes=(wrong,))["recovery_frontier"]["pending"], [self.pending_pair]
        )
        proof = self.witness.closes[self.close.scope]
        self.witness.closes[self.close.scope] = replace(proof, complete_senders=False)
        stalled = self.visit(7)
        self.assertEqual(stalled["recovery_frontier"]["pending"], [self.pending_pair])
        self.assertEqual(stalled["reruns"], self.anchor["reruns"])
        self.witness.closes[self.close.scope] = replace(
            proof, checkpoint=replace(self.minimum, digest="f" * 64)
        )
        contradicted = self.visit(8)
        self.assertEqual(contradicted["recovery_frontier"]["pending"], [self.pending_pair])
        self.assertEqual(contradicted["reruns"], self.anchor["reruns"])

    def test_status_ambiguity_retains_positive_spend_but_keeps_actor_pending(self) -> None:
        self.publish_proof(self.charge(13, 4101, 21, OLD_TESTED), status=False)
        refused = self.visit(6)
        self.assertEqual(refused["reruns"][OLD_TESTED], 4101)
        self.assertEqual(refused["recovery_frontier"]["pending"], [self.pending_pair])
        self.assertIn("statuses", refused["recovery_frontier"]["fence"])

    def test_malformed_status_echoes_leave_pending_and_conserve_spend(self) -> None:
        self.publish_proof(self.charge(13, 4101, 21, OLD_TESTED))
        self.case.api.add(
            {
                **self.actor,
                "id": 2006,
                "run_number": 6,
                "created_at": (NOW + timedelta(minutes=6)).isoformat(),
                "status": "queued",
                "conclusion": None,
            }
        )
        other_pending = {"run_id": 2006, "run_attempt": 1}

        scope_wildcard = replace(self.close, scope=cast(ledger.RunScope, ANY))
        noninteger_scope = replace(self.close.scope)
        object.__setattr__(noninteger_scope, "repository_id", float(self.close.scope.repository_id))
        bad_entry = replace(self.close.entry)
        object.__setattr__(bad_entry, "digest", ANY)
        entry_wildcard = replace(self.close)
        object.__setattr__(entry_wildcard, "entry", ANY)

        class DigestSubclass(str):
            pass

        cases = (
            ("challenge wildcard", {"challenge": ANY}),
            ("close wildcard", {"close": ANY}),
            ("cutover wildcard", {"cutover": ANY}),
            ("scope wildcard", {"close": scope_wildcard}),
            ("cross-type repository ID", {"close": replace(self.close, scope=noninteger_scope)}),
            ("entry wildcard", {"close": entry_wildcard}),
            ("checkpoint digest wildcard", {"close": replace(self.close, entry=bad_entry)}),
            ("different close", {"close": replace(self.close, entry=checkpoint(21))}),
            ("digest subclass", {"evidence_digest": DigestSubclass("0" * 64)}),
            ("noncanonical digest", {"evidence_digest": "F" * 64}),
        )
        real_read = self.status_witness.verify_quiescence

        def malformed(
            overrides: dict[str, Any], close: ledger.CloseRecord, cutover: str, challenge: str
        ) -> retry_cutover.StatusQuiescence:
            result = real_read(close, cutover, challenge)
            assert result is not None
            return replace(result, **overrides)

        for seq, (label, overrides) in enumerate(cases, start=7):
            with (
                self.subTest(case=label),
                patch.object(
                    self.status_witness,
                    "verify_quiescence",
                    side_effect=partial(malformed, overrides),
                ),
            ):
                state = self.visit(seq)
                self.assertIn("statuses remain unresolved", state["recovery_frontier"]["fence"])
                self.assertEqual(
                    state["recovery_frontier"]["pending"], [self.pending_pair, other_pending]
                )
                self.assertEqual(state["reruns"], {**self.anchor["reruns"], OLD_TESTED: 4101})
                self.assertEqual(
                    state["ordinary_subjects"],
                    {
                        **self.anchor["ordinary_subjects"],
                        recovery.ordinary_subject(21, OLD_TESTED): 4101,
                    },
                )
                self.assertEqual(state["recoveries"], self.anchor["recoveries"])
                self.assertEqual(state["dependency_state"], self.anchor["dependency_state"])

    def test_status_replay_fails_until_independent_fresh_read_succeeds(self) -> None:
        self.publish_proof(self.charge(13, 4101, 21, OLD_TESTED))
        responses: list[retry_cutover.StatusQuiescence] = []
        real_read = self.status_witness.verify_quiescence

        def record(
            close: ledger.CloseRecord, cutover: str, challenge: str
        ) -> retry_cutover.StatusQuiescence:
            result = real_read(close, cutover, challenge)
            assert result is not None
            responses.append(result)
            return result

        with patch.object(self.status_witness, "verify_quiescence", side_effect=record):
            first = self.visit(6)
        self.assertEqual(first["recovery_frontier"]["pending"], [])
        self.status_witness.closed.clear()
        with patch.object(
            self.status_witness, "verify_quiescence", return_value=responses[0]
        ) as stale_read:
            stale = self.visit(7)
        self.assertNotEqual(stale_read.call_args.args[2], responses[0].challenge)
        self.assertIn("statuses remain unresolved", stale["recovery_frontier"]["fence"])
        self.assertEqual(stale["recovery_frontier"]["pending"], [self.pending_pair])
        self.assertEqual(stale["reruns"], first["reruns"])
        self.assertEqual(stale["ordinary_subjects"], first["ordinary_subjects"])
        self.status_witness.closed[self.close] = self.cutover, "0" * 64
        with patch.object(self.status_witness, "verify_quiescence", side_effect=record):
            fresh = self.visit(8)
        self.assertNotEqual(responses[0].challenge, responses[1].challenge)
        self.assertEqual(fresh["recovery_frontier"]["pending"], [])
        self.assertEqual(fresh["reruns"], first["reruns"])

    def test_conflicting_retained_alias_keeps_exact_pending_and_restores_prior_facts(self) -> None:
        self.publish_proof(self.charge(13, 51, 21, OLD_TESTED))
        state = self.visit(6)
        self.assertEqual(state["recovery_frontier"]["pending"], [self.pending_pair])
        self.assertIn("conflicts with a retained spend", state["recovery_frontier"]["fence"])
        self.assertEqual(state["reruns"], self.anchor["reruns"])
        self.assertEqual(state["recoveries"], self.anchor["recoveries"])

    def test_merge_failure_retains_newly_discovered_cancelled_predecessor(self) -> None:
        self.publish_proof()
        prior_close = self.close
        prior_state = self.case.previous
        assert prior_state is not None
        self.assertEqual(prior_state["recovery_frontier"]["pending"], [self.pending_pair])
        prior_state["recovery_frontier"]["observation_gaps"] = [8999]
        self.case.api.add(self.case.api.runs[2005], prior_state)
        archive = self.case.api.archives[12005]
        inventory = self.case.api.responses["actions/runs/2005/artifacts?per_page=100"]
        inventory["artifacts"][0]["digest"] = "sha256:" + hashlib.sha256(archive).hexdigest()
        new_actor = {
            **self.actor,
            "id": 2006,
            "run_number": 6,
            "created_at": (NOW + timedelta(minutes=6)).isoformat(),
        }
        self.case.api.add(new_actor)
        self.close = ledger.CloseRecord(replace(prior_close.scope, run=2006), checkpoint(21))
        self.members.append(self.close.scope)
        self.publish_proof(self.charge(13, 51, 21, OLD_TESTED))

        state = self.visit(7, closes=(prior_close, self.close))

        frontier = state["recovery_frontier"]
        self.assertIn("conflicts with a retained spend", frontier["fence"])
        self.assertEqual(
            frontier["pending"], [self.pending_pair, {"run_id": 2006, "run_attempt": 1}]
        )
        self.assertIn(8999, frontier["observation_gaps"])
        for field in (
            "reruns",
            "ordinary_subjects",
            "recoveries",
            "dependency_state",
            "scan_cursor",
        ):
            self.assertEqual(state[field], prior_state[field])

    def completed_callback(self, sequence: int, *, now: datetime | None = None) -> dict[str, Any]:
        caller_id = 2000 + sequence
        source_id = 30000 + sequence
        repository = {"id": 891, "full_name": self.case.api.repository}
        caller = self.case.fixture.service_run(caller_id, NOW + timedelta(minutes=sequence))
        caller.update(
            event="workflow_run",
            workflow_id=scenarios.WORKFLOW,
            run_number=sequence,
            head_sha=self.case.target,
            status="in_progress",
            conclusion=None,
            repository=repository,
        )
        self.case.api.add(caller)
        self.case.api.responses[f"actions/runs/{source_id}"] = {
            "id": source_id,
            "run_attempt": 1,
            "event": "pull_request",
            "status": "completed",
            "name": "CI",
            "path": core.workflow_file(self.case.api.repository),
            "repository": repository,
            "head_repository": repository,
            "head_sha": scenarios.H,
            "pull_requests": [{"number": 17}],
        }
        self.case.api.responses[f"actions/runs/{source_id}/artifacts?per_page=100"] = {
            "total_count": 0,
            "artifacts": [],
        }
        self.case.api.responses["pulls/17"] = {
            "number": 17,
            "state": "closed",
            "mergeable": None,
            "base": {"ref": "main", "repo": repository},
            "head": {"sha": scenarios.H, "repo": repository},
            "user": {"login": "renovate[bot]", "type": "Bot"},
        }
        client = core.GitHub(self.case.api.repository, "fixture-token")
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(core, "build_opener", return_value=self.case.api),
        ):
            output = Path(temporary) / core.STATE_FILE
            payload = core.service(
                client,
                event_name="workflow_run",
                event={"action": "completed", "workflow_run": {"id": source_id}},
                implementation=C,
                run_id=caller_id,
                output=output,
                now=now if now is not None else NOW + timedelta(hours=2, seconds=sequence),
            )
            self.assertEqual(json.loads(output.read_bytes()), payload)
        self.assertEqual(payload["no_action_candidates"][0]["source_run_id"], source_id)
        self.case.api.add({**caller, "status": "completed", "conclusion": "success"})
        self.save_frontier(payload)
        self.case.previous = payload
        return payload

    def save_frontier(self, state: dict[str, Any], **fields: object) -> None:
        identifier = state["run_id"]
        state["recovery_frontier"].update(fields)
        self.case.api.add(self.case.api.runs[identifier], state)
        archive = self.case.api.archives[identifier + 10000]
        inventory = self.case.api.responses[f"actions/runs/{identifier}/artifacts?per_page=100"]
        inventory["artifacts"][0]["digest"] = "sha256:" + hashlib.sha256(archive).hexdigest()

    def test_enrolled_b_c_d_reconcile_through_archives_after_proofless_callback(self) -> None:
        self.publish_proof(self.charge(13, 4101, 21, OLD_TESTED))
        b = self.visit(6, callback=True)
        self.assertEqual(b["recovery_frontier"]["pending"], [])
        self.assertEqual([result.writer.run for result in self.results], [2006])

        c = self.visit(7, history_gap=self.anchor["run_id"], with_proof=False, callback=True)
        assert self.restored is not None
        self.assertEqual(self.restored["run_id"], b["run_id"])
        self.assertEqual(c["recovery_frontier"]["pending"], [self.pending_pair])
        self.assertFalse(c["recovery_frontier"]["cutover_terminal"])
        self.assertEqual(c["reruns"], b["reruns"])
        self.assertEqual([result.writer.run for result in self.results], [2006])

        d = self.visit(8, callback=True)
        assert self.restored is not None
        self.assertEqual(self.restored["run_id"], c["run_id"])
        self.assertNotIn("legacy_fence", self.restored["recovery_frontier"])
        self.assertNotIn("legacy_fence", d["recovery_frontier"])
        self.assertNotIn("observation_gaps", d["recovery_frontier"])
        self.assertFalse(d["recovery_frontier"]["cutover_terminal"])
        self.assertEqual(d["recovery_frontier"]["pending"], [])
        self.assertEqual(d["reruns"], b["reruns"])
        self.assertEqual(d["ordinary_subjects"], b["ordinary_subjects"])
        self.assertEqual([result.writer.run for result in self.results], [2006, 2008])
        result = self.results[-1]
        self.assertEqual(result.writer.attempt, 1)
        self.assertEqual(result.writer.implementation, C)
        self.assertEqual(result.checkpoint.run, self.anchor["run_id"])
        self.assertEqual(result.checkpoint.attempt, 1)
        self.assertEqual(result.checkpoint_run_number, 3)
        self.assertEqual(result.interval.since, NOW + timedelta(minutes=3))
        self.assertEqual(result.interval.through, NOW + timedelta(minutes=8))
        self.assertEqual(
            (result.cutover, result.generation, result.lineage), (self.cutover, GENERATION, LINEAGE)
        )
        self.assertNotIn("accounting_result", d["recovery_frontier"])

    def test_other_images_and_later_closes_cannot_attest_a_successful_writers_debit(self) -> None:
        self.assert_intersecting_later_close(generation=GENERATION)

    def test_mixed_generation_close_does_not_settle_either_writer(self) -> None:
        self.assert_intersecting_later_close(generation="3" * 64)

    def test_disjoint_close_cannot_explain_an_unproved_inherited_alias(self) -> None:
        self.assert_intersecting_later_close(generation=GENERATION, disjoint=True)

    def assert_intersecting_later_close(self, *, generation: str, disjoint: bool = False) -> None:
        self.minimum = checkpoint(50)
        self.publish_proof()
        earlier_image = self.visit(6, callback=True)
        subject = recovery.ordinary_subject(21, OLD_TESTED)
        earlier_image["reruns"][OLD_TESTED] = 4101
        earlier_image["ordinary_subjects"][subject] = 4101
        self.save_frontier(earlier_image)

        writer = self.visit(7, callback=True)
        self.assertEqual(writer["reruns"][OLD_TESTED], 4101)
        pair = {"run_id": 2007, "run_attempt": 1}
        self.save_frontier(writer, pending=[pair])
        scope = replace(self.members[0], run=2007)
        self.members.append(scope)
        empty = ledger.CloseRecord(scope, checkpoint(30))
        self.witness.closes[scope] = CloseSnapshot(empty, self.minimum, ())
        self.status_witness.closed[empty] = self.cutover, "0" * 64
        self.results.clear()

        # The earlier observer image had a valid archive, but cannot attest
        # this debit. The verified empty close does not reconcile the mirror.
        following = self.visit(8, closes=(self.close, empty), callback=True)
        self.assertEqual(following["recovery_frontier"]["pending"], [pair])
        self.assertIn(
            "successful observer spend disagrees", following["recovery_frontier"]["fence"]
        )
        self.assertEqual(self.results, [])

        later_pair = {"run_id": 2008, "run_attempt": 1}
        later_scope = replace(scope, run=2008)
        self.members.append(later_scope)
        overlapping = ledger.CloseRecord(later_scope, checkpoint(40))
        debit_original, debit_pr, debit_head = (
            (4102, 22, "2" * 40) if disjoint else (4101, 21, OLD_TESTED)
        )
        debit_subject = recovery.ordinary_subject(debit_pr, debit_head)
        admitted_at = core.utc(self.case.api.runs[later_scope.run]["created_at"])
        debit = self.charge(
            35,
            debit_original,
            debit_pr,
            debit_head,
            writer=ledger.Writer(later_scope, 8002),
            generation=generation,
            admitted_at=admitted_at,
        )
        self.assertLess(admitted_at, debit.request.deadline)
        self.assertLess(empty.entry.sequence, debit.entry.sequence)
        self.assertLess(debit.entry.sequence, overlapping.entry.sequence)
        self.assertEqual(debit.request.writer.scope, overlapping.scope)
        self.assertEqual(
            following["recovery_frontier"]["accounting_observer"]["generation"], GENERATION
        )
        following["reruns"][debit_head] = debit_original
        following["ordinary_subjects"][debit_subject] = debit_original
        self.save_frontier(following, pending=[pair, later_pair])
        self.witness.closes[later_scope] = CloseSnapshot(overlapping, self.minimum, (debit,))
        self.status_witness.closed[overlapping] = self.cutover, "0" * 64
        expected_pending = [pair, later_pair] if disjoint or generation != GENERATION else [pair]

        # A same-generation debit can explain the later writer's own mirror.
        # It never settles the older empty scope. An additional unproved alias
        # or a mismatched charge generation keeps the later writer pending too.
        for sequence, order in (
            (9, (self.close, empty, overlapping)),
            (10, (overlapping, empty, self.close)),
        ):
            reads = len(self.witness.reads)
            observed = self.visit(sequence, closes=order, callback=True)
            self.assertEqual(
                [close.scope.run for close, _, _ in self.witness.reads[reads:]], [2004, 2007, 2008]
            )
            self.assertEqual(observed["recovery_frontier"]["pending"], expected_pending)
            self.assertEqual(
                observed["reruns"],
                {**self.anchor["reruns"], OLD_TESTED: 4101, debit_head: debit_original},
            )
            self.assertEqual(
                observed["ordinary_subjects"],
                {**self.anchor["ordinary_subjects"], subject: 4101, debit_subject: debit_original},
            )
            self.assertTrue(observed["recovery_frontier"]["observation_only"])
            self.assertFalse(observed["recovery_frontier"]["authority"])
            self.assertEqual(observed["recoveries"], self.anchor["recoveries"])
            self.assertEqual(observed["dependency_state"], self.anchor["dependency_state"])
            self.assertEqual(self.results, [])

    def test_real_archived_legacy_denial_survives_enrolled_cancellation_reproof(self) -> None:
        self.publish_proof()
        b = self.visit(6, callback=True)
        reason = "independent inherited legacy denial"
        self.save_frontier(b, legacy_fence=reason)
        self.results.clear()
        c = self.visit(7, history_gap=self.anchor["run_id"], with_proof=False, callback=True)
        self.assertTrue(c["recovery_frontier"]["cutover_terminal"])
        self.assertEqual(c["recovery_frontier"]["legacy_fence"], reason)
        d = self.visit(8, callback=True)
        self.assertTrue(d["recovery_frontier"]["cutover_terminal"])
        self.assertEqual(d["recovery_frontier"]["legacy_fence"], reason)
        self.assertEqual(d["recovery_frontier"]["pending"], [])
        self.assertEqual(self.results, [])

    def test_archive_pending_union_overflow_remains_serializable_and_sticky(self) -> None:
        prior = self.case.previous
        assert prior is not None
        unresolved = [{"run_id": run, "run_attempt": 1} for run in range(4000, 4100)]
        self.save_frontier(prior, pending=unresolved)
        self.publish_proof(self.charge(13, 4101, 21, OLD_TESTED))

        first = self.visit(6, with_proof=False)
        frontier = first["recovery_frontier"]
        self.assertEqual(frontier["pending"], [self.pending_pair, *unresolved[:-1]])
        self.assertIn(4099, frontier["observation_gaps"])
        self.assertTrue(frontier["observation_gap_overflow"])
        self.assertTrue(frontier["cutover_terminal"])
        self.assertEqual(frontier["pending_overflow"]["count"], 101)
        self.assertEqual(first["reruns"], self.anchor["reruns"])
        self.assertEqual(first["recoveries"], self.anchor["recoveries"])

        later = self.visit(7)
        assert self.restored is not None
        self.assertEqual(self.restored["run_id"], first["run_id"])
        saved = later["recovery_frontier"]
        self.assertEqual(saved["pending_overflow"], frontier["pending_overflow"])
        self.assertTrue(saved["cutover_terminal"])
        self.assertTrue(saved["observation_gap_overflow"])
        self.assertIn(4099, saved["observation_gaps"])
        self.assertEqual(later["reruns"], {**self.anchor["reruns"], OLD_TESTED: 4101})
        self.assertEqual(later["recoveries"], self.anchor["recoveries"])
        self.assertEqual(self.results, [])

    def test_stale_generation_cannot_supply_a_close_for_a_valid_enrollment(self) -> None:
        self.publish_proof(self.charge(13, 4101, 21, OLD_TESTED))
        stale = self.visit(6, generation="9" * 64)
        self.assertEqual(stale["recovery_frontier"]["pending"], [self.pending_pair])
        self.assertFalse(stale["recovery_frontier"]["cutover_terminal"])
        self.assertEqual(stale["reruns"], self.anchor["reruns"])
        self.assertEqual(self.witness.reads, [])
        self.assertEqual(self.results, [])
        fresh = self.visit(7)
        self.assertEqual(fresh["recovery_frontier"]["pending"], [])
        self.assertEqual(fresh["reruns"], {**self.anchor["reruns"], OLD_TESTED: 4101})

    def test_existing_terminal_fence_cannot_be_forgiven_by_a_new_close(self) -> None:
        terminal = self.case.visit(6)
        self.assertTrue(terminal["recovery_frontier"]["cutover_terminal"])
        self.publish_proof()
        observed = self.visit(7)
        self.assertTrue(observed["recovery_frontier"]["cutover_terminal"])
        self.assertEqual(
            observed["recovery_frontier"]["fence"], terminal["recovery_frontier"]["fence"]
        )

    def test_same_numeric_slot_cannot_supply_a_substituted_registration(self) -> None:
        self.publish_proof()
        wrong = replace(self.close, scope=replace(self.close.scope, workflow_id=711))
        self.witness.closes[wrong.scope] = CloseSnapshot(wrong, self.minimum, ())
        for seq, closes in ((6, (wrong,)), (7, (wrong, self.close))):
            state = self.visit(seq, closes=closes)
            self.assertEqual(state["recovery_frontier"]["pending"], [self.pending_pair])
            self.assertIn("run slot changed", state["recovery_frontier"]["fence"])
        self.assertEqual(self.witness.reads, [])

    def test_stale_witness_response_cannot_clear_the_later_obligation(self) -> None:
        self.publish_proof()
        self.assertEqual(self.visit(6)["recovery_frontier"]["pending"], [])
        self.witness.replay = ledger.VerifiedClosed(
            self.close, self.minimum, (), True, self.witness.reads[0][2]
        )
        replay = self.visit(7)
        self.assertEqual(replay["recovery_frontier"]["pending"], [self.pending_pair])
        self.assertNotEqual(self.witness.reads[0][2], self.witness.reads[1][2])

    def test_ack_and_multiple_senders_are_not_durable_spend_proof(self) -> None:
        charge = self.charge(13, 4101, 21, OLD_TESTED)
        ack = ledger.ClaimAck(charge.request, charge.entry)
        proof = CloseSnapshot(self.close, self.minimum, (cast(ledger.ChargeRecord, ack),))
        self.witness.closes[self.close.scope] = proof
        refused = self.visit(6)
        self.assertEqual(refused["recovery_frontier"]["pending"], [self.pending_pair])
        self.assertEqual(refused["reruns"], self.anchor["reruns"])
        followup = self.charge(15, 4102, 22, THIRD_TESTED)
        for seq, request in (
            (7, replace(followup.request, writer=ledger.Writer(self.close.scope, 8002))),
            (8, replace(followup.request, invocation="c" * 64)),
        ):
            self.publish_proof(charge, replace(followup, request=request))
            refused = self.visit(seq)
            self.assertEqual(refused["recovery_frontier"]["pending"], [self.pending_pair])
            self.assertEqual(refused["reruns"], self.anchor["reruns"])

    def test_exact_accounting_does_not_close_a_separate_observation_gap(self) -> None:
        self.publish_proof()
        frontier = self.visit(6, history_gap=self.actor["id"])["recovery_frontier"]
        self.assertEqual(frontier["pending"], [])
        self.assertEqual(frontier["observation_gaps"], [self.actor["id"]])
        self.assertIn("observation history", frontier["fence"])

    def test_default_caller_still_fences_a_cancelled_predecessor(self) -> None:
        self.publish_proof()
        state = self.case.visit(6)
        self.assertTrue(state["recovery_frontier"]["cutover_terminal"])
        self.assertFalse(state["recovery_frontier"]["authority"])
        self.assertEqual(self.witness.reads, [])
        self.assertEqual(self.case.api.posts, [])


if __name__ == "__main__":
    unittest.main()
