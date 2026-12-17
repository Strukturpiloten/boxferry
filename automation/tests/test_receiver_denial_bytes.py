"""Public receiver checkpoints at the persisted UTF-8 and denial-group boundaries."""

from __future__ import annotations

import hashlib
import io
import json
import sys
import unittest
import zipfile
from collections.abc import Generator
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import test_first_subject_settlement as first
import test_scoped_predecessor_accounting as predecessor

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_cutover


def compact(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode() + b"\n"


def reservations(
    start: int, count: int, sample: dict[str, Any], instant: str
) -> dict[str, dict[str, Any]]:
    return {
        f"{i:064x}": {
            **sample,
            "kind": "retained-original",
            "phase": "attempted",
            "original_run_id": 28500000000 + i,
            "pull_request": 800 + i,
            "original_identity_sha256": f"{i + 20000:064x}",
            "prepared_at": instant,
        }
        for i in range(start, start + count)
    }


class ReceiverDenialBytesTests(unittest.TestCase):
    @contextmanager
    def exact_archives(self) -> Generator[dict[int, bytes]]:
        """Feed the actual written bytes back through the normal ZIP reader."""
        emitted: dict[int, bytes] = {}
        original_service = core.service
        original_save = predecessor.ScopedPredecessorTests.save_frontier

        def service(
            api: core.GitHub,
            *,
            event_name: str,
            event: dict[str, Any],
            implementation: str,
            run_id: int,
            output: Path,
            now: datetime | None = None,
        ) -> dict[str, Any]:
            payload = original_service(
                api,
                event_name=event_name,
                event=event,
                implementation=implementation,
                run_id=run_id,
                output=output,
                now=now,
            )
            emitted[payload["run_id"]] = output.read_bytes()
            return payload

        def save(
            caller: predecessor.ScopedPredecessorTests, state: dict[str, Any], **fields: object
        ) -> None:
            original_save(caller, state, **fields)
            identifier = state["run_id"]
            content = emitted.get(identifier)
            if content is None or json.loads(content) != state:
                content = compact(state)
            self.assertLessEqual(len(content), core.MAX_STATE_BYTES)
            archive = io.BytesIO()
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zipped:
                zipped.writestr(core.STATE_FILE, content)
            raw = archive.getvalue()
            caller.case.api.archives[identifier + 10000] = raw
            inventory = caller.case.api.responses[
                f"actions/runs/{identifier}/artifacts?per_page=100"
            ]
            inventory["artifacts"][0].update(
                digest="sha256:" + hashlib.sha256(raw).hexdigest(),
                size_in_bytes=len(raw),
            )

        with (
            patch.object(core, "service", side_effect=service),
            patch.object(predecessor.ScopedPredecessorTests, "save_frontier", save),
        ):
            yield emitted

    def test_public_roundtrip_over_byte_below_counts_with_and_without_conflict(self) -> None:
        for conflict in (False, True):
            with self.subTest(conflict=conflict), self.exact_archives() as emitted:
                self.check_large_archives(conflict, emitted)

    def check_large_archives(self, conflict: bool, emitted: dict[int, bytes]) -> None:
        alias, x, y, z = "b" * 64, "3" * 40, "5" * 40, "6" * 40
        prior_run, other_run = 150, 151
        earlier: dict[str, Any] = {}
        original_budgets = first.denial_budgets

        def budgets(_case: str, prior: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
            incoming, _ = original_budgets("conflict-forward", prior)
            sample = prior["recoveries"].pop("c" * 64)
            prior["recoveries"] = reservations(1, 2000, sample, prior["observed_at"])
            incoming["recoveries"] = reservations(3000, 2000, sample, prior["observed_at"])
            prior["reruns"].update({x: prior_run, y: other_run})
            incoming["reruns"] = {y if conflict else x: prior_run, z: other_run}
            incoming["ordinary_subjects"] = {alias: prior_run}
            first_seen = incoming["dependency_state"]["first_seen"]
            first_seen.clear()
            first_seen.update({f"{i:064x}": first.fixture.NOW.isoformat() for i in range(1, 4089)})
            later = {**prior, **incoming}
            prior_size, incoming_size = len(compact(prior)), len(compact(later))
            self.assertLessEqual(prior_size, core.MAX_STATE_BYTES)
            self.assertLessEqual(incoming_size, core.MAX_STATE_BYTES)
            # Normalize only the prospective conflict to measure the compatible union.
            compatible = {**incoming, "reruns": {x: prior_run, z: other_run}}
            union = recovery.merge_budgets(prior, [compatible])
            for field in ("recoveries", "reruns", "ordinary_subjects"):
                self.assertLess(len(union[field]), 4096)
            self.assertLess(len(union["dependency_state"]["first_seen"]), 4096)
            union_size = len(compact(union))
            self.assertGreater(union_size, core.MAX_STATE_BYTES)
            sys.stdout.write(
                f"receiver fixture conflict={conflict} prior_bytes={prior_size} "
                f"incoming_bytes={incoming_size} compatible_union_bytes={union_size}\n"
            )
            earlier.update(prior)
            return incoming, {}

        scenario = first.FirstSubjectSettlementTests()
        self.addCleanup(scenario.doCleanups)
        with patch.object(first, "denial_budgets", side_effect=budgets):
            scenario.exercise(charge=False, budget_case="bytes")
        for run in (2005, 2006):
            raw = emitted[run]
            self.assertLessEqual(len(raw), core.MAX_STATE_BYTES)
            state = json.loads(raw)
            self.assertEqual(state["ordinary_subjects"].get(alias), None if conflict else prior_run)
            if conflict:
                self.assertNotIn(alias, state["ordinary_subjects"])
            self.assertEqual(state["reruns"][x], prior_run)
            self.assertEqual(state["reruns"][y], other_run)
            self.assertEqual(state["reruns"][z], other_run)
            self.assertTrue(
                all(
                    state["recoveries"].get(key) == value
                    for key, value in earlier["recoveries"].items()
                )
            )
            self.assertGreater(len(state["recoveries"]), len(earlier["recoveries"]))
            self.assertIn(f"{4088:064x}", state["dependency_state"]["first_seen"])
            self.assertTrue(state["no_action_candidates"])
            self.assertFalse(state["recovery_frontier"]["authority"])
            sys.stdout.write(
                f"receiver checkpoint conflict={conflict} run={run} emitted_bytes={len(raw)} "
                f"alias_run={state['ordinary_subjects'].get(alias)}\n"
            )

    def test_overfull_public_restore_keeps_positive_pending_despite_verified_spend(self) -> None:
        scenario = predecessor.ScopedPredecessorTests()
        scenario.setUp()
        self.addCleanup(scenario.doCleanups)
        sample = next(iter(scenario.anchor["recoveries"].values()))
        before = scenario.case.previous
        assert before is not None
        with self.exact_archives() as emitted:
            scenario.anchor["recoveries"].update(
                reservations(1, 2000, sample, scenario.anchor["observed_at"])
            )
            scenario.save_frontier(scenario.anchor)
            before["recoveries"].update(reservations(3000, 2000, sample, before["observed_at"]))
            before["dependency_state"]["first_seen"].update(
                {f"{i:064x}": predecessor.NOW.isoformat() for i in range(1, 4089)}
            )
            scenario.save_frontier(before)
            request = scenario.charge(13, 4101, 21, predecessor.OLD_TESTED)
            scenario.publish_proof(request)
            for run in (6, 7):
                state = scenario.visit(run, callback=True)
                encoded = emitted[state["run_id"]]
                self.assertEqual(json.loads(encoded), state)
                self.assertLessEqual(len(encoded), core.MAX_STATE_BYTES)
                frontier = state["recovery_frontier"]
                self.assertTrue(frontier["cutover_terminal"])
                self.assertTrue(frontier["observation_gap_overflow"])
                self.assertIn(scenario.pending_pair, frontier["pending"])
                self.assertFalse(frontier["authority"])
                self.assertTrue(
                    all(state["recoveries"].get(k) == v for k, v in before["recoveries"].items())
                )
            self.assertTrue(scenario.witness.reads)
            self.assertEqual(scenario.case.api.posts, [])

    def test_exact_envelope_boundary_keeps_pending_if_all_spend_aliases_cannot_fit(self) -> None:
        scenario = predecessor.ScopedPredecessorTests()
        scenario.setUp()
        self.addCleanup(scenario.doCleanups)
        original = scenario.case.previous
        assert original is not None
        frontier = {
            **original["recovery_frontier"],
            "accounting_observer": {
                "generation": predecessor.GENERATION,
                "lineage": predecessor.LINEAGE,
            },
            "pending": [],
        }
        previous = retry_cutover._DenialState(original)
        previous.retired = frozenset(
            {(scenario.pending_pair["run_id"], scenario.pending_pair["run_attempt"])}
        )
        heads = {f"{i:040x}": 72 for i in range(1, 62)}
        subjects = {f"{i:064x}": 72 for i in range(1, 21)}
        state = {
            **original,
            "recovery_frontier": frontier,
            "reruns": {**original["reruns"], **heads},
            "ordinary_subjects": {**original.get("ordinary_subjects", {}), **subjects},
            "reports": {"x": {"diagnostic": "é and 🛶"}},
            "infrastructure_errors": ["later"],
        }
        size = len(compact(state))
        for limit in (size, size - 1):
            with self.subTest(limit=limit), patch.object(core, "MAX_STATE_BYTES", limit):
                emitted, raw = retry_cutover.encode_receiver_output(state, previous)
                self.assertEqual(raw, compact(emitted))
                self.assertLessEqual(len(raw), limit)
                self.assertEqual(emitted["reports"], state["reports"])
                recovery.validate_state(
                    json.loads(raw),
                    repository=emitted["repository"],
                    run_id=emitted["run_id"],
                    implementation=emitted["implementation_revision"],
                    now=predecessor.NOW + timedelta(hours=4),
                )
                if limit == size:
                    self.assertEqual(emitted, state)
                else:
                    self.assertEqual(emitted["reruns"], original["reruns"])
                    self.assertEqual(
                        emitted["ordinary_subjects"], original.get("ordinary_subjects", {})
                    )
                    self.assertIn(scenario.pending_pair, emitted["recovery_frontier"]["pending"])
                    self.assertTrue(emitted["recovery_frontier"]["observation_gap_overflow"])
