"""Enrolled service checkpoint roundtrips for report size and restore chronology."""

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

import test_scoped_predecessor_accounting as predecessor

from boxferry_ci import admission_job, fresh_binding, operational, recovery, retry_cutover
from boxferry_ci import eligibility as core
from boxferry_ci.retry_cutover import RECEIVER_DETAIL_DEFERRED

CATALOGUE = "fixtures/conformance/forgejo-application/images.tsv"
RUNNER = ".github/workflows/ci.yml"


def compact(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode() + b"\n"


class ReceiverEnvelopeTests(unittest.TestCase):
    def scenario(self) -> predecessor.ScopedPredecessorTests:
        scenario = predecessor.ScopedPredecessorTests()
        scenario.setUp()
        self.addCleanup(scenario.doCleanups)
        return scenario

    @contextmanager
    def exact_service_files(
        self,
        scenario: predecessor.ScopedPredecessorTests,
    ) -> Generator[tuple[dict[int, bytes], list[Path]]]:
        emitted: dict[int, bytes] = {}
        outputs: list[Path] = []
        real_service = core.service
        real_add = scenario.case.api.add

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
            outputs.append(output)
            payload = real_service(
                api,
                event_name=event_name,
                event=event,
                implementation=implementation,
                run_id=run_id,
                output=output,
                now=now,
            )
            emitted[run_id] = output.read_bytes()
            self.assertEqual(json.loads(emitted[run_id]), payload)
            self.assertLessEqual(len(emitted[run_id]), core.MAX_STATE_BYTES)
            return payload

        def save(run: dict[str, Any], state: dict[str, Any] | None = None) -> None:
            real_add(run, state)
            identifier = run["id"]
            if state is None or identifier not in emitted:
                return
            raw = emitted[identifier]
            self.assertEqual(json.loads(raw), state)
            archive = io.BytesIO()
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zipped:
                zipped.writestr(core.STATE_FILE, raw)
            encoded = archive.getvalue()
            scenario.case.api.archives[identifier + 10000] = encoded
            inventory = scenario.case.api.responses[
                f"actions/runs/{identifier}/artifacts?per_page=100"
            ]["artifacts"][0]
            inventory.update(
                digest="sha256:" + hashlib.sha256(encoded).hexdigest(),
                size_in_bytes=len(encoded),
            )

        with (
            patch.object(core, "service", side_effect=service),
            patch.object(
                scenario.case.api,
                "add",
                side_effect=save,
            ),
        ):
            yield emitted, outputs

    def test_scheduled_owned_catalogues_save_before_status_and_defer_overfull_report(self) -> None:
        scenario = self.scenario()
        scenario.publish_proof()
        api = scenario.case.api
        real_context = retry_cutover.context

        def enrolled(
            client: core.GitHub,
            current: dict[str, Any],
            previous: dict[str, Any] | None,
            implementation: str,
            branch: str,
            now: datetime,
            floor: datetime,
            cutover: retry_cutover.Cutover,
            *,
            observations: core.ObservationHistory | None = None,
        ) -> recovery.ServiceContext:
            from dataclasses import replace

            writer = replace(
                scenario.members[0],
                caller_sha=current["head_sha"],
                run=current["id"],
                attempt=current["run_attempt"],
            )
            return real_context(
                client,
                current,
                previous,
                implementation,
                branch,
                now,
                floor,
                cutover,
                observations=observations,
                accounting_enrollment=retry_cutover.AccountingEnrollment(
                    scenario.cutover,
                    predecessor.GENERATION,
                    predecessor.LINEAGE,
                    (*scenario.members, writer),
                ),
                accounting_proof=retry_cutover.PredecessorAccounting(
                    scenario.minimum,
                    (scenario.close,),
                    scenario.witness,
                    scenario.status_witness,
                    predecessor.GENERATION,
                ),
            )

        a, b = "8" * 40, "9" * 40
        candidates = [
            core.Candidate(
                predecessor.scenarios.B, head, number, head, "renovate[bot]", "Bot", "pull_request"
            )
            for number, head in ((17, a), (18, b))
        ]
        lookup = {item.number: item for item in candidates}
        host = ".".join(("a" * 49, "b" * 49, "c" * 49, "d" * 49, "example"))
        catalogue = "".join(
            f"slot-{i}\t{host}/tool-{i}:1@sha256:{i:064x}\n" for i in range(1, 3501)
        )
        self.assertLess(len(catalogue.encode()), core.MAX_FILE_BYTES)
        real_evaluate = core.evaluate
        sizes: dict[str, int] = {}
        first_seen: set[str] = set()

        def snapshot(
            _client: core.GitHub,
            revision: str,
            target: Path,
            _paths: list[str],
            _cache: operational.SnapshotCache,
        ) -> None:
            if revision not in (a, b):
                return
            path = target / CATALOGUE
            path.parent.mkdir(parents=True)
            path.write_text(catalogue, encoding="utf-8")
            if revision == b:
                workflow = target / RUNNER
                workflow.parent.mkdir(parents=True)
                workflow.write_text(
                    "jobs:\n  fixture:\n    runs-on: ubuntu-26.04\n", encoding="utf-8"
                )

        def evaluate(
            client: core.GitHub, candidate: core.Candidate, state: dict[str, Any], now: datetime
        ) -> dict[str, Any]:
            report = real_evaluate(client, candidate, state, now)
            self.assertEqual(len(report["operational_coverage_gaps"]), 3500)
            first_seen.update(report["state"]["first_seen"].keys() - state["first_seen"].keys())
            sizes[candidate.head] = len(compact({k: v for k, v in report.items() if k != "state"}))
            return report

        real_post = api.post
        with (
            self.exact_service_files(scenario) as (emitted, outputs),
            patch.object(retry_cutover, "context", side_effect=enrolled),
        ):

            def post(suffix: str, body: dict[str, Any]) -> object:
                self.assertEqual(suffix, f"statuses/{a}")
                self.assertTrue(outputs[-1].is_file())
                saved = json.loads(outputs[-1].read_bytes())
                self.assertIn(a, saved["reports"])
                self.assertNotIn(b, saved["reports"])
                self.assertLessEqual(outputs[-1].stat().st_size, core.MAX_STATE_BYTES)
                return real_post(suffix, body)

            with (
                patch.object(api, "post", side_effect=post) as status,
                patch.object(core, "scheduled_queue_heads", return_value=[]),
                patch.object(
                    core,
                    "scheduled_pr_page",
                    return_value=(
                        [
                            ("one", {"number": 17, "head": {"sha": a}}),
                            ("two", {"number": 18, "head": {"sha": b}}),
                        ],
                        False,
                    ),
                ),
                patch.object(core, "pr_candidate", side_effect=lambda _api, number: lookup[number]),
                patch.object(fresh_binding, "scheduled", return_value=None),
                patch.object(recovery, "probe_retained", return_value=None),
                patch.object(
                    core,
                    "changed_paths",
                    side_effect=lambda _api, candidate: (
                        [CATALOGUE, RUNNER] if candidate.head == b else [CATALOGUE]
                    ),
                ),
                patch.object(core, "snapshot", side_effect=snapshot),
                patch.object(
                    core, "registry_fetch", side_effect=AssertionError("uncovered registry call")
                ),
                patch.object(core, "evaluate", side_effect=evaluate),
                patch.object(admission_job, "enrolled_receipt_base", return_value=False),
                patch.object(core, "ordinary_receipt_context", return_value=None),
                patch.object(core, "verified_candidate_receipt", return_value=None),
            ):
                state = scenario.case.visit(6)
            self.assertEqual(status.call_count, 1)
            self.assertEqual(set(sizes), {a, b})
            self.assertLess(sizes[a], core.MAX_STATE_BYTES)
            self.assertLess(sizes[b], core.MAX_STATE_BYTES)
            self.assertGreater(sum(sizes.values()), core.MAX_STATE_BYTES)
            self.assertTrue(first_seen)
            self.assertEqual(set(state["reports"]), {a})
            self.assertTrue(first_seen <= state["dependency_state"]["first_seen"].keys())
            self.assertIn(RECEIVER_DETAIL_DEFERRED, state["infrastructure_errors"])
            restored = scenario.case.visit(7)
            self.assertTrue(first_seen <= restored["dependency_state"]["first_seen"].keys())
            self.assertFalse(restored["recovery_frontier"]["authority"])
            self.assertNotIn(b, restored["reports"])
            sys.stdout.write(
                f"enrolled report sizes={sizes} persisted={len(emitted[2006])} "
                f"restored={len(emitted[2007])} new_first_seen={len(first_seen)}\n"
            )

    def test_later_denials_under_older_run_provenance_roundtrip_unmodified(self) -> None:
        scenario = self.scenario()
        scenario.publish_proof()
        api = scenario.case.api
        older = scenario.anchor
        newer = scenario.case.previous
        assert newer is not None
        self.assertLess(older["run_id"], newer["run_id"])
        observed = core.utc(newer["observed_at"]) + timedelta(milliseconds=200)
        older["observed_at"] = observed.isoformat()
        age_key, reservation = "b" * 64, "c" * 64
        older["dependency_state"]["first_seen"][age_key] = observed.isoformat()
        older["recoveries"][reservation] = {
            **next(iter(older["recoveries"].values())),
            "original_run_id": 99081,
            "phase": "attempted",
            "prepared_at": observed.isoformat(),
        }
        api.runs[older["run_id"]]["updated_at"] = observed.isoformat()
        scenario.save_frontier(older)
        held_archive = api.archives[older["run_id"] + 10000]
        newest_archive = api.archives[newer["run_id"] + 10000]
        real_validate = retry_cutover._validate_denial_union
        validated: list[tuple[int, str]] = []

        def observe(state: dict[str, Any], now: datetime) -> None:
            if age_key in state["dependency_state"]["first_seen"]:
                validated.append((state["run_id"], state["observed_at"]))
            real_validate(state, now)

        with (
            self.exact_service_files(scenario) as (emitted, _),
            patch.object(retry_cutover, "_validate_denial_union", side_effect=observe),
        ):
            for run in (6, 7):
                state = scenario.visit(run, callback=True)
                self.assertEqual(
                    state["dependency_state"]["first_seen"][age_key], observed.isoformat()
                )
                self.assertEqual(state["recoveries"][reservation], older["recoveries"][reservation])
                self.assertGreater(core.utc(state["observed_at"]), observed)
                self.assertFalse(state["recovery_frontier"].get("observation_gap_overflow", False))
                self.assertFalse(state["recovery_frontier"]["authority"])
                self.assertEqual(json.loads(emitted[state["run_id"]]), state)
        self.assertIn((newer["run_id"], newer["observed_at"]), validated)
        self.assertEqual(api.archives[older["run_id"] + 10000], held_archive)
        self.assertEqual(api.archives[newer["run_id"] + 10000], newest_archive)
        self.assertEqual(api.posts, [])

    def test_denial_union_validation_failure_persists_loss_fence(self) -> None:
        scenario = self.scenario()
        scenario.publish_proof()
        original_merge = retry_cutover._merge_archive_budgets
        injected = False

        def invalid(
            basis: dict[str, Any],
            archives: list[dict[str, Any]],
            *,
            fit_output: bool = False,
        ) -> tuple[retry_cutover._DenialState, set[str]]:
            nonlocal injected
            combined, issues = original_merge(basis, archives, fit_output=fit_output)
            if not injected:
                injected = True
                combined["dependency_state"]["first_seen"]["a" * 64] = (
                    predecessor.NOW + timedelta(days=1)
                ).isoformat()
            return combined, issues

        with self.exact_service_files(scenario) as (emitted, _):
            with patch.object(retry_cutover, "_merge_archive_budgets", side_effect=invalid):
                first = scenario.visit(6, callback=True)
            restored = scenario.visit(7, callback=True)
        self.assertTrue(injected)
        for state in (first, restored):
            frontier = state["recovery_frontier"]
            self.assertTrue(frontier["cutover_terminal"])
            self.assertTrue(frontier["observation_gap_overflow"])
            self.assertTrue(frontier["observation_gaps"])
            self.assertIn(scenario.pending_pair, frontier["pending"])
            self.assertNotIn("a" * 64, state["dependency_state"]["first_seen"])
            self.assertEqual(json.loads(emitted[state["run_id"]]), state)
        self.assertEqual(scenario.case.api.posts, [])

    def test_final_backstop_preserves_pending_and_facts_over_late_optional_bytes(self) -> None:
        scenario = self.scenario()
        prior = scenario.case.previous
        assert prior is not None
        observed = core.utc(prior["observed_at"])
        key = "a" * 64
        payload = {
            **prior,
            "recovery_frontier": {
                **prior["recovery_frontier"],
                "accounting_observer": {
                    "generation": predecessor.GENERATION,
                    "lineage": predecessor.LINEAGE,
                },
                "authority": False,
                "observation_only": True,
                "pending": [scenario.pending_pair],
                "cutover_terminal": True,
            },
            "dependency_state": {
                **prior["dependency_state"],
                "first_seen": {
                    **prior["dependency_state"]["first_seen"],
                    key: observed.isoformat(),
                },
            },
            "reports": {
                "oversized": {"diagnostic": "é" * core.MAX_STATE_BYTES},
                "small": {"diagnostic": "whole report"},
            },
            "infrastructure_errors": ["⚠" * core.MAX_STATE_BYTES],
        }
        no_action = {
            "pull_request": 17,
            "source_run_id": 30006,
            "source_head_sha": predecessor.scenarios.H,
            "reason": "The bound pull request is closed.",
            "next_action": "No recheck is requested.",
        }
        payload["no_action_candidates"] = [no_action]
        fitted, raw = retry_cutover.fit_enrolled_output(payload, prior)
        self.assertLessEqual(len(raw), core.MAX_STATE_BYTES)
        self.assertEqual(json.loads(raw), fitted)
        self.assertEqual(fitted["reports"], {"small": payload["reports"]["small"]})
        self.assertEqual(fitted["recoveries"], prior["recoveries"])
        self.assertEqual(fitted["dependency_state"], payload["dependency_state"])
        self.assertEqual(fitted["recovery_frontier"], payload["recovery_frontier"])
        self.assertIn(RECEIVER_DETAIL_DEFERRED, fitted["infrastructure_errors"])
        self.assertEqual(fitted["no_action_candidates"], [no_action])

        # Without reserving the callback row, the full denial map consumes the
        # exact limit. Leave another complete reservation to omit under fence.
        key = "d" * 64
        sample = next(iter(prior["recoveries"].values()))
        pressure = {
            **payload,
            "recoveries": {
                **prior["recoveries"],
                key: {**sample, "original_run_id": 99082, "proof_note": "x" * 2048},
            },
            "reports": {},
            "infrastructure_errors": [RECEIVER_DETAIL_DEFERRED],
        }
        limit = len(compact({**pressure, "no_action_candidates": []}))
        with patch.object(core, "MAX_STATE_BYTES", limit):
            bounded, encoded = retry_cutover.fit_enrolled_output(pressure, prior)
        self.assertLessEqual(len(encoded), limit)
        self.assertEqual(json.loads(encoded), bounded)
        self.assertEqual(bounded["no_action_candidates"], [no_action])
        self.assertEqual(bounded["recoveries"], prior["recoveries"])
        self.assertIn(scenario.pending_pair, bounded["recovery_frontier"]["pending"])
        self.assertTrue(bounded["recovery_frontier"]["observation_gap_overflow"])
        recovery.validate_state(
            json.loads(raw),
            repository=prior["repository"],
            run_id=prior["run_id"],
            implementation=prior["implementation_revision"],
            now=observed,
        )
