"""Offline retained-deferral controls for the enrolled archive and scan."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from typing import Any, Never, TypedDict, Unpack
from unittest.mock import patch

import retained_service_fixture as retained
import test_scoped_dispatch_cutoff as cutoff

from boxferry_ci import admission_job, recovery, retry_cutover, retry_routes
from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger

BUDGET = "scheduled proof deferred at the visit budget"
COMPACT = "retained proof deferred: no admission issued"
LONG = "retained-original proof deferred: independent retry admission did not complete"


def wire(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8") + b"\n"


class _EvaluationOptions(TypedDict, total=False):
    historical: bool
    snapshots: core._HistoricalSnapshots | None


class RetainedAdmissionOutputTests(unittest.TestCase):
    def test_numeric_public_diagnostic_is_byte_neutral(self) -> None:
        self.assertEqual(core._RETAINED_ADMISSION_DIAGNOSTIC, COMPACT)
        for number in (1, 9, 10, 17, 99, 100, 2**31 - 1):
            with self.subTest(number=number):
                old = f"PR {number}: {BUDGET}"
                new = f"PR {number}: {COMPACT}"
                self.assertEqual(len(old.encode("ascii")), len(new.encode("ascii")))
                self.assertEqual(len(wire([old])), len(wire([new])))
        self.assertEqual(len(f"PR 17: {COMPACT}".encode("ascii")), 51)

    def test_non_owner_callback_without_verdict_is_an_incomplete_admission(self) -> None:
        fx = cutoff.ScopedDispatchCutoffTests()
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        _, _, proof = fx.prepare(ledger.Route.ORDINARY)
        calls: list[retry_routes.RouteProof] = []

        def no_verdict(route: retry_routes.RouteProof, meter: retry_routes.RequestMeter) -> None:
            meter.check_deadline()
            calls.append(route)

        def unexpected() -> Never:
            raise AssertionError("admission without a verdict reached an effect callback")

        with (
            patch.object(fx.api, "post", side_effect=AssertionError("unexpected POST")),
            self.assertRaises(recovery.AccountingAdmissionIncomplete) as missing,
        ):
            retry_routes.dispatch(
                fx.api,
                retry_routes.RequiredAccounting(proof.cutover, no_verdict),
                proof,
                unexpected,
                unexpected,
                unexpected,
            )
        self.assertEqual(calls, [proof])
        self.assertEqual(str(missing.exception), "independent retry admission did not complete")

    def test_enrolled_fit_full_turn(self) -> None:
        self.check_enrolled_fit("full-turn")

    def test_enrolled_fit_shared_exact(self) -> None:
        self.check_enrolled_fit("shared-exact")

    def test_enrolled_fit_shared_over(self) -> None:
        self.check_enrolled_fit("shared-over")

    def check_enrolled_fit(self, mode: str) -> None:
        shared = mode != "full-turn"
        over = mode == "shared-over"
        lane = retained.RetainedOwnerFixture(self)
        lane.allocate(present=False)
        pr = lane.boundary.original.pr
        queue = core.Candidate(
            "8" * 40, "7" * 40, pr + 1, "6" * 40, "renovate[bot]", "Bot", "merge_group"
        )
        age = "2" * 64
        compact = f"PR {pr}: {COMPACT}"
        budget = f"PR {pr}: {BUDGET}"
        actual_fit = retry_cutover.fit_enrolled_output
        evaluate = core.evaluate
        enrolled_base = admission_job.enrolled_receipt_base
        still_current = retained.route_fixture.STILL_CURRENT
        report_status = core.report_status
        write_bytes = Path.write_bytes
        prior_statuses: list[tuple[str, int]] = []
        saved: list[bytes] = []
        limits: list[tuple[int, int]] = []
        checked: list[dict[str, Any]] = []

        def assess(
            api: core.GitHub,
            candidate: core.Candidate,
            state: dict[str, Any],
            now: core.datetime,
            **options: Unpack[_EvaluationOptions],
        ) -> dict[str, Any]:
            if candidate != queue or options:
                return evaluate(api, candidate, state, now, **options)
            # Seed the earlier unrelated queue result at the policy boundary.
            # The stock scheduler, fitter, save and status gate all run below.
            return {
                **retained.route_fixture.passing(queue),
                "status": "waiting",
                "state": {**state, "first_seen": {**state["first_seen"], age: now.isoformat()}},
                "fixture_padding": "",
            }

        def enrolled(api: core.GitHub, base: str, reader: str) -> bool:
            return False if base == queue.base else enrolled_base(api, base, reader)

        def current(api: core.GitHub, candidate: core.Candidate, branch: str) -> bool:
            return candidate == queue or still_current(api, candidate, branch)

        def fit(
            payload: dict[str, Any], previous: dict[str, Any] | None
        ) -> tuple[dict[str, Any], bytes]:
            lines = payload["infrastructure_errors"]
            self.assertEqual(lines.count(compact), 1)
            prior = {
                **payload,
                "infrastructure_errors": [budget if line == compact else line for line in lines],
            }
            if shared:
                report = payload["reports"][queue.head]
                self.assertIn(age, payload["dependency_state"]["first_seen"])
                self.assertEqual(report["fixture_padding"], "")
                room = core.MAX_STATE_BYTES - len(wire(prior))
                self.assertGreater(room, 0)
                # Fill the genuine enrolled byte envelope at the fitter. The
                # same staged report object is already held by the status gate.
                report["fixture_padding"] = "x" * (room + (256 if over else 0))
                self.assertLess(
                    retry_cutover.receiver_report_bytes(queue.head, report), core.MAX_STATE_BYTES
                )
                self.assertEqual(len(wire(payload)), core.MAX_STATE_BYTES + (256 if over else 0))
                self.assertEqual(
                    len(
                        wire(
                            {
                                **payload,
                                "infrastructure_errors": [
                                    f"PR {pr}: {LONG}" if line == compact else line
                                    for line in lines
                                ],
                            }
                        )
                    ),
                    len(wire(payload)) + 34,
                )
            old_state, old_bytes = actual_fit(prior, previous)
            fitted, raw = actual_fit(payload, previous)
            self.assertEqual(len(old_bytes), len(raw))
            self.assertEqual(
                old_state,
                {
                    **fitted,
                    "infrastructure_errors": [
                        budget if line == compact else line
                        for line in fitted["infrastructure_errors"]
                    ],
                },
            )
            self.assertEqual(fitted["dependency_state"], payload["dependency_state"])
            self.assertEqual(fitted["recovery_frontier"], payload["recovery_frontier"])
            self.assertEqual(fitted["reruns"], payload["reruns"])
            self.assertEqual(fitted["ordinary_subjects"], payload["ordinary_subjects"])
            self.assertEqual(fitted["recoveries"], payload["recoveries"])
            checked.append(fitted)
            limits.append((len(wire(payload)), len(raw)))
            if shared and not over:
                self.assertIs(fitted["reports"][queue.head], payload["reports"][queue.head])
                self.assertEqual(len(raw), core.MAX_STATE_BYTES)
            return fitted, raw

        def save(path: Path, raw: bytes) -> int:
            if path.name == "state.json":
                saved.append(raw)
            return write_bytes(path, raw)

        def status(api: core.GitHub, report: dict[str, Any], run: int) -> object:
            self.assertEqual(report["candidate_sha"], queue.head)
            self.assertEqual(len(saved), 1)
            self.assertEqual(json.loads(saved[-1])["reports"][queue.head], report)
            prior_statuses.append((queue.head, len(saved[-1])))
            return report_status(api, report, run)

        with (
            patch.object(
                core, "scheduled_queue_heads", return_value=[queue.head] if shared else []
            ),
            patch.object(core, "queue_candidate", return_value=queue),
            patch.object(
                core,
                "scheduled_pr_page",
                return_value=([("retained-17", lane.provider.pr)], True),
            ),
            patch.object(core, "evaluate", side_effect=assess),
            patch.object(admission_job, "enrolled_receipt_base", side_effect=enrolled),
            patch.object(retained.route_fixture, "STILL_CURRENT", side_effect=current),
            patch.object(retry_cutover, "fit_enrolled_output", side_effect=fit),
            patch.object(Path, "write_bytes", save),
            patch.object(core, "report_status", side_effect=status),
        ):
            result = lane.visit_joined()

        (fitted,) = checked
        self.assertEqual(len(saved), 1)
        self.assertEqual(result, fitted)
        self.assertEqual(json.loads(saved[-1]), result)
        self.assertEqual(
            (result["scan_cursor"], result["scan_after"]),
            ((0, None) if shared else (pr, "retained-17")),
        )
        self.assertIs(result["scan_ordinary_next"], shared)
        assert lane.initial is not None
        self.assertEqual(result["dependency_state"], lane.initial.dependency_state)
        self.assertFalse(any(hop[0].startswith("ordered-") for hop in lane.hops))
        self.assertEqual(lane.signals, [])
        self.assertEqual(lane.phases("opener"), [])
        self.assertEqual(result["reruns"], {})
        self.assertEqual(result["ordinary_subjects"], {})
        self.assertNotIn(
            {"run_id": retained.W, "run_attempt": 1}, result["recovery_frontier"]["pending"]
        )
        if shared and not over:
            self.assertEqual(prior_statuses, [(queue.head, core.MAX_STATE_BYTES)])
            self.assertEqual([path for path, _ in lane.api.posts], [f"statuses/{queue.head}"])
        else:
            self.assertEqual(result["reports"], {})
            self.assertEqual(prior_statuses, [])
            self.assertEqual(lane.api.posts, [])
        retained.trace_wire(
            "RETAINED_ENROLLED_BOUNDARY",
            {
                "mode": mode,
                "limits": limits,
                "statuses": prior_statuses,
                "scan": result["scan_cursor"],
                "ordinary_next": result["scan_ordinary_next"],
            },
        )
