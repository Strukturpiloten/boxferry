"""Finite presentation regressions. Provider responses are inert fixtures."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_eligibility import API, BASE, HEAD, IMPLEMENTATION, NOW, REPOSITORY, SOURCE, run_metadata

from boxferry_ci import eligibility as core
from boxferry_ci import recovery
from boxferry_ci.__main__ import _write_gate_diagnostics
from boxferry_ci.gate import GateFailure
from boxferry_ci.planner import Comparison
from boxferry_ci.recovery import RecoveryRefused


def report(status: str = "pass") -> dict[str, object]:
    return {
        "scope": "pull_request",
        "pull_request": 17,
        "candidate_sha": HEAD,
        "base_sha": BASE,
        "source_head_sha": SOURCE,
        "status": status,
        "results": [],
    }


def snapshot(eligibility: dict[str, object]) -> dict[str, object]:
    return {"reports": {HEAD: eligibility}, "implementation_revision": IMPLEMENTATION}


class OperatorDiagnostics(unittest.TestCase):
    def test_age_receipt_lists_latest_deadline_and_retains_legacy_transcript(self) -> None:
        hold = report("waiting")
        hold["retry_at"] = "2026-12-17T01:49:50.000001Z"
        hold["results"] = [
            {
                "name": name,
                "version": "1.5.2",
                "status": "waiting",
                "reason": "72-hour publication or artifact observation hold",
                "retry_at": f"2026-12-17T01:49:50.{fraction}Z",
            }
            for name, fraction in (("autocfg", "167448"), ("other", "000001"))
        ]
        legacy = core.summary(hold)
        self.assertIn("Eligibility receipt returned.", legacy)
        self.assertNotIn("Dependency policy", legacy)
        text = core.wait_operator_summary(hold, core.ReceiptObservation("exact"))
        self.assertIn(legacy, text)
        self.assertIn("waiting on verified age holds", text)
        self.assertIn("Next metadata recheck `2026-12-17T01:49:50.000001Z`", text)
        self.assertIn("Last known age hold \x602026-12-17T01:49:50.167448Z\x60", text)

    def test_expired_and_untrusted_never_claim_a_policy_hold_or_retry(self) -> None:
        original = core.receipt_timeout(HEAD, BASE, None)
        with tempfile.TemporaryDirectory() as temporary:
            summary = Path(temporary) / "summary"
            stdout = io.StringIO()

            def timeout(
                *_args: object, observation: core.ReceiptObservation, **_kwargs: object
            ) -> dict[str, object]:
                observation.outcome = "expired"
                return original

            with (
                patch.dict("os.environ", {"GH_TOKEN": "fixture"}, clear=True),
                patch.object(core, "GitHub", return_value=API()),
                patch.object(core, "wait_for_candidate", side_effect=timeout),
                contextlib.redirect_stdout(stdout),
            ):
                code = core.main(
                    [
                        "wait",
                        "--repository",
                        REPOSITORY,
                        "--candidate-sha",
                        HEAD,
                        "--expected-base-sha",
                        BASE,
                        "--implementation-revision",
                        IMPLEMENTATION,
                        "--timeout",
                        "1",
                        "--summary",
                        str(summary),
                    ]
                )
            self.assertEqual(code, 1)
            self.assertEqual(stdout.getvalue(), core.summary(original))
            self.assertIn("expired artifact was observed", summary.read_text())
            self.assertNotIn("retry automatically", summary.read_text())
        text = core.wait_operator_summary(original, core.ReceiptObservation("untrusted"))
        self.assertIn("did not establish a trusted exact receipt", text)
        self.assertIn("Dependency maturity and independent CI outcomes remain unknown", text)

    def test_stale_mature_ci_and_fenced_refusal_remain_independent(self) -> None:
        old_base = "d" * 40
        run = {
            "id": 50,
            "run_attempt": 2,
            "workflow_id": 60,
            "event": "pull_request",
            "head_sha": SOURCE,
            "pull_requests": [{"number": 17, "head": {"sha": SOURCE}, "base": {"sha": old_base}}],
        }
        observations = core.OperatorObservations(effects="fenced")
        observations.record_run(50, run)
        observations.refuse_recovery(
            17,
            RecoveryRefused(
                "ruleset 17023551 (Organization Strukturpiloten): bypass_actors not returned; "
                "bypass proof unavailable "
                "(GitHub requires ruleset write access to expose this field)"
            ),
        )
        text = core.service_operator_summary(snapshot(report()), observations)
        self.assertIn("policy passed on this graph", text)
        self.assertIn("source association only", text)
        self.assertIn("original event base, tested object and reader unverified", text)
        self.assertIn("50/2", text)
        self.assertIn(old_base, text)
        self.assertIn("could not verify the applicable ruleset bypass actors", text)
        self.assertIn("no effect authority", text)
        self.assertIn("Independent failed jobs: unknown", text)
        self.assertIn("ordinary Renovate reconciliation for fresh current-base CI", text)
        self.assertNotIn("retry automatically", text)
        named = core.OperatorObservations(effects="enabled")
        named.record_run(51, run)  # An inventory item for a different callback is not evidence.
        text = core.service_operator_summary(snapshot(report()), named)
        self.assertIn("effect checks enabled; each action still needs its own proof", text)
        self.assertIn("Exact CI run and attempt: unknown", text)

    def test_wrong_ordinary_source_and_late_receipt_are_not_exact_evidence(self) -> None:
        api = API()
        api.responses[""] = {"default_branch": "main"}
        observation = core.ReceiptObservation()
        clock = [0.0]

        def deliver_after_deadline(
            *_args: object, observation: core.ReceiptObservation, **_kwargs: object
        ) -> dict[str, object]:
            observation.outcome = "exact"
            clock[0] = 5.0
            return report()

        with (
            patch.object(core.time, "monotonic", side_effect=lambda: clock[0]),
            patch.object(core, "candidate_receipt", side_effect=deliver_after_deadline),
            patch.object(core.time, "sleep") as sleep,
        ):
            received = core.wait_for_candidate(
                api,
                HEAD,
                IMPLEMENTATION,
                5,
                expected_base_sha=BASE,
                observation=observation,
            )
        sleep.assert_not_called()
        self.assertEqual(received, core.receipt_timeout(HEAD, BASE, None))
        self.assertEqual(observation.outcome, "unknown")
        binding = core.CIObservation(50, 1, 60, "pull_request", SOURCE, 17, "7" * 40, BASE)
        self.assertIsNone(binding.binding(report()))

    def test_observing_expired_inventory_does_not_change_receipt_lookup(self) -> None:
        api = API()
        api.responses[f"compare/{BASE}...main"] = {"status": "ahead"}
        api.responses["actions/runs/10"] = run_metadata()
        api.responses[f"commits/{HEAD}/statuses?per_page=100"] = [
            {
                "context": core.STATUS_CONTEXT,
                "state": "success",
                "target_url": f"https://github.com/{REPOSITORY}/actions/runs/10",
                "creator": {"login": "github-actions[bot]"},
            }
        ]
        api.responses["actions/runs/10/artifacts?per_page=100"] = {
            "artifacts": [
                {"id": 9, "name": core.ARTIFACT_NAME, "expired": True, "size_in_bytes": 64}
            ],
            "total_count": 1,
        }
        observation = core.ReceiptObservation()
        self.assertIsNone(
            core.verified_candidate_receipt(
                api,
                HEAD,
                IMPLEMENTATION,
                "main",
                NOW,
                expected_base_sha=BASE,
                require_explicit_live_artifact=True,
                strict_discovery=True,
                observation=observation,
            )
        )
        self.assertEqual(observation.outcome, "expired")
        with self.assertRaises(core.EligibilityError):
            core.verified_candidate_receipt(
                api,
                HEAD,
                IMPLEMENTATION,
                "main",
                NOW,
                expected_base_sha=BASE,
                observation=observation,
            )
        self.assertEqual(observation.outcome, "expired")
        self.assertEqual(api.posted, [])

    def test_service_diagnostics_change_neither_requests_nor_checkpoint(self) -> None:
        candidate = core.Candidate(BASE, HEAD, 17, SOURCE, "renovate[bot]", "Bot", "pull_request")
        run = run_metadata(11)
        older_base = "d" * 40
        provider = {
            "id": 50,
            "run_attempt": 1,
            "workflow_id": 60,
            "event": "pull_request",
            "head_sha": SOURCE,
            "repository": {"full_name": REPOSITORY},
            "head_repository": {"full_name": REPOSITORY},
            "name": "CI",
            "path": ".github/workflows/ci.yml",
            "pull_requests": [{"number": 17, "head": {"sha": SOURCE}, "base": {"sha": older_base}}],
        }
        visits = []
        observations = core.OperatorObservations()
        for diagnostics in (None, observations):
            api = API()
            api.responses.update(
                {
                    "": {"default_branch": "main"},
                    "actions/runs/11": run,
                    f"compare/{BASE}...main": {"status": "identical"},
                    "pulls?state=open&per_page=100&sort=updated&direction=desc": [{"number": 17}],
                    f"actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20": {
                        "workflow_runs": [provider]
                    },
                }
            )
            state = {"schema_version": 1, "first_seen": {}}
            frontier = {
                "protocol": 1,
                "floor": NOW.isoformat(),
                "service_created_at": NOW.isoformat(),
                "authority": False,
                "fence": "no protected transition",
                "pending": [],
            }
            service_context = recovery.ServiceContext(None, frontier, NOW, 11, 1, False, False)
            with (
                tempfile.TemporaryDirectory() as temporary,
                patch.object(core, "previous_state", return_value=None),
                patch.object(recovery, "service_context", return_value=service_context),
                patch.object(core, "scheduled_queue_heads", return_value=[]),
                patch.object(core, "pr_candidate", return_value=candidate),
                patch.object(core, "still_current", return_value=True),
                patch.object(core, "evaluate", return_value={**report(), "state": state}),
                patch.object(core, "ordinary_receipt_context", return_value=None),
            ):
                output = Path(temporary) / "state.json"
                payload = core.service(
                    api,
                    event_name="schedule",
                    event={},
                    implementation=IMPLEMENTATION,
                    run_id=11,
                    output=output,
                    now=NOW,
                    diagnostics=diagnostics,
                )
                visits.append((output.read_bytes(), api.read_paths, api.requested, api.posted))
        self.assertEqual(visits[0], visits[1])
        self.assertEqual(payload["reruns"], {})
        self.assertEqual(payload["recoveries"], {})
        text = core.service_operator_summary(payload, observations)
        self.assertIn("source association only", text)
        self.assertIn("original event base, tested object and reader unverified", text)
        self.assertIn("no matching receipt was found", text)

    def test_podman_212_hold_precedes_independent_old_base_rust_failures(self) -> None:
        old_base = "97e940655c53c92d4eff82c7aa7f70289878a520"
        tested = "779f19bdb19650d2b90535f17b5f12747de6bd13"
        source = "bb0df1b2b32b1b0d0b11983a38c3dbec9781e4c8"
        hold = {
            **report("waiting"),
            "pull_request": 212,
            "base_sha": old_base,
            "candidate_sha": tested,
            "source_head_sha": source,
            "retry_at": "2026-12-17T11:08:21.738869Z",
            "results": [
                {
                    "status": "waiting",
                    "name": name,
                    "version": "0.66.1",
                    "reason": "72-hour publication or artifact observation hold",
                    "retry_at": f"2026-12-17T11:08:{time}Z",
                }
                for name, time in (
                    ("referencing", "21.738869"),
                    ("jsonschema-value", "28.459094"),
                    ("jsonschema-regex", "32.263569"),
                    ("jsonschema-graph", "35.863011"),
                )
            ],
        }
        text = core.wait_operator_summary(hold, core.ReceiptObservation("exact"))
        self.assertIn("2026-12-17T11:08:21.738869Z", text)
        self.assertIn("2026-12-17T11:08:35.863011Z", text)
        self.assertIn("jsonschema-graph", text)
        historical = core.CIObservation(
            49622954912, 1, 338173591, "pull_request", source, 212, source, old_base
        )
        self.assertEqual(historical.binding(hold), "source association only")
        self.assertEqual(historical.binding({**hold, "base_sha": BASE}), "source association only")

    def test_service_wide_fence_reasons_use_only_bounded_observations(self) -> None:
        for frontier, expected in (
            (
                {"fence": "no protected transition"},
                "No protected transition was available for effect authority.",
            ),
            (
                {
                    "observation_only": True,
                    "authority": False,
                    "cutover_refused": False,
                    "fence": None,
                },
                "No protected transition was available for effect authority.",
            ),
            (
                {
                    "fence": (
                        "prior same-C service may have effected without terminal budget evidence"
                    )
                },
                "A prior same-authority visit lacks terminal effect-budget evidence.",
            ),
            (
                {"observation_gaps": [], "pending": [{"run_id": 22, "run_attempt": 1}]},
                "Prior dependency observation evidence remains incomplete.",
            ),
            (
                {
                    "observation_only": True,
                    "authority": False,
                    "cutover_refused": True,
                    "fence": "UNKNOWN_PROVIDER_TEXT",
                },
                "See the listener log for the remaining authority details.",
            ),
        ):
            with self.subTest(frontier=frontier):
                text = core.service_operator_summary(
                    {"reports": {}, "recovery_frontier": frontier},
                    core.OperatorObservations(effects="fenced"),
                )
                self.assertIn(expected, text)
                self.assertNotIn("UNKNOWN_PROVIDER_TEXT", text)
                if frontier.get("cutover_refused") is True:
                    self.assertNotIn("No protected transition was available", text)

    def test_only_exact_hosted_aggregate_reports_independent_jobs(self) -> None:
        comparison = Comparison("pull_request", BASE, SOURCE, HEAD)
        error = GateFailure(
            "selected dependencies concluded failure; "
            "selected native-conformance concluded failure",
            selected_outcomes=(("dependencies", "failure"), ("native-conformance", "failure")),
        )
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "summary"
            env = {
                "GITHUB_STEP_SUMMARY": str(output),
                "GITHUB_SHA": HEAD,
                "GITHUB_REPOSITORY": REPOSITORY,
                "GITHUB_JOB": "pr-gate",
                "GITHUB_RUN_ID": "50",
                "GITHUB_RUN_ATTEMPT": "3",
                "GITHUB_WORKFLOW_REF": f"{REPOSITORY}/.github/workflows/ci.yml@refs/pull/17/merge",
            }
            with patch.dict("os.environ", {**env, "GITHUB_SHA": SOURCE}, clear=True):
                _write_gate_diagnostics(error, comparison, REPOSITORY)
            self.assertFalse(output.exists())
            with patch.dict("os.environ", env, clear=True):
                _write_gate_diagnostics(error, comparison, REPOSITORY)
                _write_gate_diagnostics(ValueError("untrusted"), comparison, REPOSITORY)
            text = output.read_text()
        self.assertIn("50/3", text)
        self.assertIn(HEAD, text)
        self.assertIn("Selected \x60dependencies\x60: failure", text)
        self.assertIn("Selected \x60native-conformance\x60: failure", text)
        self.assertIn("Selected independent job outcomes are unknown", text)
        self.assertNotIn("untrusted", text)


if __name__ == "__main__":
    unittest.main()
