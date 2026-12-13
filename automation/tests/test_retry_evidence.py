"""Replay the recorded causal age hold and refuse other original failure outcomes."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from test_eligibility import (
    API,
    ci_run,
    install_ordinary_provider,
    run_metadata,
    state_payload,
    zip_state,
)

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_evidence

COMPOSE = json.loads(
    (Path(__file__).parent / "fixtures/retry-evidence/compose-148.json").read_text()
)


class RetryEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        fixture = COMPOSE
        self.api = API()
        self.api.repository = fixture["repository"]
        self.authority = fixture["implementation"]
        self.candidate = core.Candidate(
            fixture["base"],
            fixture["candidate"],
            fixture["pull_request"],
            fixture["source"],
            "renovate[bot]",
            "Bot",
            "pull_request",
        )
        self.origin = {
            **ci_run(fixture["run"]),
            "created_at": "2026-12-07T16:34:01Z",
            "workflow_id": 324427250,
            "check_suite_id": 129411911207,
            "head_sha": self.candidate.source_head,
            "repository": {"full_name": self.api.repository},
            "head_repository": {"full_name": self.api.repository},
            "referenced_workflows": [
                {"path": f"{recovery.READER_PATH}@{self.authority}", "sha": self.authority}
            ],
        }
        install_ordinary_provider(self.api, self.origin, self.candidate)
        endpoint = f"actions/runs/{self.origin['id']}/attempts/1/jobs?per_page=100"
        self.jobs = self.api.responses[endpoint]["jobs"]
        self.reader, self.gate = self.jobs[:2]
        self.reader_log = f"actions/jobs/{self.reader['id']}/steps/12/logs"
        self.gate_log = f"actions/jobs/{self.gate['id']}/steps/12/logs"

    def log(self, lines: list[str]) -> bytes:
        return "".join(f"2026-12-07T16:35:09.59Z {line}\n" for line in lines).encode()

    def proof(self) -> None:
        retry_evidence.prove_age_failure(
            self.api, self.origin, self.candidate, self.jobs, self.authority
        )

    def test_exact_failed_step_positive_marker_and_infrastructure_refusals(self) -> None:
        self.proof()
        original_log = self.api.responses[self.reader_log]
        for bad in (
            self.log(
                ["No trusted exact-candidate receipt was returned before the wait timed out."]
            ),
            self.log(["Dependency eligibility infrastructure failure: unavailable"]),
            self.log(["Eligibility receipt returned."]),
            original_log.replace(b'"run_attempt": 1', b'"run_attempt": 2'),
        ):
            with self.subTest(bad=bad[:65]):
                self.api.responses[self.reader_log] = bad
                with self.assertRaises(core.EligibilityError):
                    self.proof()
        self.api.responses[self.reader_log] = original_log
        self.reader["steps"][-1]["name"] = "Retain the untrusted candidate hint"
        with self.assertRaisesRegex(core.EligibilityError, "outside the reviewed proof step"):
            self.proof()
        self.reader["steps"][-1]["name"] = retry_evidence.AGE_STEP
        self.api.responses[self.gate_log] = self.log(
            [json.dumps(dict(COMPOSE["gate_diagnostic"], cause="selected rust concluded failure"))]
        )
        with self.assertRaisesRegex(core.EligibilityError, "sole selected failure"):
            self.proof()

    def test_recorded_legacy_receipt_requires_return_and_exact_graph(self) -> None:
        fixture = COMPOSE
        run_id = fixture["waiting_run"]
        artifact = fixture["waiting_artifact"]
        self.reader["steps"][-1]["completed_at"] = fixture["reader_completed"]
        self.api.responses[self.reader_log] = self.log(fixture["literal_receipt_lines"])
        self.api.responses[self.gate_log] = self.log([json.dumps(fixture["gate_diagnostic"])])
        report = {
            "status": "waiting",
            "candidate_sha": self.candidate.head,
            "base_sha": self.candidate.base,
            "source_head_sha": self.candidate.source_head,
            "pull_request": self.candidate.number,
            "scope": "pull_request",
            "retry_at": fixture["recheck"],
            "results": [{"status": "pass"}] * fixture["passing_results"]
            + [
                {
                    "status": "waiting",
                    "name": "block-buffer",
                    "version": "0.12.2",
                    "retry_eligible": True,
                    "reason": "72-hour publication or artifact observation hold",
                    "age_evidence": "registry-publication",
                    "evidence_at": fixture["publication"],
                    "retry_at": fixture["recheck"],
                }
            ],
        }
        self.api.archives[artifact] = zip_state(
            {
                **state_payload(run_id),
                "repository": self.api.repository,
                "implementation_revision": self.authority,
                "observed_at": fixture["waiting_observed"],
                "reports": {self.candidate.head: report},
            }
        )
        self.api.responses[f"actions/runs/{run_id}/artifacts?per_page=100"] = {
            "total_count": 1,
            "artifacts": [
                {
                    "id": artifact,
                    "name": core.ARTIFACT_NAME,
                    "expired": False,
                    "size_in_bytes": len(self.api.archives[artifact]),
                }
            ],
        }
        self.api.responses[f"actions/runs/{run_id}"] = {
            **run_metadata(run_id, self.authority),
            "repository": {"full_name": self.api.repository},
            "head_sha": self.candidate.base,
            "updated_at": fixture["waiting_completed"],
        }
        self.api.responses[f"commits/{self.candidate.head}/statuses?per_page=100"] = [
            {
                "context": core.STATUS_CONTEXT,
                "state": "pending",
                "created_at": fixture["visibility"],
                "target_url": f"https://github.com/{self.api.repository}/actions/runs/{run_id}",
                "creator": {"login": "github-actions[bot]"},
            }
        ]
        self.proof()
        self.api.responses[f"actions/runs/{run_id}/artifacts?per_page=100"]["artifacts"][0][
            "expired"
        ] = True
        with self.assertRaises(core.EligibilityError):
            self.proof()
