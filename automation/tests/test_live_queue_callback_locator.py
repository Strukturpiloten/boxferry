"""Keep live merge-group callback metadata outside the queue receipt proof."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

from test_admission_job import (
    REPO_ID,
    SIDE,
    WORKFLOW_ID,
    fixture_files,
    historical_checkout_files,
)
from test_eligibility import pr_metadata, run_metadata
from test_retry_cutover import CutoverAPI

from boxferry_ci import admission, admission_job, fresh_binding, queue_tree
from boxferry_ci import eligibility as core

# Shape and separate run roles from the sealed BoxFerry #803 callback readbacks.
BASE = "ef1554bedf673b56e395b88a4876c0437cf9d0d6"
GROUP = "976404efc183bcc4bf43c029d8a7d2af2412b058"
SOURCE = "ec5ab530401b96dd01fda5b9f124fcd5fd47ec23"
NOW = datetime.fromisoformat("2026-12-20T01:14:26+00:00")
PR = 803
SOURCE_RUN = 50562365026
SOURCE_PATH = f"actions/runs/{SOURCE_RUN}"
REPOSITORY = admission_job.REPOSITORY


class LiveQueueCallbackLocatorTests(unittest.TestCase):
    def visit(
        self, action: str, discrepancy: str, *, movement: str = ""
    ) -> tuple[dict[str, Any] | None, core.OperatorObservations]:
        api = CutoverAPI()
        api.repository = REPOSITORY
        api.status_clock = NOW
        api.responses[""] = {
            **SIDE,
            "owner": {"id": fresh_binding.OWNER_ID},
            "default_branch": "main",
        }
        files = historical_checkout_files()
        reader, _ = admission.parse_manifest(files[admission.MANIFEST_PATH])
        api.files(BASE, fixture_files(files, reader))
        api.responses[f"/repos/{REPOSITORY}/git/commits/{reader}"] = {
            "sha": reader,
            "committer": {"date": "2026-12-19T00:00:00Z"},
        }
        publisher = 50562367503 if action == "requested" else 50563699895
        api.responses[f"actions/runs/{publisher}"] = {
            **run_metadata(publisher, reader),
            "event": "workflow_run",
            "workflow_id": admission_job.LISTENER_ID,
            "head_sha": BASE,
            "repository": SIDE,
            "head_repository": SIDE,
            "status": "in_progress",
            "conclusion": None,
            "created_at": (NOW - timedelta(seconds=3)).isoformat(),
        }
        source_run = {
            "id": SOURCE_RUN,
            "run_attempt": 1,
            "workflow_id": WORKFLOW_ID,
            "check_suite_id": 136633621343,
            "event": "merge_group",
            "name": "CI",
            "path": ".github/workflows/ci.yml",
            "head_sha": GROUP,
            "head_branch": f"gh-readonly-queue/main/pr-{PR}-{BASE}",
            "repository": SIDE,
            "head_repository": SIDE,
            "pull_requests": [],
            "status": "queued" if action == "requested" else "completed",
            "conclusion": None if action == "requested" else "success",
        }
        event = {
            "action": action,
            "repository": {"id": REPO_ID, "full_name": REPOSITORY},
            "workflow": {"id": WORKFLOW_ID, "name": "CI", "path": source_run["path"]},
            "workflow_run": dict(source_run),
        }
        response = dict(source_run)
        if action == "requested":
            response["status"] = "in_progress"
        if discrepancy == "wrong-id":
            response["id"] = SOURCE_RUN + 1
        if discrepancy == "stale-attempt":
            response.update(run_attempt=2, status="in_progress", conclusion=None)
        api.responses[SOURCE_PATH] = response
        api.responses[f"compare/{BASE}...main"] = {"status": "identical"}
        api.responses[f"compare/{BASE}...{GROUP}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": BASE},
        }
        api.responses["branches/main"] = {"name": "main", "protected": True}
        api.responses["git/ref/heads/main"] = {
            "ref": "refs/heads/main",
            "object": {"type": "commit", "sha": BASE},
        }
        api.responses["rules/branches/main?per_page=100&page=1"] = [
            {
                "type": "merge_queue",
                "parameters": {"max_entries_to_build": 1, "max_entries_to_merge": 1},
            }
        ]
        pull = pr_metadata(PR, SOURCE, merge="2" * 40)
        pull["base"]["sha"] = BASE
        api.responses[f"pulls/{PR}"] = pull
        node = {
            "baseCommit": {"oid": BASE},
            "headCommit": {"oid": GROUP},
            "pullRequest": {"number": PR, "headRefOid": SOURCE},
        }
        api.queue_nodes = [node]

        def verify(
            repository: str, base: str, source: str, tested: str, *, deadline: float
        ) -> None:
            self.assertEqual((repository, base, source, tested), (REPOSITORY, BASE, SOURCE, GROUP))
            self.assertLessEqual(deadline, api.deadline)
            if movement == "initial":
                api.queue_nodes = []

        def evaluate(
            _api: core.GitHub, candidate: core.Candidate, state: dict[str, Any], _now: datetime
        ) -> dict[str, Any]:
            self.assertEqual(
                candidate,
                core.Candidate(
                    BASE,
                    GROUP,
                    PR,
                    SOURCE,
                    "renovate[bot]",
                    "Bot",
                    "merge_group",
                    pull["title"],
                    "main",
                ),
            )
            if movement == "after-evaluation":
                api.queue_nodes = []
            return {
                "status": "pass",
                "candidate_sha": candidate.head,
                "base_sha": candidate.base,
                "source_head_sha": candidate.source_head,
                "pull_request": candidate.number,
                "scope": candidate.scope,
                "state": state,
            }

        observations = core.OperatorObservations()
        payload = None
        with (
            tempfile.TemporaryDirectory() as temporary,
            redirect_stderr(io.StringIO()),
            patch.object(queue_tree, "verify_queue_tree", side_effect=verify) as prove,
            patch.object(core, "evaluate", side_effect=evaluate) as evaluator,
        ):
            output = Path(temporary) / core.STATE_FILE

            def run_service() -> dict[str, Any]:
                return core.service(
                    api,
                    event_name="workflow_run",
                    event=event,
                    implementation=reader,
                    run_id=publisher,
                    run_attempt=1,
                    output=output,
                    now=NOW,
                    diagnostics=observations,
                )

            if movement == "initial":
                with self.assertRaisesRegex(core.EligibilityError, "queue composition changed"):
                    run_service()
                self.assertFalse(output.exists())
                evaluator.assert_not_called()
                prove.assert_called_once()
            else:
                payload = run_service()
                self.assertEqual(json.loads(output.read_text()), payload)
                self.assertEqual(evaluator.call_count, 1, payload["infrastructure_errors"])
                self.assertGreaterEqual(prove.call_count, 1 if movement else 2)
                self.assertEqual(payload["no_action_candidates"], [])
                self.assertEqual(payload["deferred_candidates"], [])
                self.assertEqual(payload["reruns"], {})
                self.assertEqual(payload["recoveries"], {})
                self.assertFalse(payload["recovery_frontier"]["authority"])
                self.assertTrue(payload["recovery_frontier"]["observation_only"])
            if movement:
                self.assertEqual(api.posts, [])
            else:
                assert payload is not None
                context = core.admission_status_name(reader, "merge_group")
                self.assertEqual(payload["reports"][GROUP][core.ADMISSION_RECEIPT_CONTEXT], context)
                self.assertEqual(
                    [
                        (path, status["context"], status["state"], status["target_url"])
                        for path, status in api.posts
                    ],
                    [
                        (
                            f"statuses/{GROUP}",
                            context,
                            "success",
                            f"https://github.com/{REPOSITORY}/actions/runs/{publisher}",
                        )
                    ],
                )
        return payload, observations

    def test_only_the_independently_proved_graph_is_published(self) -> None:
        for action in ("requested", "completed"):
            for discrepancy in ("matching", "stale-attempt", "wrong-id"):
                with self.subTest(action=action, discrepancy=discrepancy):
                    _, observations = self.visit(action, discrepancy)
                    if discrepancy == "wrong-id":
                        self.assertEqual(observations.runs, {})
                    else:
                        observed = observations.runs[GROUP]
                        self.assertEqual(observed.run_id, SOURCE_RUN)
                        self.assertEqual(
                            observed.attempt, 2 if discrepancy == "stale-attempt" else 1
                        )

    def test_callback_identity_cannot_cover_changed_membership(self) -> None:
        for action in ("requested", "completed"):
            for discrepancy in ("matching", "stale-attempt", "wrong-id"):
                with self.subTest(action=action, discrepancy=discrepancy):
                    self.visit(action, discrepancy, movement="initial")
                    payload, _ = self.visit(action, discrepancy, movement="after-evaluation")
                    assert payload is not None
                    self.assertEqual(payload["reports"], {})
                    self.assertRegex(str(payload["infrastructure_errors"]), "candidate changed")
