"""Keep the hosted queue waiter on the completed queue receipt role."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import test_eligibility as fixtures

from boxferry_ci import eligibility as core
from boxferry_ci import recovery

STATUS_PATH = f"commits/{fixtures.HEAD}/statuses?per_page=100"


class QueueReceiptScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.api = fixtures.API()
        self.api.deadline = 480
        self.api.responses[""] = {"default_branch": "main"}
        self.api.responses[f"compare/{fixtures.BASE}...main"] = {"status": "identical"}
        self.elapsed = 0.0

    def publish(
        self,
        run: int,
        role: dict[str, Any],
        *,
        head: str = fixtures.HEAD,
        base: str = fixtures.BASE,
        context: str = core.STATUS_CONTEXT,
    ) -> None:
        observed = fixtures.NOW + timedelta(seconds=run)
        timestamp = observed.isoformat()
        self.api.responses[f"actions/runs/{run}"] = dict(
            fixtures.run_metadata(run),
            created_at=(observed - timedelta(seconds=1)).isoformat(),
            updated_at=(observed + timedelta(seconds=2)).isoformat(),
        )
        self.api.archives[run] = archive = fixtures.zip_state(
            dict(
                fixtures.state_payload(run),
                run_attempt=1,
                observed_at=timestamp,
                reports={
                    head: {
                        "candidate_sha": head,
                        "base_sha": base,
                        "pull_request": 772,
                        "status": "pass",
                        "results": [],
                        **role,
                    }
                },
            )
        )
        self.api.responses[f"actions/runs/{run}/artifacts?per_page=100"] = {
            "total_count": 1,
            "artifacts": [
                {
                    "id": run,
                    "name": core.ARTIFACT_NAME,
                    "expired": False,
                    "size_in_bytes": len(archive),
                }
            ],
        }
        self.api.responses.setdefault(f"commits/{head}/statuses?per_page=100", []).insert(
            0,
            {
                "id": run,
                "context": context,
                "state": "success",
                "creator": {"login": "github-actions[bot]"},
                "target_url": f"https://github.com/{fixtures.REPOSITORY}/actions/runs/{run}",
                "created_at": timestamp,
            },
        )

    def read(
        self,
        *,
        event: str = "merge_group",
        timeout: int | None = None,
        late_role: dict[str, Any] | None = None,
    ) -> tuple[int, str]:
        output = io.StringIO()

        def sleep(seconds: float) -> None:
            self.elapsed += seconds
            if late_role is not None and self.elapsed >= 102:
                if "actions/runs/30" not in self.api.responses:
                    self.publish(30, late_role)

        with tempfile.TemporaryDirectory() as temporary:
            event_path = Path(temporary) / "event.json"
            event_path.write_text(
                json.dumps({"pull_request": {"number": 772, "base": {"sha": fixtures.BASE}}})
            )
            summary = Path(temporary) / "summary.md"
            with (
                patch.dict(
                    os.environ,
                    {
                        "GH_TOKEN": "fixture",
                        "GITHUB_ACTIONS": "true",
                        "GITHUB_EVENT_NAME": event,
                        "GITHUB_EVENT_PATH": str(event_path),
                        "GITHUB_REPOSITORY": fixtures.REPOSITORY,
                        "GITHUB_SHA": fixtures.HEAD,
                        "GITHUB_RUN_ATTEMPT": "2",
                    },
                    clear=True,
                ),
                patch.object(core, "GitHub", return_value=self.api),
                patch.object(core, "datetime", wraps=datetime) as wall_clock,
                patch.object(core, "time") as clock,
                redirect_stdout(output),
            ):
                wall_clock.now.return_value = fixtures.NOW + timedelta(minutes=5)
                clock.monotonic.side_effect = lambda: self.elapsed
                clock.sleep.side_effect = sleep
                status = core.main(
                    [
                        "wait",
                        "--repository",
                        fixtures.REPOSITORY,
                        "--candidate-sha",
                        fixtures.HEAD,
                        "--implementation-revision",
                        fixtures.IMPLEMENTATION,
                        "--expected-base-sha",
                        fixtures.BASE,
                        *(["--timeout", str(timeout)] if timeout is not None else []),
                        "--summary",
                        str(summary),
                    ]
                )
            rendered = summary.read_text()
        self.assertEqual(self.api.posted, [])
        self.assertNotIn("boxferry-", output.getvalue())
        return status, rendered

    def test_same_tuple_ordinary_and_retained_roles_are_rejected_only_in_queue(self) -> None:
        # Same immutable tuple is a reader-boundary counterfactual for reviewed squash topology.
        for role in (
            {"scope": "pull_request"},
            {"scope": "pull_request", "evidence_kind": recovery.HISTORICAL_REPORT},
            {
                "scope": "pull_request",
                "evidence_kind": recovery.HISTORICAL_REPORT,
                "protected_queue_required": True,
            },
        ):
            with self.subTest(role=role):
                self.publish(10, role)
                queue_status, queue_summary = self.read(timeout=15)
                self.assertEqual(queue_status, 1)
                self.assertNotIn("a completed exact receipt was verified", queue_summary)
                self.elapsed = 0
                ordinary_status, ordinary_summary = self.read(event="pull_request", timeout=15)
                self.assertEqual(ordinary_status, 0)
                self.assertIn("Dependency policy passed on this graph.", ordinary_summary)
                self.api.responses[STATUS_PATH] = []
                self.elapsed = 0

    def test_missing_scope_or_other_purpose_marker_is_not_a_queue_receipt(self) -> None:
        for role in (
            {},
            {"scope": "merge_group", "protected_queue_required": False},
            {"scope": "merge_group", "evidence_kind": recovery.HISTORICAL_REPORT},
            {"scope": "merge_group", "ordinary_receipt_context": None},
        ):
            with self.subTest(role=role):
                self.publish(10, role)
                status, summary = self.read(timeout=15)
                self.assertEqual(status, 1)
                self.assertNotIn("a completed exact receipt was verified", summary)
                self.api.responses[STATUS_PATH] = []
                self.elapsed = 0

    def test_adopted_ordinary_context_and_wrong_shared_link_are_refused(self) -> None:
        context = core.ordinary_status_name(fixtures.IMPLEMENTATION, 772)
        report = {"scope": "pull_request", "ordinary_receipt_context": context}
        self.publish(10, report, context=context)
        self.assertEqual(self.read(timeout=15)[0], 1)
        self.assertNotIn("actions/runs/10", self.api.read_paths)
        self.elapsed = 0
        self.publish(11, report)
        self.assertEqual(self.read(timeout=15)[0], 1)
        self.assertIn("actions/runs/11/artifacts?per_page=100", self.api.read_paths)

    def test_wrong_role_top_status_never_falls_through_to_older_exact_pass(self) -> None:
        self.publish(10, {"scope": "merge_group"})
        self.publish(20, {"scope": "pull_request"})
        status, _summary = self.read(timeout=15)
        self.assertEqual(status, 1)
        self.assertNotIn("actions/runs/10", self.api.read_paths)

    def test_genuine_late_queue_receipt_supersedes_incompatible_status(self) -> None:
        self.publish(20, {"scope": "pull_request"})
        status, summary = self.read(late_role={"scope": "merge_group"})
        self.assertIn("actions/runs/20", self.api.read_paths)
        self.assertEqual(status, 0)
        self.assertIn("Dependency policy passed on this graph.", summary)
        self.assertEqual(self.elapsed, 110)

    def test_late_ordinary_receipt_with_same_tuple_still_times_out(self) -> None:
        status, summary = self.read(late_role={"scope": "pull_request"})
        self.assertIn("actions/runs/30/artifacts?per_page=100", self.api.read_paths)
        self.assertEqual(status, 1)
        self.assertNotIn("a completed exact receipt was verified", summary)
        self.assertEqual(self.elapsed, 120)

    def test_distinct_historical_head_and_base_never_supply_queue_evidence(self) -> None:
        # Realistic protected squash has a different object from the old PR merge.
        self.publish(
            10,
            {"scope": "pull_request", "evidence_kind": recovery.HISTORICAL_REPORT},
            head="8" * 40,
            base="9" * 40,
        )
        self.assertEqual(self.read(timeout=15)[0], 1)
        self.assertNotIn("actions/runs/10", self.api.read_paths)

    def test_wrong_archive_candidate_and_missing_or_wrong_authority_fail_closed(self) -> None:
        other = "8" * 40
        self.publish(10, {"scope": "merge_group"}, head=other)
        self.api.responses[STATUS_PATH] = self.api.responses[
            f"commits/{other}/statuses?per_page=100"
        ]
        self.assertEqual(self.read(timeout=15)[0], 1)
        self.assertIn("actions/runs/10/artifacts?per_page=100", self.api.read_paths)
        self.elapsed = 0
        self.api.read_paths.clear()

        self.api.responses["actions/runs/10"] = fixtures.run_metadata(10, "9" * 40)
        self.assertEqual(self.read(timeout=15)[0], 1)
        self.assertNotIn("actions/runs/10/artifacts?per_page=100", self.api.read_paths)
        self.elapsed = 0

        del self.api.responses["actions/runs/10"]
        self.assertEqual(self.read(timeout=15)[0], 1)


if __name__ == "__main__":
    unittest.main()
