"""Independent adversarial examples for metadata-only eligibility and persistence."""

from __future__ import annotations

import base64
import contextlib
import io
import json
import lzma
import tempfile
import unittest
import zipfile
import zlib
from collections.abc import Callable
from contextlib import nullcontext
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from email.message import Message
from http.client import IncompleteRead
from itertools import count
from pathlib import Path
from typing import Any, Protocol
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError
from urllib.request import Request

from test_source_slot_parity import FIXTURES as SOURCE_SLOT_FIXTURES
from test_source_slot_parity import legacy_transform, replace_slots

from boxferry_ci import eligibility as subject
from boxferry_ci import recovery, retry_evidence, retry_selection

NOW = datetime(2026, 11, 3, 12, tzinfo=UTC)
BASE, HEAD, SOURCE, IMPLEMENTATION, TREE = (letter * 40 for letter in "abcef")
REPOSITORY = "Strukturpiloten/boxferry"


legacy_producer = patch.object(
    retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.LEGACY
)


def scheduled_page_fixture(
    repository: str, data: dict[str, Any], rows: list[dict[str, Any]]
) -> dict[str, Any]:
    variables = data["variables"]
    assert f"{variables['owner']}/{variables['name']}" == repository
    assert "states:[OPEN]" in data["query"]
    assert "orderBy:{field:CREATED_AT,direction:ASC}" in data["query"]
    edges = [
        {
            "cursor": f"fixture-{pr['number']}",
            "node": {
                "number": pr["number"],
                "state": "OPEN",
                "headRefOid": pr.get("head", {}).get("sha", "0" * 40),
                "headRefName": pr.get("head", {}).get("ref"),
                "repository": {"nameWithOwner": repository},
            },
        }
        for pr in sorted(rows, key=lambda pr: pr["number"])
    ]
    after = variables["after"]
    cursors = [edge["cursor"] for edge in edges]
    if after is not None and after not in cursors:
        return {
            "data": {"repository": None},
            "errors": [
                {
                    "type": "INVALID_CURSOR_ARGUMENTS",
                    "path": ["repository", "pullRequests", "edges"],
                }
            ],
        }
    start = 0 if after is None else cursors.index(after) + 1
    end = start + variables["first"]
    page = edges[start:end]
    return {
        "data": {
            "repository": {
                "nameWithOwner": repository,
                "pullRequests": {
                    "totalCount": len(edges),
                    "edges": page,
                    "pageInfo": {
                        "hasNextPage": end < len(edges),
                        "endCursor": page[-1]["cursor"] if page else None,
                    },
                },
            }
        }
    }


class API(subject.GitHub):
    def __init__(self, repository: str = REPOSITORY) -> None:
        super().__init__(repository, "not-a-real-token")
        self.responses: dict[str, Any] = {}
        self.posted: list[tuple[str, dict[str, Any]]] = []
        self.archives: dict[int, bytes] = {}
        self.graph: dict[str, Any] = {}
        self.requested: list[tuple[str, str]] = []
        self.read_paths: list[str] = []
        self.status_ids = count(1)
        self.status_clock = NOW

    def get(self, suffix: str) -> dict[str, Any]:
        self.read_paths.append(suffix)
        value = self.responses.get(suffix)
        if not isinstance(value, dict):
            raise subject.MissingResource(suffix)
        result = deepcopy(value)
        if "event" in result:
            result.setdefault("created_at", "2026-11-01T12:00:00Z")
            result.setdefault("updated_at", self.status_clock.isoformat())
        for run in result.get("workflow_runs", []):
            run.setdefault("created_at", "2026-11-01T12:00:00Z")
        return result

    def items(self, suffix: str) -> list[dict[str, Any]]:
        value = self.responses.get(suffix)
        if value is None and suffix.startswith("commits/") and "/statuses?" in suffix:
            return []
        if not isinstance(value, list):
            raise subject.MissingResource(suffix)
        if suffix.startswith("commits/") and "/statuses?" in suffix:
            for row in value[:100]:
                if isinstance(row, dict) and "id" not in row:
                    row["id"] = next(self.status_ids)
                if isinstance(row, dict):
                    row.setdefault("created_at", self.status_clock.isoformat())
        return deepcopy(value[:100] if "/statuses?" in suffix else value)

    def post(self, suffix: str, data: dict[str, Any]) -> object:
        self.posted.append((suffix, deepcopy(data)))
        if suffix.startswith("statuses/"):
            head = suffix.removeprefix("statuses/")
            path = f"commits/{head}/statuses?per_page=100"
            status = {
                **data,
                "creator": {"login": "github-actions[bot]"},
                "id": next(self.status_ids),
                "created_at": self.status_clock.isoformat(),
            }
            self.responses.setdefault(path, []).insert(0, status)
            return deepcopy(status)
        return None

    def request(self, method: str, path: str, data: dict[str, Any] | None = None) -> object:
        self.requested.append((method, path))
        if method == "GET" and path.startswith("/repos/Strukturpiloten/boxferry"):
            value = self.responses.get(path)
            if not isinstance(value, dict):
                raise subject.MissingResource(path)
            return deepcopy(value)
        if method != "POST" or path != "/graphql":
            raise AssertionError("unexpected request")
        if data and "pullRequests(first:" in data["query"]:
            rows = self.items("pulls?state=open&per_page=100&sort=updated&direction=desc")
            return scheduled_page_fixture(self.repository, data, rows)
        return deepcopy(self.graph)

    def artifact(self, artifact_id: int) -> bytes:
        return self.archives[artifact_id]

    def step_log(self, job_id: int, step: int) -> bytes:
        value = self.responses.get(f"actions/jobs/{job_id}/steps/{step}/logs")
        if not isinstance(value, bytes):
            raise subject.MissingResource("fixture has no exact step log")
        return value


def zip_state(value: dict[str, Any], name: str = subject.STATE_FILE) -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as output:
        output.writestr(name, json.dumps(value))
    return data.getvalue()


def run_metadata(
    run_id: int = 10, implementation: str = IMPLEMENTATION, *, repository: str = REPOSITORY
) -> dict[str, Any]:
    return {
        "id": run_id,
        "run_attempt": 1,
        "event": "schedule",
        "path": subject.WORKFLOW_PATH,
        "repository": {"full_name": repository},
        "head_sha": BASE,
        "head_branch": "main",
        "status": "completed",
        "conclusion": "success",
        "referenced_workflows": [
            {
                "path": f"{subject.SHARED_WORKFLOW_PATH}@{implementation}",
                "sha": implementation,
            }
        ],
    }


def state_payload(run_id: int = 10) -> dict[str, Any]:
    return {
        "schema": 1,
        "repository": REPOSITORY,
        "workflow_path": subject.WORKFLOW_PATH,
        "implementation_revision": IMPLEMENTATION,
        "run_id": run_id,
        "run_attempt": 1,
        "observed_at": NOW.isoformat(),
        "dependency_state": {
            "schema_version": 1,
            "first_seen": {"f" * 64: "2026-10-30T12:00:00Z"},
        },
        "reruns": {},
        "reports": {HEAD: {"status": "pass", "candidate_sha": HEAD, "base_sha": BASE}},
    }


def pr_metadata(
    number: int = 17, source_head: str = SOURCE, merge: str = HEAD, *, repository: str = REPOSITORY
) -> dict[str, Any]:
    return {
        "number": number,
        "state": "open",
        "mergeable": True,
        "merge_commit_sha": merge,
        "base": {"sha": BASE, "ref": "main", "repo": {"full_name": repository}},
        "head": {"sha": source_head, "repo": {"full_name": repository}},
        "title": "ci: maintain dependencies",
        "user": {"login": "renovate[bot]", "type": "Bot"},
    }


def upgrade_workflow(pin: str, script_pin: str = IMPLEMENTATION) -> bytes:
    """Expected fixture distinguishes owned pins from shell data using the same SHA."""
    shared = "Strukturpiloten/boxferry/.github/workflows/shared-rust-ci.yml"
    annotation = (
        "# renovate: datasource=github-digest depName=Strukturpiloten/boxferry "
        "currentValue=automation-v1"
    )
    return f"""---
name: CI
on:
  pull_request:
env:
  AUTOMATION_SHA: {pin}
jobs:
  rust:
    uses: {shared}@{pin} # automation-v1 interface v1
    with:
      automation_sha: {pin}
  plan:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@{"1" * 40} # v7.0.1
        with:
          repository: Strukturpiloten/boxferry
          {annotation}
          ref: {pin}
          path: _automation
      - uses: ./_automation/.github/actions/shared-source
        with:
          automation-sha: '{pin}'
      - name: Keep shell text unchanged
        env:
          AUTOMATION_SHA: "{pin}"
        run: |
          cat <<'YAML'
          env:
            AUTOMATION_SHA: {script_pin}
          uses: {shared}@{script_pin}
          YAML
""".encode()


def ci_run(run_id: int = 50, *, repository: str = REPOSITORY) -> dict[str, Any]:
    return {
        "id": run_id,
        "run_attempt": 1,
        "event": "pull_request",
        "name": "CI",
        "workflow_id": 34,
        "check_suite_id": run_id + 500,
        "path": ".github/workflows/ci.yml",
        "repository": {"full_name": repository},
        "head_repository": {"full_name": repository},
        "head_sha": SOURCE,
        "status": "completed",
        "conclusion": "failure",
        "referenced_workflows": [
            {"path": f"{recovery.READER_PATH}@{IMPLEMENTATION}", "sha": IMPLEMENTATION}
        ],
        "pull_requests": [
            {
                "number": 17,
                "head": {"sha": SOURCE},
                "base": {"sha": BASE},
            }
        ],
    }


class ProviderFixture(Protocol):
    repository: str
    responses: dict[str, Any]
    archives: dict[int, bytes]


def install_ordinary_provider(
    api: ProviderFixture, run: dict[str, Any], candidate: subject.Candidate
) -> None:
    """Use explicit fake Actions attempt, job, check and fixed reader log responses."""
    identifier = run["id"]
    api.responses[f"actions/runs/{identifier}"] = run
    api.responses[f"actions/runs/{identifier}/attempts/1"] = run
    api.responses[f"actions/workflows/{run['path'].rsplit('/', 1)[-1]}"] = {
        "id": run["workflow_id"],
        "path": run["path"],
    }
    endpoint = f"actions/runs/{identifier}/attempts/1/jobs?per_page=100"
    records: dict[str, Any] | None = api.responses.get(endpoint)
    if records is None:
        records = {
            "total_count": 3,
            "jobs": [
                {
                    "name": "Dependency eligibility / Dependency eligibility",
                    "status": "completed",
                    "conclusion": "failure",
                },
                {"name": "Required CI", "status": "completed", "conclusion": "failure"},
                {"name": "Rust quality", "status": "completed", "conclusion": "success"},
            ],
        }
        api.responses[endpoint] = records
    jobs: list[dict[str, Any]] = records["jobs"]
    finished = subject.utc(run.get("created_at", NOW.isoformat())) + timedelta(minutes=3)
    observed = finished - timedelta(minutes=1)
    retry = observed + timedelta(hours=71)
    reader = next(
        item["sha"]
        for item in run["referenced_workflows"]
        if item["path"].startswith(recovery.READER_PATH)
    )
    wait_run, artifact = 1000000 + identifier, 2000000 + identifier
    waiting = {
        "status": "waiting",
        "candidate_sha": candidate.head,
        "base_sha": candidate.base,
        "source_head_sha": candidate.source_head,
        "pull_request": candidate.number,
        "scope": "pull_request",
        "retry_at": retry.isoformat(),
        "results": [
            {
                "status": "waiting",
                "reason": "72-hour publication or artifact observation hold",
                "age_evidence": "registry-publication",
                "retry_eligible": True,
                "evidence_at": (observed - timedelta(hours=1)).isoformat(),
                "retry_at": retry.isoformat(),
            }
        ],
    }
    api.responses[f"actions/runs/{wait_run}"] = {
        **run_metadata(wait_run, reader),
        "repository": {"full_name": api.repository},
        "head_sha": candidate.base,
        "run_attempt": 1,
        "updated_at": observed.isoformat(),
    }
    api.responses.setdefault(f"compare/{candidate.base}...main", {"status": "identical"})
    api.archives[artifact] = zip_state(
        {
            **state_payload(wait_run),
            "repository": api.repository,
            "implementation_revision": reader,
            "observed_at": observed.isoformat(),
            "reports": {candidate.head: waiting},
        }
    )
    api.responses[f"actions/runs/{wait_run}/artifacts?per_page=100"] = {
        "total_count": 1,
        "artifacts": [
            {
                "id": artifact,
                "name": subject.ARTIFACT_NAME,
                "expired": False,
                "size_in_bytes": len(api.archives[artifact]),
            }
        ],
    }
    for offset, job in enumerate(jobs):
        check_id = identifier * 16 + offset - 1
        if job["name"] == "Lockfile release age":
            job["name"] = "Dependency eligibility / Dependency eligibility"
        job.update(
            id=check_id,
            run_id=identifier,
            run_attempt=1,
            head_sha=candidate.source_head,
            workflow_name=run["name"],
            check_run_url=f"https://api.github.com/repos/{api.repository}/check-runs/{check_id}",
            steps=[
                {
                    "number": 10,
                    "status": "completed",
                    "conclusion": "success",
                    "name": "Record a bounded candidate hint for the trusted service",
                }
            ],
        )
        api.responses[f"actions/jobs/{check_id}"] = job
        api.responses[f"check-runs/{check_id}"] = {
            "id": check_id,
            "name": job["name"],
            "head_sha": candidate.source_head,
            "status": job["status"],
            "conclusion": job["conclusion"],
            "app": {"id": 15368, "slug": "github-actions"},
            "check_suite": {"id": run["check_suite_id"]},
            "details_url": f"https://github.com/{api.repository}/actions/runs/{identifier}/job/{check_id}",
        }
        env = {
            "CANDIDATE": candidate.head,
            "BASE": candidate.base,
            "SOURCE": candidate.source_head,
            "PR": candidate.number,
        }
        api.responses[f"actions/jobs/{check_id}/steps/10/logs"] = "".join(
            f"2026-12-07T16:34:35.0Z   HINT_{key}: {value}\n" for key, value in env.items()
        ).encode()
        if job["name"] in (retry_evidence.AGE_JOB, "Required CI"):
            is_reader = job["name"] == retry_evidence.AGE_JOB
            if is_reader:
                job["steps"].append(
                    {
                        "number": 11,
                        "status": "completed",
                        "conclusion": "success",
                        "name": retry_evidence.HINT_STEPS[1],
                    }
                )
            job["steps"].append(
                {
                    "number": 12,
                    "status": "completed",
                    "conclusion": "failure",
                    "name": retry_evidence.AGE_STEP if is_reader else retry_evidence.GATE_STEPS[0],
                    "completed_at": finished.isoformat(),
                }
            )
            if is_reader:
                body = retry_evidence.HOLD_MARKER + json.dumps(
                    {
                        "repository": api.repository,
                        "run_id": identifier,
                        "run_attempt": 1,
                        "reader": reader,
                        "service_run_id": wait_run,
                        "service_run_attempt": 1,
                        "candidate_sha": candidate.head,
                        "base_sha": candidate.base,
                        "source_head_sha": candidate.source_head,
                        "pull_request": candidate.number,
                        "digest": retry_evidence.report_digest(waiting),
                    }
                )
            else:
                body = json.dumps(
                    {
                        "schema": 1,
                        "stage": "gate",
                        "status": "failed",
                        "cause": "selected lockfile-release-age concluded failure",
                    }
                )
            api.responses[f"actions/jobs/{check_id}/steps/12/logs"] = (
                f"2026-12-07T16:34:35.0Z {body}\n".encode()
            )
    api.responses["rules/branches/main?per_page=100&page=1"] = [
        {
            "type": "merge_queue",
            "ruleset_id": 83,
            "parameters": {
                "grouping_strategy": "ALLGREEN",
                "max_entries_to_build": 1,
                "max_entries_to_merge": 1,
            },
        },
        {
            "type": "required_status_checks",
            "ruleset_id": 83,
            "parameters": {
                "required_status_checks": [{"context": "Required CI"}],
            },
        },
    ]


class EligibilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.install_eligibility_fixture(REPOSITORY)

    def install_eligibility_fixture(self, repository: str) -> None:
        verifier = patch("boxferry_ci.queue_tree.verify_queue_tree")
        self.tree_proof = verifier.start()
        self.addCleanup(verifier.stop)
        # These existing tests own eligibility/receipt decisions. The checkpoint
        # protocol has its own independent matrix and real-service integration suite.
        context_patch = patch.object(
            recovery,
            "service_context",
            side_effect=lambda api, current, previous, implementation, branch, now, **kwargs: (
                recovery.ServiceContext(
                    previous,
                    {
                        "protocol": 1,
                        "floor": now.isoformat(),
                        "service_created_at": now.isoformat(),
                        "authority": True,
                        "fence": None,
                        "pending": [],
                    },
                    now,
                    current["id"],
                    current["run_attempt"],
                    True,
                    True,
                )
            ),
        )
        effect_patch = patch.object(recovery, "require_effect")
        context_patch.start()
        effect_patch.start()
        self.addCleanup(context_patch.stop)
        self.addCleanup(effect_patch.stop)
        self.api = API(repository)
        self.api.responses[""] = {"default_branch": "main"}
        self.api.responses[f"compare/{BASE}...main"] = {"status": "ahead"}
        self.api.responses["pulls/17"] = pr_metadata(repository=repository)
        self.api.responses["git/ref/heads/main"] = {
            "ref": "refs/heads/main",
            "object": {"type": "commit", "sha": BASE},
        }
        self.bind_merge(HEAD)
        self.candidate = subject.Candidate(
            BASE, HEAD, 17, SOURCE, "renovate[bot]", "Bot", "pull_request"
        )
        self.api.responses["actions/runs/50"] = ci_run(repository=repository)
        self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"] = {
            "total_count": 3,
            "jobs": [
                {"name": "Lockfile release age", "status": "completed", "conclusion": "failure"},
                {"name": "Required CI", "status": "completed", "conclusion": "failure"},
                {"name": "Rust quality", "status": "completed", "conclusion": "success"},
            ],
        }
        self.api.responses["actions/runs/50/artifacts?per_page=100"] = {
            "total_count": 0,
            "artifacts": [],
        }
        install_ordinary_provider(self.api, self.api.responses["actions/runs/50"], self.candidate)

    def bind_merge(
        self, head: str, *, base: str = BASE, source: str = SOURCE, tree: str = TREE
    ) -> None:
        self.api.responses[f"compare/{base}...{head}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": base},
        }
        self.api.responses[f"compare/{source}...{head}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": source},
        }
        self.api.responses[f"git/commits/{head}"] = {"tree": {"sha": tree}}

    def install_artifact(self, value: dict[str, Any] | None = None) -> None:
        self.api.responses["actions/runs/10"] = run_metadata()
        self.api.responses["actions/runs/10/artifacts?per_page=100"] = {
            "total_count": 1,
            "artifacts": [
                {"id": 100, "name": subject.ARTIFACT_NAME, "expired": False, "size_in_bytes": 500}
            ],
        }
        self.api.archives[100] = zip_state(value or state_payload())

    def visible_pass(self, head: str, run_id: int) -> None:
        self.api.responses[f"commits/{head}/statuses?per_page=100"] = [
            {
                "context": subject.STATUS_CONTEXT,
                "state": "success",
                "target_url": f"https://github.com/{self.api.repository}/actions/runs/{run_id}",
                "creator": {"login": "github-actions[bot]"},
            }
        ]

    def test_historical_default_branch_state_survives_main_advancement(self) -> None:
        self.assertTrue(subject.trusted_run(self.api, run_metadata(), IMPLEMENTATION, "main"))
        self.api.responses[f"compare/{BASE}...main"] = {"status": "diverged"}
        self.assertFalse(subject.trusted_run(self.api, run_metadata(), IMPLEMENTATION, "main"))

    def test_candidate_or_foreign_or_wrong_pin_runs_cannot_seed_first_seen(self) -> None:
        for key, value in (
            ("event", "pull_request"),
            ("head_branch", "candidate"),
            ("path", ".github/workflows/ci.yml"),
            ("repository", {"full_name": "attacker/boxferry"}),
            ("conclusion", "failure"),
            ("referenced_workflows", []),
            (
                "referenced_workflows",
                [
                    {
                        "path": f"{subject.SHARED_WORKFLOW_PATH}@main",
                        "sha": IMPLEMENTATION,
                    }
                ],
            ),
        ):
            run = run_metadata()
            run[key] = value
            with self.subTest(key=key, value=value):
                self.assertFalse(subject.trusted_run(self.api, run, IMPLEMENTATION, "main"))

    def test_prior_state_restoration_uses_only_verified_service_artifact(self) -> None:
        self.install_artifact(dict(state_payload(), scan_cursor=17, scan_after="fixture-17"))
        self.api.responses[
            "actions/workflows/dependency-eligibility.yml/runs?per_page=30&status=success"
        ] = {
            "workflow_runs": [{"id": 10}],
        }
        state = subject.previous_state(self.api, IMPLEMENTATION, "main", NOW)
        self.assertIsNotNone(state)
        assert state is not None
        self.assertEqual(state["dependency_state"]["first_seen"]["f" * 64], "2026-10-30T12:00:00Z")
        self.assertEqual((state["scan_cursor"], state["scan_after"]), (17, "fixture-17"))
        self.api.responses["actions/runs/10"]["event"] = "pull_request"
        self.assertIsNone(subject.previous_state(self.api, IMPLEMENTATION, "main", NOW))

    def historical_state(self, source: str = "d" * 40) -> dict[str, Any]:
        value = state_payload()
        value["implementation_revision"] = source
        value["reruns"] = {HEAD: 50}
        value["scan_cursor"] = 17
        value["scan_after"] = "fixture-17"
        value["dependency_state"]["unrecognized_old_policy"] = "must not migrate"
        self.install_artifact(value)
        self.api.responses["actions/runs/10"] = run_metadata(implementation=source)
        self.api.responses[
            "actions/workflows/dependency-eligibility.yml/runs?per_page=30&status=success"
        ] = {"workflow_runs": [{"id": 10}]}
        self.api.responses[
            f"/repos/Strukturpiloten/boxferry/compare/{source}...{IMPLEMENTATION}"
        ] = {
            "status": "ahead",
            "merge_base_commit": {"sha": source},
        }
        return value

    def test_shared_pin_upgrade_preserves_age_and_exact_spends_without_receipt_authority(
        self,
    ) -> None:
        original = self.historical_state()
        restored = subject.previous_state(self.api, IMPLEMENTATION, "main", NOW)
        self.assertIsNotNone(restored)
        assert restored is not None
        self.assertEqual(
            restored["dependency_state"],
            {
                "schema_version": 1,
                "first_seen": {"f" * 64: "2026-10-30T12:00:00Z"},
            },
        )
        self.assertEqual(restored["reports"], {})
        self.assertEqual(restored["reruns"], {HEAD: 50})
        self.assertEqual(restored["scan_cursor"], 0)
        self.assertNotIn("scan_after", restored)
        self.assertTrue(restored["observations_migrated"])
        self.assertEqual(restored["implementation_revision"], "d" * 40)
        self.assertEqual(original["reruns"], {HEAD: 50})
        # The same completed source observations survive another compatible pin
        # upgrade; their first-seen instant is not replaced with this run's time.
        next_implementation = "9" * 40
        self.api.responses[
            f"/repos/Strukturpiloten/boxferry/compare/{'d' * 40}...{next_implementation}"
        ] = {
            "status": "ahead",
            "merge_base_commit": {"sha": "d" * 40},
        }
        migrated_again = subject.previous_state(self.api, next_implementation, "main", NOW)
        assert migrated_again is not None
        self.assertEqual(migrated_again["dependency_state"], restored["dependency_state"])
        self.assertEqual(migrated_again["reruns"], restored["reruns"])
        self.api.responses["actions/runs/10"]["run_attempt"] = 2
        mismatched = subject.previous_state(self.api, IMPLEMENTATION, "main", NOW)
        assert mismatched is not None
        self.assertEqual(mismatched["reruns"], {})
        self.assertTrue(mismatched["observations_migrated"])

    def test_shared_source_ancestry_is_proved_in_boxferry_not_the_consumer(self) -> None:
        original = self.historical_state()
        consumer = "Strukturpiloten/quadlet-lens"
        self.api.repository = consumer
        self.api.responses["actions/runs/10"]["repository"]["full_name"] = consumer
        original["repository"] = consumer
        self.api.archives[100] = zip_state(original)
        self.assertIsNotNone(subject.previous_state(self.api, IMPLEMENTATION, "main", NOW))
        self.assertIn(
            ("GET", f"/repos/Strukturpiloten/boxferry/compare/{'d' * 40}...{IMPLEMENTATION}"),
            self.api.requested,
        )
        self.assertFalse(any("quadlet-lens/compare/" in path for _, path in self.api.requested))

    def test_unrelated_future_and_malformed_shared_source_proofs_reject_migration(self) -> None:
        self.historical_state()
        endpoint = f"/repos/Strukturpiloten/boxferry/compare/{'d' * 40}...{IMPLEMENTATION}"
        for comparison in (
            {"status": "diverged", "merge_base_commit": {"sha": "a" * 40}},
            {"status": "behind", "merge_base_commit": {"sha": IMPLEMENTATION}},
            {"status": "ahead", "merge_base_commit": {"sha": "a" * 40}},
            {"status": "ahead", "merge_base_commit": None},
        ):
            self.api.responses[endpoint] = comparison
            with self.subTest(comparison=comparison):
                self.assertIsNone(subject.previous_state(self.api, IMPLEMENTATION, "main", NOW))
        del self.api.responses[endpoint]
        self.assertIsNone(subject.previous_state(self.api, IMPLEMENTATION, "main", NOW))

    def test_only_git_owned_canonical_full_sha_reference_can_migrate_age(self) -> None:
        self.historical_state()
        for references in (
            [{"path": f"{subject.SHARED_WORKFLOW_PATH}@main", "sha": "d" * 40}],
            [
                {
                    "path": (
                        "attacker/fork/.github/workflows/"
                        f"shared-dependency-eligibility.yml@{'d' * 40}"
                    ),
                    "sha": "d" * 40,
                }
            ],
            [{"path": f"{subject.SHARED_WORKFLOW_PATH}@{'d' * 40}", "sha": IMPLEMENTATION}],
            [{"path": f"{subject.SHARED_WORKFLOW_PATH}@{'d' * 39}", "sha": "d" * 39}],
            [
                {"path": f"{subject.SHARED_WORKFLOW_PATH}@{'d' * 40}", "sha": "d" * 40},
                {"path": f"{subject.SHARED_WORKFLOW_PATH}@{IMPLEMENTATION}", "sha": IMPLEMENTATION},
            ],
        ):
            self.api.responses["actions/runs/10"]["referenced_workflows"] = references
            with self.subTest(references=references):
                self.assertIsNone(subject.previous_state(self.api, IMPLEMENTATION, "main", NOW))

    def test_cross_pin_age_artifact_must_match_derived_source_and_compatible_schema(self) -> None:
        original = self.historical_state()
        for mutation in (
            lambda value: value.update(implementation_revision=IMPLEMENTATION),
            lambda value: value.update(schema=2),
            lambda value: value.update(schema=True),
            lambda value: value["dependency_state"].update(schema_version=2),
            lambda value: value["dependency_state"].update(schema_version=True),
            lambda value: value.update(observed_at="2099-01-01T00:00:00Z"),
            lambda value: value["dependency_state"]["first_seen"].update(
                {"f" * 64: "2099-01-01T00:00:00Z"}
            ),
        ):
            value = deepcopy(original)
            mutation(value)
            self.api.archives[100] = zip_state(value)
            self.assertIsNone(subject.previous_state(self.api, IMPLEMENTATION, "main", NOW))

    def test_ancestor_reports_never_become_current_checker_or_retry_authority(self) -> None:
        self.historical_state()
        self.api.responses["actions/runs/11"] = run_metadata(11)
        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
            {"number": 17}
        ]
        self.api.responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": []
        }
        observed: list[dict[str, Any]] = []

        def current_checker(
            api: subject.GitHub, candidate: subject.Candidate, state: dict[str, Any], now: datetime
        ) -> dict[str, Any]:
            observed.append(deepcopy(state))
            return {
                "status": "failure",
                "candidate_sha": HEAD,
                "base_sha": BASE,
                "source_head_sha": SOURCE,
                "pull_request": 17,
                "scope": "pull_request",
                "state": state,
            }

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(subject, "evaluate", side_effect=current_checker),
            patch.object(subject, "rerun_ready") as retry,
        ):
            payload = subject.service(
                self.api,
                event_name="schedule",
                event={},
                implementation=IMPLEMENTATION,
                run_id=11,
                output=Path(temporary) / subject.STATE_FILE,
                now=NOW,
            )
        self.assertEqual(
            observed, [{"schema_version": 1, "first_seen": {"f" * 64: "2026-10-30T12:00:00Z"}}]
        )
        self.assertEqual(payload["reports"][HEAD]["status"], "failure")
        self.assertEqual(payload["reruns"], {HEAD: 50})
        self.assertEqual(payload["implementation_revision"], IMPLEMENTATION)
        self.assertTrue(payload["state_source"].startswith("trusted-age-observations:10@"))
        self.assertEqual(self.api.posted[-1][1]["state"], "failure")
        retry.assert_not_called()

    def test_ancestor_receipt_cannot_authorize_current_waiter_without_reevaluation(self) -> None:
        self.historical_state()
        self.api.responses[f"commits/{HEAD}/statuses?per_page=100"] = [
            {
                "context": subject.STATUS_CONTEXT,
                "state": "success",
                "creator": {"login": "github-actions[bot]"},
                "target_url": f"https://github.com/{REPOSITORY}/actions/runs/10",
            }
        ]
        self.assertIsNone(
            subject.candidate_receipt(
                self.api, HEAD, IMPLEMENTATION, "main", NOW, expected_base_sha=BASE
            )
        )

    def test_pull_request_target_is_neither_execution_nor_historical_state_source(self) -> None:
        self.historical_state()
        self.api.responses["actions/runs/10"]["event"] = "pull_request_target"
        self.assertIsNone(subject.previous_state(self.api, IMPLEMENTATION, "main", NOW))
        self.assertNotIn("pull_request_target", subject.ALLOWED_EVENTS)
        with self.assertRaises(subject.EligibilityError):
            subject.service(
                self.api,
                event_name="pull_request_target",
                event={"number": 17},
                implementation=IMPLEMENTATION,
                run_id=10,
                output=Path("unused"),
                now=NOW,
            )

    def test_invalid_or_lost_state_conservatively_reobserves(self) -> None:
        self.install_artifact()
        self.api.responses[
            "actions/workflows/dependency-eligibility.yml/runs?per_page=30&status=success"
        ] = {
            "workflow_runs": [{"id": 10}],
        }
        self.api.archives[100] = zip_state(state_payload(), "../../first-seen.json")
        self.assertIsNone(subject.previous_state(self.api, IMPLEMENTATION, "main", NOW))

    def test_state_provenance_future_times_and_unbounded_maps_fail(self) -> None:
        for mutate in (
            lambda value: value.update(run_id=99),
            lambda value: value.update(implementation_revision="0" * 40),
            lambda value: value.update(observed_at="2099-01-01T00:00:00Z"),
            lambda value: value["dependency_state"]["first_seen"].update(
                {"f" * 64: "2026-11-04T00:00:00Z"}
            ),
            lambda value: value["dependency_state"]["first_seen"].update(
                {"mutable-name": NOW.isoformat()}
            ),
            lambda value: value.update(reruns={HEAD: "not-an-integer"}),
        ):
            value = state_payload()
            mutate(value)
            with self.assertRaises(subject.EligibilityError):
                subject.validate_state(
                    value, repository=REPOSITORY, run_id=10, implementation=IMPLEMENTATION, now=NOW
                )

    def test_artifact_archive_must_contain_exactly_the_state_file(self) -> None:
        for raw in (
            b"not a zip",
            zip_state({}, "/absolute.json"),
            zip_state({}, "nested/eligibility-state.json"),
        ):
            with self.assertRaises(subject.EligibilityError):
                subject.decode_artifact(raw)
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w") as archive:
            archive.writestr(subject.STATE_FILE, "{}")
            archive.writestr("extra", "{}")
        with self.assertRaises(subject.EligibilityError):
            subject.decode_artifact(raw.getvalue())

    def test_prior_state_archive_enforces_the_same_object_and_array_depth(self) -> None:
        value = state_payload()
        self.install_artifact(value)
        self.api.responses[
            "actions/workflows/dependency-eligibility.yml/runs?per_page=30&status=success"
        ] = {"workflow_runs": [{"id": 10}]}
        prefix = json.dumps(value)[:-1] + ', "illustrative_metadata": '
        leaf = json.dumps('文字 \\ " [ ] { }', ensure_ascii=False)
        for opening, closing in [('{"entry":', "}"), ("[", "]")]:
            for depth in (960, 961):
                # Count the root state object as one of the nested containers.
                with self.subTest(container=opening, depth=depth):
                    body = prefix + opening * (depth - 1) + leaf + closing * (depth - 1) + "}"
                    raw = io.BytesIO()
                    with zipfile.ZipFile(raw, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                        archive.writestr(subject.STATE_FILE, body)
                    self.api.archives[100] = raw.getvalue()
                    if depth == 960:
                        state = subject.previous_state(self.api, IMPLEMENTATION, "main", NOW)
                        assert state is not None
                        self.assertEqual(state["dependency_state"], value["dependency_state"])
                    else:
                        with self.assertRaisesRegex(
                            subject.EligibilityError,
                            "trusted artifact JSON exceeds supported nesting depth",
                        ):
                            subject.previous_run_state(
                                self.api, 10, IMPLEMENTATION, "main", NOW, history=None
                            )

    def test_artifact_decoder_reports_a_native_recursion_error(self) -> None:
        raw = zip_state(state_payload())
        with (
            patch.object(json.JSONDecoder, "raw_decode", side_effect=RecursionError),
            self.assertRaisesRegex(
                subject.EligibilityError, "trusted artifact JSON exceeds supported nesting depth"
            ),
        ):
            subject.decode_artifact(raw)

    def test_pr_candidate_uses_authoritative_synthetic_merge_not_author_claim(self) -> None:
        candidate = subject.pr_candidate(self.api, 17)
        self.assertEqual(candidate.head, HEAD)
        self.assertEqual(candidate.source_head, SOURCE)
        self.assertEqual(candidate.actor_login, "renovate[bot]")
        self.api.responses["pulls/17"] = {**pr_metadata(), "mergeable": None}
        with self.assertRaises(subject.CandidateComputationPending):
            subject.pr_candidate(self.api, 17)
        for key, value in (("state", "closed"), ("merge_commit_sha", "main")):
            self.api.responses["pulls/17"] = {**pr_metadata(), key: value}
            with self.assertRaises(subject.EligibilityError):
                subject.pr_candidate(self.api, 17)

    def test_live_target_ref_replaces_old_rest_base_and_excludes_intervening_prose(self) -> None:
        old_rest_base = "0" * 40
        self.api.responses["pulls/17"]["base"]["sha"] = old_rest_base
        current_delta = f"compare/{BASE}...{HEAD}?per_page=100"
        old_delta = f"compare/{old_rest_base}...{HEAD}?per_page=100"
        self.api.responses[current_delta] = {
            "merge_base_commit": {"sha": BASE},
            "files": [{"filename": "Cargo.toml"}, {"filename": "Cargo.lock"}],
        }
        self.api.responses[old_delta] = {
            "merge_base_commit": {"sha": old_rest_base},
            "files": [
                {"filename": "docs/public/main-note.md"},
                {"filename": "Cargo.toml"},
                {"filename": "Cargo.lock"},
            ],
        }
        candidate = subject.pr_candidate(self.api, 17)
        self.assertEqual(candidate.base, BASE)
        self.assertEqual(candidate.head, HEAD)
        self.assertEqual(subject.changed_paths(self.api, candidate), ["Cargo.lock", "Cargo.toml"])
        self.assertNotIn(old_delta, self.api.read_paths)
        self.assertIn(f"compare/{BASE}...{HEAD}", self.api.read_paths)
        self.assertIn(f"compare/{SOURCE}...{HEAD}", self.api.read_paths)

    def test_target_branch_moving_during_pr_verification_requires_retry(self) -> None:
        get = self.api.get
        calls = 0

        def moving(suffix: str) -> dict[str, Any]:
            nonlocal calls
            if suffix == "git/ref/heads/main":
                calls += 1
                return {
                    "ref": "refs/heads/main",
                    "object": {"type": "commit", "sha": BASE if calls == 1 else "9" * 40},
                }
            return get(suffix)

        with patch.object(self.api, "get", side_effect=moving):
            with self.assertRaisesRegex(subject.EligibilityError, "target branch moved"):
                subject.pr_candidate(self.api, 17)

    def test_source_or_synthetic_merge_recalculation_during_readback_requires_retry(self) -> None:
        get = self.api.get
        for change in ("source", "merge"):
            calls = 0

            def moving(suffix: str, change: str = change) -> dict[str, Any]:
                nonlocal calls
                value = get(suffix)
                if suffix == "pulls/17":
                    calls += 1
                    if calls == 2:
                        if change == "source":
                            value["head"]["sha"] = "9" * 40
                        else:
                            value["merge_commit_sha"] = "9" * 40
                return value

            with patch.object(self.api, "get", side_effect=moving):
                with (
                    self.subTest(change=change),
                    self.assertRaisesRegex(subject.EligibilityError, "changed during verification"),
                ):
                    subject.pr_candidate(self.api, 17)

    def test_stale_synthetic_merge_must_include_both_live_target_and_source(self) -> None:
        for ancestor in (BASE, SOURCE):
            self.bind_merge(HEAD)
            self.api.responses[f"compare/{ancestor}...{HEAD}"] = {
                "status": "diverged",
                "merge_base_commit": {"sha": "0" * 40},
            }
            with (
                self.subTest(ancestor=ancestor),
                self.assertRaisesRegex(subject.EligibilityError, "not an ancestor"),
            ):
                subject.pr_candidate(self.api, 17)

    def test_fixed_target_ref_endpoint_verifies_ref_identity_and_encodes_branch(self) -> None:
        self.api.responses["pulls/17"]["base"]["ref"] = "release/next"
        self.api.responses["git/ref/heads/release%2Fnext"] = {
            "ref": "refs/heads/release/next",
            "object": {"type": "commit", "sha": BASE},
        }
        self.assertEqual(subject.pr_candidate(self.api, 17).base, BASE)
        self.assertIn("git/ref/heads/release%2Fnext", self.api.read_paths)
        self.api.responses["git/ref/heads/release%2Fnext"]["object"]["type"] = "tag"
        with self.assertRaisesRegex(subject.EligibilityError, "expected branch commit"):
            subject.pr_candidate(self.api, 17)

    def test_still_current_repeats_live_target_and_source_proofs(self) -> None:
        candidate = subject.pr_candidate(self.api, 17)
        self.api.responses["git/ref/heads/main"]["object"]["sha"] = "9" * 40
        self.assertFalse(subject.still_current(self.api, candidate, "main"))

    def queue(self, nodes: list[dict[str, Any]]) -> None:
        self.api.graph = {
            "data": {
                "repository": {
                    "mergeQueue": {
                        "entries": {
                            "totalCount": len(nodes),
                            "nodes": nodes,
                        }
                    }
                }
            }
        }
        self.api.responses["rules/branches/main?per_page=100&page=1"] = [self.queue_rule()]
        self.api.responses[f"compare/main...{HEAD}"] = {"merge_base_commit": {"sha": BASE}}

    def queue_rule(self) -> dict[str, Any]:
        return {
            "type": "merge_queue",
            "parameters": {"max_entries_to_build": 1, "max_entries_to_merge": 1},
        }

    def node(self, number: int = 17, head: str = HEAD, source: str = SOURCE) -> dict[str, Any]:
        return {
            "baseCommit": {"oid": BASE},
            "headCommit": {"oid": head},
            "pullRequest": {"number": number, "headRefOid": source},
        }

    def test_queue_preserves_exact_original_bot_author_and_firstparty_context(self) -> None:
        self.queue([self.node()])
        candidate = subject.queue_candidate(self.api, HEAD, "main")
        self.assertEqual(candidate.actor_login, "renovate[bot]")
        self.assertEqual(candidate.scope, "merge_group")
        self.assertEqual(candidate.source_head, SOURCE)

    def test_queue_node_base_uses_current_target_despite_old_pr_rest_base(self) -> None:
        self.api.responses["pulls/17"]["base"]["sha"] = "0" * 40
        self.queue([self.node()])
        candidate = subject.queue_candidate(self.api, HEAD, "main")
        self.assertEqual(candidate.base, BASE)
        self.assertEqual(candidate.source_head, SOURCE)
        self.assertEqual(candidate.actor_login, "renovate[bot]")
        self.assertNotIn(f"compare/main...{HEAD}", self.api.read_paths)

    def test_queue_target_ref_moves_after_pr_verification_requires_retry(self) -> None:
        self.queue([self.node()])
        get = self.api.get
        calls = 0

        def moving(suffix: str) -> dict[str, Any]:
            nonlocal calls
            if suffix == "git/ref/heads/main":
                calls += 1
                return {
                    "ref": "refs/heads/main",
                    "object": {"type": "commit", "sha": BASE if calls < 2 else "9" * 40},
                }
            return get(suffix)

        with patch.object(self.api, "get", side_effect=moving):
            with self.assertRaisesRegex(subject.EligibilityError, "queue target branch moved"):
                subject.queue_candidate(self.api, HEAD, "main")

    def test_current_queue_ignores_stale_independent_pr_synthetic_tree(self) -> None:
        self.queue([self.node()])
        merge = "7" * 40
        self.api.responses["pulls/17"]["merge_commit_sha"] = merge
        self.bind_merge(merge, tree="8" * 40)
        self.assertEqual(subject.queue_candidate(self.api, HEAD, "main").number, 17)
        self.tree_proof.assert_called_once_with(
            REPOSITORY, BASE, SOURCE, HEAD, deadline=self.api.deadline - 30
        )
        self.assertNotIn(f"git/commits/{merge}", self.api.read_paths)

    def test_current_queue_source_marker_uses_independent_actual_tested_tree(self) -> None:
        merge = "7" * 40
        self.queue([self.node(head=SOURCE)])
        self.api.responses["pulls/17"]["merge_commit_sha"] = merge
        self.api.responses[f"compare/{BASE}...{merge}"] = {
            "status": "diverged",
            "merge_base_commit": {"sha": "0" * 40},
        }
        candidate = subject.queue_candidate(self.api, HEAD, "main")
        self.assertEqual(
            (candidate.head, candidate.source_head, candidate.title),
            (HEAD, SOURCE, "ci: maintain dependencies"),
        )
        self.tree_proof.assert_called_once_with(
            REPOSITORY, BASE, SOURCE, HEAD, deadline=self.api.deadline - 30
        )
        self.assertNotIn(f"compare/{BASE}...{merge}", self.api.read_paths)

    def test_current_queue_rejects_every_moving_authoritative_identity(self) -> None:
        for movement in (
            "head",
            "title",
            "author",
            "source-repo",
            "target-ref",
            "base",
            "queue",
            "protection",
        ):
            with self.subTest(movement=movement):
                self.setUp()
                self.queue([self.node(head=SOURCE)])

                def mutate(*_args: object, movement: str = movement, **_kwargs: object) -> None:
                    pull = self.api.responses["pulls/17"]
                    if movement == "head":
                        pull["head"]["sha"] = "9" * 40
                    elif movement == "title":
                        pull["title"] = "feat!: changed SemVer intent"
                    elif movement == "author":
                        pull["user"]["login"] = "different-bot"
                    elif movement == "source-repo":
                        pull["head"]["repo"]["full_name"] = "attacker/fork"
                    elif movement == "target-ref":
                        pull["base"]["ref"] = "another-target"
                    elif movement == "base":
                        self.api.responses["git/ref/heads/main"]["object"]["sha"] = "9" * 40
                    elif movement == "queue":
                        self.api.graph["data"]["repository"]["mergeQueue"]["entries"]["nodes"][0][
                            "headCommit"
                        ]["oid"] = "9" * 40
                    else:
                        self.api.responses["rules/branches/main?per_page=100&page=1"][0][
                            "parameters"
                        ]["max_entries_to_merge"] = 2

                self.tree_proof.side_effect = mutate
                with self.assertRaises(subject.EligibilityError):
                    subject.queue_candidate(self.api, HEAD, "main")

    def test_current_queue_rejects_foreign_or_invalid_pr_identity_before_objects(self) -> None:
        for field in ("source", "target", "author", "number", "title"):
            with self.subTest(field=field):
                self.setUp()
                self.queue([self.node()])
                pull = self.api.responses["pulls/17"]
                if field == "source":
                    pull["head"]["repo"]["full_name"] = "attacker/fork"
                elif field == "target":
                    pull["base"]["repo"]["full_name"] = "attacker/fork"
                elif field == "author":
                    pull["user"]["type"] = "Organization"
                elif field == "number":
                    pull["number"] = 18
                else:
                    pull["title"] = "private\n::error::untrusted"
                with self.assertRaises(subject.EligibilityError):
                    subject.queue_candidate(self.api, HEAD, "main")
                self.tree_proof.assert_not_called()

    def test_current_queue_tree_failure_and_expired_budget_never_use_legacy_fallback(self) -> None:
        from boxferry_ci.queue_tree import QueueTreeError

        self.queue([self.node(head=SOURCE)])
        self.tree_proof.side_effect = QueueTreeError("queue candidate tree differs")
        with self.assertRaisesRegex(subject.EligibilityError, "tree differs"):
            subject.queue_candidate(self.api, HEAD, "main")
        self.assertNotIn(f"git/commits/{HEAD}", self.api.read_paths)
        self.tree_proof.reset_mock(side_effect=True)
        self.api.deadline = subject.time.monotonic() + 10
        with self.assertRaisesRegex(subject.EligibilityError, "remaining metadata time budget"):
            subject.queue_candidate(self.api, HEAD, "main")
        self.tree_proof.assert_not_called()

    def test_exact_queue_marker_preferred_over_waiting_h_markers(self) -> None:
        self.queue([self.node(), self.node(18, head="7" * 40, source="7" * 40)])
        with patch("boxferry_ci.queue_tree.matching_queue_sources") as matching:
            self.assertEqual(subject.queue_candidate(self.api, HEAD, "main").number, 17)
        matching.assert_not_called()
        self.assertNotIn("pulls/18", self.api.read_paths)

    def test_source_marker_backlog_requires_one_full_set_tree_match(self) -> None:
        other = "7" * 40
        self.queue([self.node(head=SOURCE), self.node(18, head=other, source=other)])
        self.api.responses["pulls/18"] = pr_metadata(18, other)
        self.api.responses["pulls/18"]["mergeable"] = False
        with patch("boxferry_ci.queue_tree.matching_queue_sources", return_value={SOURCE}) as match:
            self.assertEqual(subject.queue_candidate(self.api, HEAD, "main").number, 17)
            match.assert_called_once_with(
                REPOSITORY, BASE, (SOURCE, other), HEAD, deadline=self.api.deadline - 30
            )
        self.tree_proof.assert_not_called()
        for matches in (set(), {SOURCE, other}, {other}):
            with (
                self.subTest(matches=matches),
                patch("boxferry_ci.queue_tree.matching_queue_sources", return_value=matches),
                self.assertRaises(subject.EligibilityError),
            ):
                subject.queue_candidate(self.api, HEAD, "main")

    def test_source_marker_backlog_rejects_unknown_metadata_and_over_bound(self) -> None:
        for mergeable in (None, "false", 0):
            other = "7" * 40
            self.queue([self.node(head=SOURCE), self.node(18, head=other, source=other)])
            self.api.responses["pulls/18"] = pr_metadata(18, other)
            self.api.responses["pulls/18"]["mergeable"] = mergeable
            with (
                self.subTest(mergeable=mergeable),
                patch("boxferry_ci.queue_tree.matching_queue_sources") as match,
                self.assertRaises((subject.EligibilityError, subject.CandidateComputationPending)),
            ):
                subject.queue_candidate(self.api, HEAD, "main")
            match.assert_not_called()
        self.queue([self.node(17 + index, head=SOURCE) for index in range(21)])
        with self.assertRaisesRegex(subject.EligibilityError, "budget"):
            subject.queue_candidate(self.api, HEAD, "main")
        self.assertNotIn("pulls/19", self.api.read_paths)

    def test_current_proved_queue_classifies_breaking_title_with_stale_rest_base(self) -> None:
        from boxferry_ci.release import QueueBinding, queue_release_type

        self.queue([self.node()])
        pull = self.api.responses["pulls/17"]
        pull["base"]["sha"] = "0" * 40
        pull["merge_commit_sha"] = "7" * 40
        pull["title"] = "feat(api)!: replace public type"

        def resolve() -> QueueBinding:
            candidate = subject.queue_candidate(self.api, HEAD, "main")
            return QueueBinding(
                candidate.base,
                candidate.head,
                candidate.number,
                candidate.source_head,
                candidate.title,
                candidate.queue_target,
                REPOSITORY,
                candidate.actor_login,
                candidate.actor_type,
            )

        self.assertEqual(
            queue_release_type(BASE, HEAD, resolve, lambda number: self.api.get(f"pulls/{number}")),
            "major",
        )
        self.assertEqual(self.tree_proof.call_count, 2)
        self.assertNotIn(f"git/commits/{'7' * 40}", self.api.read_paths)

    def test_combined_service_current_queue_stale_pr_metadata_never_enters_recovery_effects(
        self,
    ) -> None:
        from boxferry_ci.queue_tree import QueueTreeError

        for valid_tree in (True, False):
            with self.subTest(valid_tree=valid_tree):
                self.setUp()
                self.pending_callback("merge_group")
                self.api.responses["pulls/17"] = pr_metadata(merge="7" * 40)
                self.api.responses["pulls/17"]["base"]["sha"] = "0" * 40
                self.api.responses["actions/runs/50"].update(
                    status="completed", conclusion="success"
                )
                report = {
                    "status": "pass",
                    "candidate_sha": HEAD,
                    "base_sha": BASE,
                    "source_head_sha": SOURCE,
                    "pull_request": 17,
                    "scope": "merge_group",
                    "state": {"schema_version": 1, "first_seen": {}},
                }
                if not valid_tree:
                    self.tree_proof.side_effect = QueueTreeError("independent tree mismatch")
                with (
                    tempfile.TemporaryDirectory() as temporary,
                    patch.object(subject, "evaluate", return_value=deepcopy(report)) as evaluate,
                    patch.object(subject, "rerun_ready") as retry,
                ):
                    output = Path(temporary) / subject.STATE_FILE

                    def run_service(output: Path = output) -> dict[str, Any]:
                        return subject.service(
                            self.api,
                            event_name="workflow_run",
                            event={"action": "completed", "workflow_run": {"id": 50}},
                            implementation=IMPLEMENTATION,
                            run_id=11,
                            output=output,
                            now=NOW,
                        )

                    if valid_tree:
                        payload = run_service()
                        self.assertEqual(payload["reports"][HEAD]["base_sha"], BASE)
                        self.assertEqual(payload["reports"][HEAD]["source_head_sha"], SOURCE)
                        self.assertEqual(payload["recoveries"], {})
                        self.assertEqual(payload["infrastructure_errors"], [])
                        self.assertTrue(payload["recovery_frontier"]["authority"])
                        self.assertEqual(json.loads(output.read_text()), payload)
                        self.assertGreaterEqual(self.tree_proof.call_count, 2)
                        self.assertTrue(
                            all(path == f"statuses/{HEAD}" for path, _ in self.api.posted)
                        )
                    else:
                        with self.assertRaisesRegex(subject.EligibilityError, "tree mismatch"):
                            run_service()
                        self.assertFalse(output.exists())
                        self.assertEqual(self.api.posted, [])
                        evaluate.assert_not_called()
                    retry.assert_not_called()
                self.assertNotIn(f"git/commits/{'7' * 40}", self.api.read_paths)

    def test_queue_backlog_does_not_mean_multi_entry_candidate(self) -> None:
        waiting = [
            {"baseCommit": {"oid": "d" * 40}, "headCommit": None, "pullRequest": {"number": number}}
            for number in (18, 19)
        ]
        self.queue([*waiting, self.node()])
        candidate = subject.queue_candidate(self.api, HEAD, "main")
        self.assertEqual(candidate.number, 17)

    def test_waiting_entry_at_same_base_cannot_supply_queue_authorship(self) -> None:
        waiting = {
            "baseCommit": {"oid": BASE},
            "headCommit": None,
            "pullRequest": {"number": 18, "headRefOid": SOURCE},
        }
        self.queue([waiting, self.node()])
        self.assertEqual(subject.queue_candidate(self.api, HEAD, "main").number, 17)
        self.assertNotIn("pulls/18", self.api.read_paths)
        self.queue([self.node(head="9" * 40)])
        with self.assertRaisesRegex(subject.EligibilityError, "no unique exact source PR"):
            subject.queue_candidate(self.api, HEAD, "main")

    def test_legacy_synthetic_queue_hint_keeps_exact_source_and_full_tree_contract(self) -> None:
        merge = "7" * 40
        self.queue([self.node(head=merge)])
        self.api.responses["pulls/17"] = pr_metadata(merge=merge)
        self.bind_merge(merge)
        self.api.responses[f"git/commits/{HEAD}"] = {"tree": {"sha": "d" * 40}}
        with self.assertRaises(subject.EligibilityError):
            subject.queue_candidate(self.api, HEAD, "main")
        self.api.responses[f"git/commits/{HEAD}"] = {"tree": {"sha": TREE}}
        self.assertEqual(subject.queue_candidate(self.api, HEAD, "main").number, 17)
        self.tree_proof.assert_not_called()
        self.api.responses["pulls/17"]["head"]["sha"] = "9" * 40
        with self.assertRaises(subject.EligibilityError):
            subject.queue_candidate(self.api, HEAD, "main")

    def test_changed_queue_limits_fail_explicitly(self) -> None:
        self.queue([self.node()])
        self.api.responses["rules/branches/main?per_page=100&page=1"][0]["parameters"][
            "max_entries_to_build"
        ] = 2
        with self.assertRaisesRegex(subject.EligibilityError, "one-entry queue"):
            subject.queue_candidate(self.api, HEAD, "main")

    def test_queue_reads_effective_rules_and_only_exact_entries_graphql(self) -> None:
        self.queue([self.node()])
        with (
            patch.object(self.api, "items", wraps=self.api.items) as items,
            patch.object(self.api, "request", wraps=self.api.request) as request,
        ):
            self.assertEqual(subject.queue_candidate(self.api, HEAD, "main").number, 17)
        self.assertEqual(items.call_count, 2)
        items.assert_called_with("rules/branches/main?per_page=100&page=1")
        self.assertEqual(request.call_count, 2)
        request.assert_called_with(
            "POST",
            "/graphql",
            {
                "query": (
                    "query($owner:String!,$name:String!,$branch:String!){"
                    "repository(owner:$owner,name:$name){mergeQueue(branch:$branch){"
                    "entries(first:100){totalCount nodes{baseCommit{oid} "
                    "headCommit{oid} pullRequest{number headRefOid}}}}}}"
                ),
                "variables": {"owner": "Strukturpiloten", "name": "boxferry", "branch": "main"},
            },
        )

    def test_queue_limits_use_metadata_endpoint_with_encoded_exact_branch(self) -> None:
        api = subject.GitHub(REPOSITORY, "never-print-this-token")
        with patch.object(api, "request", return_value=[self.queue_rule()]) as request:
            subject.require_single_entry_queue(api, "release/next")
        request.assert_called_once_with(
            "GET", f"/repos/{REPOSITORY}/rules/branches/release%2Fnext?per_page=100&page=1"
        )

    def test_queue_rules_reject_nonarray_and_malformed_entries(self) -> None:
        api = subject.GitHub(REPOSITORY, "never-print-this-token")
        for rules in (None, {}, "private-text", [None], [1], ["private-text"], [{}], [{"type": 1}]):
            with (
                self.subTest(rules=rules),
                patch.object(api, "request", return_value=rules),
                self.assertRaises(subject.EligibilityError),
            ):
                subject.require_single_entry_queue(api, "main")

    def test_queue_rules_require_one_unambiguous_active_queue(self) -> None:
        for rules in ([], [{"type": "required_status_checks"}], [self.queue_rule()] * 2):
            self.queue([self.node()])
            self.api.responses["rules/branches/main?per_page=100&page=1"] = rules
            with (
                self.subTest(rules=rules),
                self.assertRaisesRegex(subject.EligibilityError, "exactly one active merge queue"),
            ):
                subject.queue_candidate(self.api, HEAD, "main")
            self.assertEqual(self.api.requested, [])

    def test_queue_limits_reject_missing_malformed_boolean_and_nonone_values(self) -> None:
        for key in ("max_entries_to_build", "max_entries_to_merge"):
            for value in (None, False, True, 1.0, "1", 0, 2, -1, [], {}):
                self.queue([self.node()])
                rule = self.api.responses["rules/branches/main?per_page=100&page=1"][0]
                if value is None:
                    del rule["parameters"][key]
                else:
                    rule["parameters"][key] = value
                with (
                    self.subTest(key=key, value=value),
                    self.assertRaisesRegex(subject.EligibilityError, "one-entry queue"),
                ):
                    subject.queue_candidate(self.api, HEAD, "main")
        for parameters in (None, [], "private-text", 1):
            self.queue([self.node()])
            self.api.responses["rules/branches/main?per_page=100&page=1"][0]["parameters"] = (
                parameters
            )
            with self.subTest(parameters=parameters), self.assertRaises(subject.EligibilityError):
                subject.queue_candidate(self.api, HEAD, "main")

    def test_queue_rule_pagination_boundary_fails_without_prefix_authorization(self) -> None:
        for size in (99, 100, 101):
            self.queue([self.node()])
            self.api.responses["rules/branches/main?per_page=100&page=1"] = [
                *[{"type": "required_status_checks"}] * (size - 1),
                self.queue_rule(),
            ]
            with self.subTest(size=size):
                if size == 99:
                    self.assertEqual(subject.queue_candidate(self.api, HEAD, "main").number, 17)
                else:
                    with self.assertRaisesRegex(subject.EligibilityError, "truncated"):
                        subject.queue_candidate(self.api, HEAD, "main")

    def test_missing_or_failed_effective_rules_never_falls_back_to_queue_configuration(
        self,
    ) -> None:
        self.queue([self.node()])
        self.api.graph["data"]["repository"]["mergeQueue"]["configuration"] = {
            "maximumEntriesToBuild": 1,
            "maximumEntriesToMerge": 1,
        }
        del self.api.responses["rules/branches/main?per_page=100&page=1"]
        with self.assertRaises(subject.MissingResource):
            subject.queue_candidate(self.api, HEAD, "main")
        with patch.object(self.api, "items", side_effect=subject.EligibilityError("HTTP 403")):
            with self.assertRaisesRegex(subject.EligibilityError, "HTTP 403"):
                subject.queue_candidate(self.api, HEAD, "main")
        self.assertEqual(self.api.requested, [])

    def test_graphql_error_rejects_partial_valid_data_and_projects_closed_identifiers(self) -> None:
        self.queue([self.node()])
        self.api.graph["errors"] = [
            {
                "type": "FORBIDDEN",
                "message": "secret-token\n::error::private-text",
                "extensions": {"code": "FORBIDDEN", "private": "secret-token"},
                "path": ["repository", "mergeQueue", "entries", "nodes", 0, "headCommit", "oid"],
            }
        ]
        with self.assertRaises(subject.EligibilityError) as raised:
            subject.queue_candidate(self.api, HEAD, "main")
        self.assertEqual(
            str(raised.exception),
            "authoritative merge queue metadata is unavailable: "
            "type=FORBIDDEN,code=FORBIDDEN,field=ENTRY_HEAD",
        )

    def test_present_empty_or_malformed_graphql_errors_cannot_authorize_valid_data(self) -> None:
        for errors in (False, {}, None, [], "", 0):
            self.queue([self.node()])
            self.api.graph["errors"] = errors
            with (
                self.subTest(errors=errors),
                self.assertRaisesRegex(subject.EligibilityError, "graphql=INVALID_ERRORS"),
            ):
                subject.queue_candidate(self.api, HEAD, "main")
        self.queue([self.node()])
        self.assertNotIn("errors", self.api.graph)
        self.assertEqual(subject.queue_candidate(self.api, HEAD, "main").number, 17)

    def test_graphql_error_diagnostics_are_bounded_and_never_echo_untrusted_fields(self) -> None:
        for error in (
            None,
            "private-text",
            [],
            {},
            {"type": "private-text", "extensions": {"code": "secret-token"}, "path": ["private"]},
            {"type": [], "extensions": [], "path": [{"secret": "token"}]},
            {"type": {}, "extensions": {"code": []}, "path": ["repository", -1]},
            {"path": ["repository", "mergeQueue", "entries", "nodes", True]},
            {"path": ["repository"] * 100},
        ):
            with self.subTest(error=error):
                self.assertEqual(
                    subject.queue_graphql_errors({"errors": [error]}),
                    "type=UNKNOWN,code=UNKNOWN,field=UNKNOWN",
                )
        for response, expected in (
            (None, "graphql=INVALID_RESPONSE"),
            ({}, "graphql=INVALID_ERRORS"),
            ({"errors": "secret-token"}, "graphql=INVALID_ERRORS"),
            ({"errors": []}, "graphql=INVALID_ERRORS"),
        ):
            self.assertEqual(subject.queue_graphql_errors(response), expected)
        summary = subject.queue_graphql_errors({"errors": [{"message": "secret-token"}] * 10000})
        self.assertLess(len(summary), 500)
        self.assertEqual(summary.count("type=UNKNOWN"), 8)
        self.assertTrue(summary.endswith("additional_errors=OMITTED"))

    def test_graphql_error_known_schema_code_and_source_pr_field_are_actionable(self) -> None:
        self.assertEqual(
            subject.queue_graphql_errors(
                {
                    "errors": [
                        {
                            "extensions": {"code": "undefinedField"},
                            "path": [
                                "repository",
                                "mergeQueue",
                                "entries",
                                "nodes",
                                4,
                                "pullRequest",
                                "headRefOid",
                            ],
                        }
                    ]
                }
            ),
            "type=UNKNOWN,code=undefinedField,field=SOURCE_PR",
        )

    def test_queue_graphql_malformed_payload_fails_closed(self) -> None:
        for payload in (None, {}, {"repository": None}, {"repository": {"mergeQueue": None}}):
            self.queue([self.node()])
            self.api.graph["data"] = payload
            with self.subTest(payload=payload), self.assertRaises(subject.EligibilityError):
                subject.queue_candidate(self.api, HEAD, "main")

    def test_queue_graphql_malformed_and_truncated_entries_fail_closed(self) -> None:
        for entries in (
            None,
            [],
            {},
            {"totalCount": True, "nodes": [self.node()]},
            {"totalCount": -1, "nodes": []},
            {"totalCount": 101, "nodes": []},
            {"totalCount": 2, "nodes": [self.node()]},
            {"totalCount": 1, "nodes": "private-text"},
            {"totalCount": 1, "nodes": [None]},
        ):
            self.queue([self.node()])
            self.api.graph["data"]["repository"]["mergeQueue"]["entries"] = entries
            with self.subTest(entries=entries), self.assertRaises(subject.EligibilityError):
                subject.queue_candidate(self.api, HEAD, "main")

    def test_multiple_matching_queue_entries_fail_instead_of_blanket_exemption(self) -> None:
        self.queue([self.node(), self.node(18)])
        self.api.responses["pulls/18"] = pr_metadata(18)
        with self.assertRaisesRegex(subject.EligibilityError, "multi-entry"):
            subject.queue_candidate(self.api, HEAD, "main")

    def test_changed_path_metadata_rejects_truncation_and_keeps_rename_evidence(self) -> None:
        path = f"compare/{BASE}...{HEAD}?per_page=100"
        self.api.responses[path] = {
            "merge_base_commit": {"sha": BASE},
            "files": [{"filename": "Cargo.lock", "previous_filename": "old.lock"}],
        }
        self.assertEqual(
            subject.changed_paths(self.api, self.candidate), ["Cargo.lock", "old.lock"]
        )
        self.api.responses[path]["files"] = [{"filename": "Cargo.lock"}] * 301
        with self.assertRaisesRegex(subject.EligibilityError, "truncated"):
            subject.changed_paths(self.api, self.candidate)
        self.api.responses[path]["files"].pop()
        with self.assertRaisesRegex(subject.EligibilityError, "base ancestry"):
            subject.changed_paths(self.api, self.candidate)

    def contents(self, path: str, head: str, raw: bytes) -> None:
        self.api.responses[f"contents/{path}?ref={head}"] = {
            "type": "file",
            "size": len(raw),
            "encoding": "base64",
            "content": base64.b64encode(raw).decode(),
        }

    def test_snapshot_only_downloads_inert_dependency_paths_never_candidate_scripts(self) -> None:
        self.api.responses[f"git/trees/{HEAD}?recursive=1"] = {"truncated": False, "tree": []}
        self.contents("Cargo.lock", HEAD, b"version = 4\n")
        cli_lock = (
            b'{"lockfileVersion":3,"packages":{'
            b'"node_modules/@devcontainers/cli":{"version":"0.89.0"}}}'
        )
        self.contents("automation/devcontainer/package-lock.json", HEAD, cli_lock)
        self.contents("crates/owned/Cargo.toml", HEAD, b"[package]\n")
        self.contents("scripts/exploit.py", HEAD, b"raise RuntimeError('candidate code')")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subject.snapshot(
                self.api, HEAD, root, ["scripts/exploit.py", "crates/owned/Cargo.toml"]
            )
            self.assertTrue((root / "Cargo.lock").is_file())
            self.assertEqual(
                (root / "automation/devcontainer/package-lock.json").read_bytes(), cli_lock
            )
            self.assertTrue((root / "crates/owned/Cargo.toml").is_file())
            self.assertFalse((root / "scripts").exists())

    @legacy_producer
    def test_rerun_is_once_bound_to_source_head_and_unchanged_workflow(self) -> None:
        query = f"actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20"
        self.api.responses[query] = {"workflow_runs": [ci_run()]}
        self.contents(".github/workflows/ci.yml", "main", b"permissions: read-all\n")
        self.contents(".github/workflows/ci.yml", HEAD, b"permissions: read-all\n")
        ledger: dict[str, int] = {}
        subject.rerun_ready(self.api, self.candidate, ledger, "main", implementation=IMPLEMENTATION)
        subject.rerun_ready(self.api, self.candidate, ledger, "main", implementation=IMPLEMENTATION)
        self.assertEqual(self.api.posted, [("actions/runs/50/rerun-failed-jobs", {})])
        self.assertEqual(ledger, {HEAD: 50})
        self.api.posted.clear()
        self.contents(".github/workflows/ci.yml", HEAD, b"permissions: write-all\n")
        subject.rerun_ready(self.api, self.candidate, {}, "main", implementation=IMPLEMENTATION)
        self.assertEqual(self.api.posted, [])

    def install_rerun_hint(self, **overrides: object) -> dict[str, Any]:
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20"] = {
            "workflow_runs": [ci_run()],
        }
        for ref in ("main", HEAD):
            self.contents(".github/workflows/ci.yml", ref, b"permissions: read-all\n")
        hint = {
            "schema": 1,
            "repository": REPOSITORY,
            "run_id": 50,
            "run_attempt": 1,
            "pull_request": 17,
            "source_head_sha": SOURCE,
            "candidate_sha": HEAD,
            "base_sha": BASE,
            **overrides,
        }
        raw = zip_state(hint, recovery.HINT_FILE)
        self.api.archives[100] = raw
        listing = {
            "total_count": 1,
            "artifacts": [
                {
                    "id": 100,
                    "name": "dependency-candidate-hint-50-1",
                    "expired": False,
                    "size_in_bytes": len(raw),
                },
            ],
        }
        self.api.responses["actions/runs/50/artifacts?per_page=100"] = listing
        return listing

    def install_protected_retry(self) -> None:
        run = self.api.responses["actions/runs/50"]
        install_ordinary_provider(self.api, run, self.candidate)
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20"] = {
            "workflow_runs": [run]
        }
        self.api.responses["rulesets/83?includes_parents=true"] = {"id": 83}

    @legacy_producer
    def test_ordinary_retry_refuses_wrong_check_provider_or_unprotected_queue(self) -> None:
        self.install_rerun_hint()
        self.install_protected_retry()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "bypass proof unavailable"):
            recovery.protection(self.api, "main")
        for app_id, cause in (
            (1000, "GitHub Actions provider"),
            (15368, "reviewed ALLGREEN"),
        ):
            self.api.responses["check-runs/800"]["app"]["id"] = app_id
            self.api.responses["rules/branches/main?per_page=100&page=1"][0]["parameters"][
                "grouping_strategy"
            ] = "HEADGREEN"
            ledger: dict[str, int] = {}
            with self.subTest(cause=cause), self.assertRaisesRegex(ValueError, cause):
                subject.rerun_ready(
                    self.api,
                    self.candidate,
                    ledger,
                    "main",
                    implementation=IMPLEMENTATION,
                )
            self.assertEqual(ledger, {})
            self.assertEqual(self.api.posted, [])

    @legacy_producer
    def test_ordinary_retry_rejects_conflicting_sha_even_for_same_parents_and_tree(self) -> None:
        other_merge = "7" * 40
        for sha in (HEAD, other_merge):
            self.api.responses[f"git/commits/{sha}"] = {
                "sha": sha,
                "tree": {"sha": TREE},
                "parents": [{"sha": BASE}, {"sha": SOURCE}],
            }
        ledger: dict[str, int] = {}
        for bindings in ({"candidate_sha": other_merge}, {"base_sha": "8" * 40}):
            with self.subTest(bindings=bindings):
                self.install_rerun_hint(**bindings)
                subject.rerun_ready(
                    self.api, self.candidate, ledger, "main", implementation=IMPLEMENTATION
                )
                self.assertEqual(ledger, {})
                self.assertEqual(self.api.posted, [])

    @legacy_producer
    def test_matching_hint_still_requires_a_current_candidate_and_keeps_retry_budget(self) -> None:
        self.install_rerun_hint()
        ledger: dict[str, int] = {}
        with patch.object(self.api, "artifact", wraps=self.api.artifact) as download:
            self.api.responses["pulls/17"] = pr_metadata(merge="7" * 40)
            subject.rerun_ready(
                self.api, self.candidate, ledger, "main", implementation=IMPLEMENTATION
            )
            self.assertEqual([entry.args[0] for entry in download.call_args_list], [100, 2000050])
        self.assertEqual(ledger, {})
        self.assertEqual(self.api.posted, [])

        self.api.responses["pulls/17"] = pr_metadata()
        subject.rerun_ready(self.api, self.candidate, ledger, "main", implementation=IMPLEMENTATION)
        subject.rerun_ready(self.api, self.candidate, ledger, "main", implementation=IMPLEMENTATION)
        self.assertEqual(ledger, {HEAD: 50})
        self.assertEqual(self.api.posted, [("actions/runs/50/rerun-failed-jobs", {})])

    @legacy_producer
    def test_ordinary_retry_preserves_original_attempt_budget(self) -> None:
        self.install_rerun_hint()
        query = f"actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20"
        for case in ("attempt-changed", "already-retried", "other-merge", "older-graph-uncertain"):
            with self.subTest(case=case):
                self.api.responses[query]["workflow_runs"] = [ci_run()]
                self.api.responses["actions/runs/50"] = ci_run()
                ledger = {"7" * 40: 50} if case == "other-merge" else {}
                before = ledger.copy()
                reservations = {}
                if case == "attempt-changed":
                    self.api.responses["actions/runs/50"]["run_attempt"] = 2
                elif case == "already-retried":
                    self.api.responses[query]["workflow_runs"][0]["run_attempt"] = 2
                elif case == "older-graph-uncertain":
                    reservations["7" * 64] = {"original_run_id": 50, "phase": "uncertain"}
                subject.rerun_ready(
                    self.api, self.candidate, ledger, "main", recovery_reservations=reservations
                )
                self.assertEqual(ledger, before)
                self.assertEqual(self.api.posted, [])

    @legacy_producer
    def test_ordinary_retry_does_not_spend_budget_on_unusable_hint_evidence(self) -> None:
        path = "actions/runs/50/artifacts?per_page=100"
        for problem in (
            "unavailable",
            "incomplete",
            "ambiguous",
            "wrong-name",
            "wrong-attempt",
            "expired",
            "oversize",
            "corrupt-zip",
            "decoder-recursion",
            "invalid-sha",
        ):
            with self.subTest(problem=problem):
                listing = self.install_rerun_hint()
                artifact = listing["artifacts"][0]
                if problem == "unavailable":
                    del self.api.responses[path]
                elif problem == "incomplete":
                    listing["total_count"] = 2
                elif problem == "ambiguous":
                    listing["total_count"] = 2
                    listing["artifacts"].append(deepcopy(artifact))
                elif problem == "wrong-name":
                    artifact["name"] = "dependency-candidate-hint-50-2"
                elif problem == "wrong-attempt":
                    self.install_rerun_hint(run_attempt=2)
                elif problem == "expired":
                    artifact["expired"] = True
                elif problem == "oversize":
                    artifact["size_in_bytes"] = recovery.HINT_LIMIT + 1
                elif problem == "corrupt-zip":
                    self.api.archives[100] = b"invalid zip"
                elif problem == "invalid-sha":
                    self.install_rerun_hint(candidate_sha="main")
                ledger: dict[str, int] = {}
                if problem == "decoder-recursion":
                    with patch.object(recovery.json, "loads", side_effect=RecursionError):
                        subject.rerun_ready(
                            self.api, self.candidate, ledger, "main", implementation=IMPLEMENTATION
                        )
                else:
                    subject.rerun_ready(
                        self.api, self.candidate, ledger, "main", implementation=IMPLEMENTATION
                    )
                self.assertEqual(ledger, {})
                self.assertEqual(self.api.posted, [])

    @legacy_producer
    def test_merge_group_retry_does_not_consult_pr_hint_evidence(self) -> None:
        self.install_rerun_hint()
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={HEAD}&per_page=20"] = {
            "workflow_runs": [{**ci_run(), "event": "merge_group", "head_sha": HEAD}],
        }
        self.api.responses["actions/runs/50"] = {
            **ci_run(),
            "event": "merge_group",
            "head_sha": HEAD,
        }
        candidate = subject.Candidate(BASE, HEAD, 17, SOURCE, "renovate[bot]", "Bot", "merge_group")
        ledger: dict[str, int] = {}
        with patch.object(subject, "still_current", return_value=True):
            subject.rerun_ready(self.api, candidate, ledger, "main")
        self.assertNotIn("actions/runs/50/artifacts?per_page=100", self.api.read_paths)
        self.assertEqual(ledger, {HEAD: 50})
        self.assertEqual(self.api.posted, [("actions/runs/50/rerun-failed-jobs", {})])

    @legacy_producer
    def test_one_unreadable_signed_hint_does_not_block_other_pr_retries(self) -> None:
        self.install_rerun_hint()
        self.api.responses["actions/runs/11"] = {
            **run_metadata(11),
            "status": "in_progress",
            "conclusion": None,
        }
        other_head, other_source = "7" * 40, "8" * 40
        self.bind_merge(other_head, source=other_source)
        self.api.responses["pulls/18"] = pr_metadata(18, other_source, other_head)
        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
            {"number": 17},
            {"number": 18},
        ]
        self.api.responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": [],
        }
        self.api.responses["actions/runs/50"] = ci_run()
        install_ordinary_provider(self.api, self.api.responses["actions/runs/50"], self.candidate)
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={other_source}&per_page=20"] = {
            "workflow_runs": [
                {
                    **ci_run(51),
                    "head_sha": other_source,
                    "pull_requests": [
                        {"number": 18, "head": {"sha": other_source}, "base": {"sha": BASE}}
                    ],
                }
            ],
        }
        install_ordinary_provider(
            self.api,
            self.api.responses[
                f"actions/workflows/ci.yml/runs?head_sha={other_source}&per_page=20"
            ]["workflow_runs"][0],
            subject.Candidate(
                BASE, other_head, 18, other_source, "renovate[bot]", "Bot", "pull_request"
            ),
        )
        self.api.responses["actions/runs/51/artifacts?per_page=100"] = {
            "total_count": 0,
            "artifacts": [],
        }
        self.contents(".github/workflows/ci.yml", other_head, b"permissions: read-all\n")
        reports = {
            sha: {
                "status": "pass",
                "candidate_sha": sha,
                "base_sha": BASE,
                "source_head_sha": source,
                "scope": "pull_request",
                "pull_request": number,
            }
            for sha, source, number in ((HEAD, SOURCE, 17), (other_head, other_source, 18))
        }

        prior = {**state_payload(), "reports": reports}
        hint = self.api.archives[100]
        self.install_artifact(prior)
        self.api.archives[201] = self.api.archives[100]
        self.api.archives[100] = hint
        self.api.responses["actions/runs/10/artifacts?per_page=100"]["artifacts"][0]["id"] = 201

        def download(api: API, artifact_id: int) -> bytes:
            return (
                subject.GitHub.artifact(api, artifact_id)
                if artifact_id == 100
                else api.archives[artifact_id]
            )

        def evaluate(
            _api: API, candidate: subject.Candidate, state: dict[str, Any], _now: datetime
        ) -> dict[str, Any]:
            return {**reports[candidate.head], "state": state}

        headers = Message()
        headers["Location"] = "https://artifact.invalid/path?signature=offline-fixture"
        opener = MagicMock()
        redirect = HTTPError(
            f"https://api.github.com/repos/{REPOSITORY}/actions/artifacts/100/zip",
            302,
            "Redirect",
            headers,
            io.BytesIO(),
        )
        # Mark the stored member as Zstandard (ZIP method 93) in both headers
        # without compressing it. Python 3.13 reports an unsupported method and
        # Python 3.14 attempts to decode the malformed Zstandard stream.
        bad_zip = bytearray(self.api.archives[100])
        central = bad_zip.index(b"PK\x01\x02")
        bad_zip[8:10] = bad_zip[central + 10 : central + 12] = (93).to_bytes(2, "little")
        for read_error, diagnostic in (
            (IncompleteRead(b"truncated", 40), "trusted artifact download transport failed"),
            (None, "candidate hint archive is malformed"),
        ):
            with self.subTest(diagnostic=diagnostic):
                self.api.posted.clear()
                self.visible_pass(HEAD, 10)
                self.visible_pass(other_head, 10)
                signed_response = MagicMock()
                read = signed_response.__enter__.return_value.read
                read.side_effect = read_error
                read.return_value = bytes(bad_zip)
                opener.reset_mock()
                opener.open.side_effect = [redirect, signed_response] * 2
                with (
                    tempfile.TemporaryDirectory() as temporary,
                    patch.object(
                        subject,
                        "previous_state",
                        return_value=deepcopy(prior),
                    ),
                    patch.object(subject, "evaluate", side_effect=evaluate),
                    patch.object(subject, "build_opener", return_value=opener),
                    patch.object(API, "artifact", download),
                ):
                    result = subject.service(
                        self.api,
                        event_name="schedule",
                        event={},
                        implementation=IMPLEMENTATION,
                        run_id=11,
                        output=Path(temporary) / subject.STATE_FILE,
                        now=NOW,
                    )
                self.assertEqual(opener.open.call_count, 4)
                for call in opener.open.call_args_list[1::2]:
                    self.assertIsNone(call.args[0].get_header("Authorization"))
                self.assertEqual(
                    result["infrastructure_errors"],
                    [f"PR 17: older-base recovery refused: {diagnostic}"],
                )
                self.assertEqual(result["reruns"], {other_head: 51})
                self.assertEqual(
                    [
                        effect
                        for effect in self.api.posted
                        if effect[0].endswith("/rerun-failed-jobs")
                    ],
                    [("actions/runs/51/rerun-failed-jobs", {})],
                )

    def test_artifact_redirect_must_fit_same_remaining_request_budget(self) -> None:
        api = subject.GitHub(REPOSITORY, "not-a-real-token")
        api.requests = 499
        headers = Message()
        headers["Location"] = "https://artifact.invalid/path?signature=offline-fixture"
        opener = MagicMock()
        opener.open.side_effect = HTTPError(
            f"https://api.github.com/repos/{REPOSITORY}/actions/artifacts/100/zip",
            302,
            "Redirect",
            headers,
            io.BytesIO(),
        )
        with (
            patch.object(subject, "build_opener", return_value=opener),
            self.assertRaisesRegex(subject.EligibilityError, "budget exhausted"),
        ):
            api.artifact(100)
        opener.open.assert_called_once()

    def test_receipt_lookup_deduplicates_unfinished_runs_within_its_reserve(self) -> None:
        api = subject.GitHub(REPOSITORY, "fixture-token")
        opener = MagicMock()
        status = {
            "context": subject.STATUS_CONTEXT,
            "state": "success",
            "creator": {"login": "github-actions[bot]"},
        }
        waiting = {**status, "target_url": f"https://github.com/{REPOSITORY}/actions/runs/11"}
        completed = {**status, "target_url": f"https://github.com/{REPOSITORY}/actions/runs/10"}
        archive = zip_state(state_payload())
        responses = {
            f"commits/{HEAD}/statuses?per_page=100": [waiting] * 40 + [completed],
            "actions/runs/11": {**run_metadata(11), "status": "in_progress", "conclusion": None},
            "actions/runs/10": run_metadata(),
            f"compare/{BASE}...main": {"status": "ahead"},
            "actions/runs/10/artifacts?per_page=100": {
                "total_count": 1,
                "artifacts": [
                    {
                        "id": 100,
                        "name": subject.ARTIFACT_NAME,
                        "expired": False,
                        "size_in_bytes": len(archive),
                    }
                ],
            },
            "actions/artifacts/100/zip": archive,
        }

        def response(request: Request, timeout: float) -> io.BytesIO:
            self.assertLessEqual(timeout, 10)
            path = request.full_url.split(f"/repos/{REPOSITORY}/", 1)[1]
            data = responses[path]
            return io.BytesIO(data if isinstance(data, bytes) else json.dumps(data).encode())

        def read() -> subject.VerifiedCandidateReceipt | None:
            with api.receipt_budget():
                return subject.verified_candidate_receipt(
                    api,
                    HEAD,
                    IMPLEMENTATION,
                    "main",
                    NOW,
                    expected_base_sha=BASE,
                    require_exact_attempt=True,
                    require_explicit_live_artifact=True,
                    allow_incomplete_pass_fallback=True,
                    strict_discovery=True,
                )

        opener.open.side_effect = response
        with patch.object(subject, "build_opener", return_value=opener):
            receipt = read()
            self.assertIsNotNone(receipt)
            assert receipt is not None
            self.assertEqual(receipt.run_id, 10)
            self.assertEqual(api.requests, opener.open.call_count)
            self.assertLessEqual(api.requests, 8)
            api.requests = 468
            with self.assertRaisesRegex(subject.EligibilityError, "budget exhausted"):
                read()
            self.assertEqual(api.requests, 468)

    def test_hint_listing_real_client_refuses_incomplete_and_over_nested_responses(self) -> None:
        api = subject.GitHub(REPOSITORY, "not-a-real-token")
        opener = MagicMock()
        read = opener.open.return_value.__enter__.return_value.read
        with patch.object(subject, "build_opener", return_value=opener):
            read.side_effect = IncompleteRead(b"partial-json", 9)
            with self.assertRaisesRegex(subject.EligibilityError, "transport failed"):
                recovery.hint_artifact(api, ci_run())
            read.side_effect = None
            for depth in (1_500, 100_000):
                with self.subTest(depth=depth):
                    read.return_value = b'{"entry":' * depth + b"null" + b"}" * depth
                    self.assertLess(len(read.return_value), subject.MAX_JSON_BYTES)
                    with self.assertRaisesRegex(subject.EligibilityError, "not valid JSON"):
                        recovery.hint_artifact(api, ci_run())

    def test_publication_budget_stop_requires_stale_archive_and_safe_tail(self) -> None:
        for case in (
            "absent",
            "expired",
            "unidentified-expired",
            "pending-tail",
            "failed-tail",
            "newer-tail",
            "bad-link-tail",
            "incomplete-list",
            "transport",
            "live-archive",
            "only-active",
        ):
            with self.subTest(case=case):
                api = subject.GitHub(REPOSITORY, "fixture-token")
                links = [
                    {
                        "id": index,
                        "created_at": (NOW - timedelta(seconds=index)).isoformat(),
                        "context": subject.STATUS_CONTEXT,
                        "state": "success",
                        "creator": {"login": "github-actions[bot]"},
                        "target_url": f"https://github.com/{REPOSITORY}/actions/runs/{run_id}",
                    }
                    for index, run_id in enumerate(range(18, 11, -1), 1)
                ]
                responses: dict[str, Any] = {
                    f"commits/{HEAD}/statuses?per_page=100": links,
                    f"compare/{BASE}...main": {"status": "ahead"},
                }
                for run_id in range(18, 11, -1):
                    run = run_metadata(run_id)
                    run.update(created_at="2026-11-01T12:00:00Z", updated_at=NOW.isoformat())
                    if case == "only-active":
                        run.update(status="in_progress", conclusion=None)
                    responses[f"actions/runs/{run_id}"] = run
                    entries: list[dict[str, Any]] = []
                    if case in ("expired", "unidentified-expired"):
                        entries = [{"name": subject.ARTIFACT_NAME, "expired": True}]
                        if case == "expired":
                            entries[0]["id"] = run_id
                    if case == "live-archive" and run_id == 17:
                        entries = [
                            {
                                "name": subject.ARTIFACT_NAME,
                                "expired": False,
                                "id": 99,
                                "size_in_bytes": 200,
                            }
                        ]
                    responses[f"actions/runs/{run_id}/artifacts?per_page=100"] = {
                        "total_count": len(entries),
                        "artifacts": entries,
                    }
                if case in ("pending-tail", "failed-tail"):
                    links[-1]["state"] = "pending" if case == "pending-tail" else "failure"
                elif case == "newer-tail":
                    links[-1]["target_url"] = f"https://github.com/{REPOSITORY}/actions/runs/50"
                elif case == "bad-link-tail":
                    links[-1]["target_url"] = "https://elsewhere.invalid/actions/runs/12"
                elif case == "incomplete-list":
                    responses["actions/runs/17/artifacts?per_page=100"]["total_count"] = 1
                opener = MagicMock()

                def response(
                    request: Request,
                    timeout: float,
                    *,
                    fault: str = case,
                    rows: dict[str, Any] = responses,
                ) -> io.BytesIO:
                    self.assertLessEqual(timeout, 10)
                    path = request.full_url.split(f"/repos/{REPOSITORY}/", 1)[1]
                    if fault == "transport" and path == "actions/runs/17":
                        raise HTTPError(request.full_url, 503, "fixture outage", Message(), None)
                    if path == "actions/artifacts/99/zip":
                        return io.BytesIO(b"invalid archive")
                    return io.BytesIO(json.dumps(rows[path]).encode())

                opener.open.side_effect = response

                def discover(
                    client: subject.GitHub, *, listed: list[dict[str, Any]] = links
                ) -> subject.VerifiedCandidateReceipt | None:
                    with client.receipt_budget():
                        return subject.verified_candidate_receipt(
                            client,
                            HEAD,
                            IMPLEMENTATION,
                            "main",
                            NOW,
                            expected_base_sha=BASE,
                            require_explicit_live_artifact=True,
                            require_exact_attempt=True,
                            allow_incomplete_pass_fallback=True,
                            strict_discovery=True,
                            publication_run_id=50,
                            expected_status_page=subject.receipt_status_page(listed),
                        )

                with patch.object(subject, "build_opener", return_value=opener):
                    if case in ("absent", "expired"):
                        self.assertIsNone(discover(api))
                        self.assertEqual(api.requests, 10)
                    else:
                        with self.assertRaises(subject.EligibilityError):
                            discover(api)
                    self.assertEqual(api.requests, opener.open.call_count)
                    self.assertLessEqual(api.requests, 12)

    @legacy_producer
    def test_stale_status_chain_publishes_receipt_without_same_visit_retry(self) -> None:
        statuses = f"commits/{HEAD}/statuses?per_page=100"
        self.api.responses[statuses] = []
        for run_id in range(18, 12, -1):
            self.api.responses[f"actions/runs/{run_id}"] = run_metadata(run_id)
            self.api.responses[f"actions/runs/{run_id}/artifacts?per_page=100"] = {
                "total_count": 0,
                "artifacts": [],
            }
            self.api.responses[statuses].append(
                {
                    "context": subject.STATUS_CONTEXT,
                    "state": "success",
                    "creator": {"login": "github-actions[bot]"},
                    "target_url": f"https://github.com/{REPOSITORY}/actions/runs/{run_id}",
                }
            )
        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
            {"number": 17}
        ]
        self.api.responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": []
        }
        self.api.responses["actions/runs/20"] = {
            **run_metadata(20),
            "status": "in_progress",
            "conclusion": None,
        }
        report = {
            "status": "pass",
            "candidate_sha": HEAD,
            "base_sha": BASE,
            "source_head_sha": SOURCE,
            "scope": "pull_request",
            "pull_request": 17,
            "state": {"schema_version": 1, "first_seen": {}},
        }
        get, items, post = self.api.get, self.api.items, self.api.post

        def metered_get(path: str) -> dict[str, Any]:
            self.api._charge_request()
            return get(path)

        def metered_items(path: str) -> list[dict[str, Any]]:
            self.api._charge_request()
            return items(path)

        def publish(path: str, data: dict[str, Any]) -> object:
            self.api._charge_request()
            return post(path, data)

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(self.api, "get", side_effect=metered_get),
            patch.object(self.api, "items", side_effect=metered_items),
            patch.object(self.api, "post", side_effect=publish),
            patch.object(subject, "previous_state", return_value=None),
            patch.object(subject, "evaluate", side_effect=lambda *args: deepcopy(report)),
            patch.object(subject, "rerun_ready") as retry,
        ):
            checkpoint = subject.service(
                self.api,
                event_name="schedule",
                event={},
                implementation=IMPLEMENTATION,
                run_id=20,
                output=Path(temporary) / subject.STATE_FILE,
                now=NOW,
            )
            retry.assert_not_called()
        self.assertEqual(len(self.api.posted), 1)
        self.assertTrue(self.api.posted[0][1]["target_url"].endswith("/20"))
        self.assertIsNone(
            subject.candidate_receipt(
                self.api, HEAD, IMPLEMENTATION, "main", NOW, expected_base_sha=BASE
            )
        )
        self.api.responses["actions/runs/20"].update(status="completed", conclusion="success")
        self.install_artifact(checkpoint)
        self.api.responses["actions/runs/20/artifacts?per_page=100"] = {
            "total_count": 1,
            "artifacts": [
                {
                    "id": 100,
                    "name": subject.ARTIFACT_NAME,
                    "expired": False,
                    "size_in_bytes": len(self.api.archives[100]),
                }
            ],
        }
        self.assertEqual(
            subject.candidate_receipt(
                self.api, HEAD, IMPLEMENTATION, "main", NOW, expected_base_sha=BASE
            ),
            checkpoint["reports"][HEAD],
        )

    @legacy_producer
    def test_exact_shared_reader_label_can_be_retried_after_completed_receipt(self) -> None:
        query = f"actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20"
        self.api.responses[query] = {"workflow_runs": [ci_run()]}
        self.contents(".github/workflows/ci.yml", "main", b"permissions: read-all\n")
        self.contents(".github/workflows/ci.yml", HEAD, b"permissions: read-all\n")
        jobs = self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]["jobs"]
        jobs[0]["name"] = "Dependency eligibility / Dependency eligibility"
        subject.rerun_ready(self.api, self.candidate, {}, "main", implementation=IMPLEMENTATION)
        self.assertEqual(self.api.posted, [("actions/runs/50/rerun-failed-jobs", {})])

    @legacy_producer
    def test_status_race_cannot_archive_a_pass_under_the_new_status(self) -> None:
        for fault in (
            "pending before write",
            "failure during write",
            "response has other ID",
            "missing time",
            "duplicate ID",
            "no context",
        ):
            with self.subTest(fault=fault):
                self.setUp()
                path = f"commits/{HEAD}/statuses?per_page=100"
                self.api.responses[path] = []
                statuses = self.api.responses[path]
                self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
                    {"number": 17}
                ]
                self.api.responses[
                    "actions/workflows/ci.yml/runs?event=merge_group&per_page=20"
                ] = {"workflow_runs": []}
                self.api.responses["actions/runs/19"] = run_metadata(19)
                self.api.responses["actions/runs/20"] = {
                    **run_metadata(20),
                    "status": "in_progress",
                    "conclusion": None,
                }
                negative = {
                    "context": subject.STATUS_CONTEXT.upper(),
                    "state": "failure" if fault == "failure during write" else "pending",
                    "creator": {"login": "github-actions[bot]"},
                    "target_url": f"https://github.com/{REPOSITORY}/actions/runs/19",
                }
                if fault == "no context":
                    statuses.append(
                        {key: value for key, value in negative.items() if key != "context"}
                    )
                elif fault == "duplicate ID":
                    statuses.extend([{**negative, "id": 50}] * 2)
                elif fault == "missing time":
                    statuses.append({**negative, "created_at": None})
                seen = {"1" * 64: NOW.isoformat()}
                report = {
                    "status": "pass",
                    "candidate_sha": HEAD,
                    "base_sha": BASE,
                    "source_head_sha": SOURCE,
                    "pull_request": 17,
                    "scope": "pull_request",
                    "state": {"schema_version": 1, "first_seen": seen},
                }
                send = self.api.post

                def evaluate(
                    *_: object,
                    result: dict[str, Any] = report,
                    scenario: str = fault,
                    rows: list[dict[str, Any]] = statuses,
                    hold: dict[str, Any] = negative,
                ) -> dict[str, Any]:
                    if scenario == "pending before write":
                        rows.insert(0, hold)
                    return deepcopy(result)

                def post(
                    suffix: str,
                    data: dict[str, Any],
                    *,
                    scenario: str = fault,
                    rows: list[dict[str, Any]] = statuses,
                    hold: dict[str, Any] = negative,
                    publish: Callable[[str, dict[str, Any]], object] = send,
                ) -> object:
                    if scenario == "failure during write":
                        rows.insert(0, hold)
                    created = publish(suffix, data)
                    if scenario == "response has other ID" and isinstance(created, dict):
                        return {**created, "id": created["id"] + 1}
                    return created

                with (
                    tempfile.TemporaryDirectory() as temporary,
                    patch.object(subject, "previous_state", return_value=None),
                    patch.object(subject, "evaluate", side_effect=evaluate),
                    patch.object(subject, "rerun_ready") as rerun,
                    patch.object(self.api, "post", side_effect=post),
                ):
                    payload = subject.service(
                        self.api,
                        event_name="schedule",
                        event={},
                        implementation=IMPLEMENTATION,
                        run_id=20,
                        output=Path(temporary) / subject.STATE_FILE,
                        now=NOW,
                    )
                rerun.assert_not_called()
                self.assertEqual(payload["dependency_state"]["first_seen"], seen)
                self.assertNotIn(HEAD, payload["reports"])
                accepted = fault in {"failure during write", "response has other ID"}
                self.assertEqual(len(self.api.posted), int(accepted))
                if accepted:
                    self.api.responses["actions/runs/20"] = run_metadata(20)
                    self.api.archives[120] = zip_state(payload)
                    self.api.responses["actions/runs/20/artifacts?per_page=100"] = {
                        "total_count": 1,
                        "artifacts": [
                            {
                                "id": 120,
                                "name": subject.ARTIFACT_NAME,
                                "size_in_bytes": len(self.api.archives[120]),
                                "expired": False,
                            }
                        ],
                    }
                    self.assertIsNone(
                        subject.candidate_receipt(
                            self.api,
                            HEAD,
                            IMPLEMENTATION,
                            "main",
                            NOW,
                            expected_base_sha=BASE,
                        )
                    )

    @legacy_producer
    def test_nested_reader_suffix_cannot_authorize_rust_failure_or_arbitrary_prefix(self) -> None:
        query = f"actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20"
        self.api.responses[query] = {"workflow_runs": [ci_run()]}
        self.contents(".github/workflows/ci.yml", "main", b"permissions: read-all\n")
        self.contents(".github/workflows/ci.yml", HEAD, b"permissions: read-all\n")
        jobs = self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]["jobs"]
        jobs[0]["name"] = "Dependency eligibility / Dependency eligibility"
        jobs[-1].update(name="Rust quality / Dependency eligibility", conclusion="failure")
        subject.rerun_ready(self.api, self.candidate, {}, "main", implementation=IMPLEMENTATION)
        self.assertEqual(self.api.posted, [])
        jobs[-1]["conclusion"] = "success"
        jobs[0]["name"] = "Unreviewed prefix / Dependency eligibility"
        subject.rerun_ready(self.api, self.candidate, {}, "main", implementation=IMPLEMENTATION)
        self.assertEqual(self.api.posted, [])

    def upgrade(
        self, after: str = "7" * 40, *, local_action: str = "shared-source"
    ) -> tuple[bytes, bytes]:
        before_ci, after_ci = upgrade_workflow(IMPLEMENTATION), upgrade_workflow(after)
        old_action = b"./_automation/.github/actions/shared-source"
        new_action = f"./_automation/.github/actions/{local_action}".encode()
        before_ci, after_ci = (
            data.replace(old_action, new_action) for data in (before_ci, after_ci)
        )
        manifest = {
            "schema": 1,
            "repository": REPOSITORY,
            "revision": IMPLEMENTATION,
            "policy": "scripts/validation-policy.json",
            "interface": 1,
        }
        self.contents(".github/automation.json", BASE, json.dumps(manifest).encode())
        self.contents(
            ".github/automation.json", HEAD, json.dumps({**manifest, "revision": after}).encode()
        )
        self.contents("scripts/validation-policy.json", BASE, b'{"schema":2}\n')
        self.contents("scripts/validation-policy.json", HEAD, b'{"schema":2}\n')
        self.contents(".github/workflows/ci.yml", "main", before_ci)
        self.contents(".github/workflows/ci.yml", BASE, before_ci)
        self.contents(".github/workflows/ci.yml", HEAD, after_ci)
        self.api.responses["/repos/Strukturpiloten/boxferry"] = {"default_branch": "main"}
        self.api.responses["/repos/Strukturpiloten/boxferry/git/ref/heads/main"] = {
            "ref": "refs/heads/main",
            "object": {"type": "commit", "sha": BASE},
        }
        self.api.responses[
            f"/repos/Strukturpiloten/boxferry/compare/{IMPLEMENTATION}...{after}"
        ] = {
            "status": "ahead",
            "merge_base_commit": {"sha": IMPLEMENTATION},
        }
        self.api.responses[f"/repos/Strukturpiloten/boxferry/compare/{after}...{BASE}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": after},
        }
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20"] = {
            "workflow_runs": [ci_run(repository=self.api.repository)],
        }
        return before_ci, after_ci

    def runner_upgrade(self) -> tuple[bytes, bytes]:
        before = b"""---
name: CI
on:
  pull_request:
permissions:
  contents: read
jobs:
  direct:
    runs-on: ubuntu-24.04
    steps:
      - run: echo unchanged
  include:
    runs-on: ${{ matrix.runs-on }}
    strategy:
      matrix:
        include:
          - target: apple
            runs-on: macos-15-intel
  marked:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        # renovate: datasource=github-runners
        runner:
          - windows-2022
          - ubuntu-24.04-arm
    steps:
      - env:
          runs-on: ubuntu-99.04
        run: |
          jobs:
            fake:
              runs-on: ubuntu-99.04
"""
        after = (
            before.replace(b"ubuntu-24.04", b"ubuntu-26.04")
            .replace(b"macos-15-intel", b"macos-26-intel")
            .replace(b"windows-2022", b"windows-2025")
        )
        manifest = json.dumps(
            {
                "schema": 1,
                "repository": REPOSITORY,
                "revision": IMPLEMENTATION,
                "policy": "scripts/validation-policy.json",
                "interface": 1,
            }
        ).encode()
        for head in (BASE, HEAD):
            self.contents(".github/automation.json", head, manifest)
            self.contents("scripts/validation-policy.json", head, b'{"schema":2}\n')
        self.contents(".github/workflows/ci.yml", "main", before)
        self.contents(".github/workflows/ci.yml", BASE, before)
        self.contents(".github/workflows/ci.yml", HEAD, after)
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20"] = {
            "workflow_runs": [ci_run()],
        }
        return before, after

    @legacy_producer
    def test_runner_retry_uses_existing_owned_direct_include_and_marked_matrix_grammar(
        self,
    ) -> None:
        before, after = self.runner_upgrade()
        for old, new in (
            (b"ubuntu-24.04", b"ubuntu-26.04"),
            (b"macos-15-intel", b"macos-26-intel"),
            (b"windows-2022", b"windows-2025"),
        ):
            with self.subTest(old=old):
                self.assertTrue(
                    subject.hosted_runner_only_change(
                        before, before.replace(old, new), ".github/workflows/ci.yml"
                    )
                )
        self.assertTrue(
            subject.hosted_runner_only_change(before, after, ".github/workflows/ci.yml")
        )
        self.assertTrue(
            subject.hosted_runner_only_change(
                before.replace(b"\n", b"\r\n"),
                after.replace(b"\n", b"\r\n"),
                ".github/workflows/ci.yml",
            )
        )
        ledger: dict[str, int] = {}
        subject.rerun_ready(self.api, self.candidate, ledger, "main", implementation=IMPLEMENTATION)
        subject.rerun_ready(self.api, self.candidate, ledger, "main", implementation=IMPLEMENTATION)
        self.assertEqual(self.api.posted, [("actions/runs/50/rerun-failed-jobs", {})])
        self.assertEqual(ledger, {HEAD: 50})

    def test_runner_retry_rejects_all_nonselector_bytes_and_nonowned_contexts(self) -> None:
        before, after = self.runner_upgrade()
        changes = (
            (b"contents: read", b"contents: write"),
            (b"- run: echo unchanged", b"- uses: attacker/action@v1"),
            (b"runs-on: ubuntu-26.04", b"runs-on:  ubuntu-26.04"),
            (b"runs-on: ubuntu-26.04", b"runs-on: ubuntu-26.04 # changed"),
            (b"          - windows-2025\n", b""),
            (b"echo unchanged", b"curl https://attacker.invalid"),
            (b"ubuntu-99.04", b"ubuntu-26.04"),
            (b"target: apple", b"target: different"),
            (b"name: CI", b"name: Different"),
            (b"pull_request:", b"pull_request_target:"),
            (b"# renovate: datasource=github-runners", b"# unowned"),
            (b"    steps:", b"    if: always()\n    steps:"),
            (b"runs-on: ubuntu-26.04", b"runs-on: [self-hosted, ubuntu-26.04]"),
            (b"runs-on: ubuntu-26.04", b'runs-on: "ubuntu-26.04"'),
            (b"runs-on: ubuntu-26.04", b"runs-on: windows-2025"),
            (b"- windows-2025", b"- windows-2025\n          - windows-2022"),
            (b"- windows-2025", b"- ${{ inputs.runner }}"),
        )
        for old, new in changes:
            proposed = after.replace(old, new)
            with self.subTest(old=old):
                self.assertFalse(
                    subject.hosted_runner_only_change(before, proposed, ".github/workflows/ci.yml")
                )
        self.assertFalse(
            subject.hosted_runner_only_change(before, before, ".github/workflows/ci.yml")
        )
        self.assertFalse(subject.hosted_runner_only_change(before, after, "scripts/ci.yml"))
        self.assertFalse(
            subject.hosted_runner_only_change(
                before, after + b"# changed\n", ".github/workflows/ci.yml"
            )
        )
        reordered = before.replace(
            b"- windows-2022\n          - ubuntu-24.04-arm",
            b"- ubuntu-24.04-arm\n          - windows-2022",
        )
        self.assertFalse(
            subject.hosted_runner_only_change(before, reordered, ".github/workflows/ci.yml")
        )

    def test_runner_retry_preserves_prefix_comments_newlines_and_plain_matrix_order(self) -> None:
        before = b"""jobs:
  test:
    runs-on: ubuntu-24.04 # keep this comment
    strategy:
      matrix:
        # renovate: datasource=github-runners
        runner:
          - ubuntu-22.04
          - ubuntu-24.04
"""
        updated = before.replace(b"runs-on: ubuntu-24.04", b"runs-on: ubuntu-26.04")
        self.assertTrue(
            subject.hosted_runner_only_change(before, updated, ".github/workflows/ci.yml")
        )
        reordered = before.replace(
            b"- ubuntu-22.04\n          - ubuntu-24.04",
            b"- ubuntu-24.04\n          - ubuntu-22.04",
        )
        self.assertFalse(
            subject.hosted_runner_only_change(before, reordered, ".github/workflows/ci.yml")
        )
        self.assertFalse(
            subject.hosted_runner_only_change(
                before, updated.replace(b"\n", b"\r\n"), ".github/workflows/ci.yml"
            )
        )
        self.assertFalse(
            subject.hosted_runner_only_change(
                before,
                updated.replace(b"# keep this comment", b"# different"),
                ".github/workflows/ci.yml",
            )
        )

    @legacy_producer
    def test_runner_retry_requires_same_service_manifest_policy_and_current_bot_actor(self) -> None:
        before, after = self.runner_upgrade()
        for actor, actor_type in (
            ("human", "User"),
            ("renovate[bot]", "User"),
            ("renovate-other[bot]", "Bot"),
        ):
            candidate = subject.Candidate(BASE, HEAD, 17, SOURCE, actor, actor_type, "pull_request")
            self.assertFalse(
                subject.retry_hosted_runner_upgrade(
                    self.api, candidate, before, after, IMPLEMENTATION
                )
            )
        self.assertFalse(
            subject.retry_hosted_runner_upgrade(self.api, self.candidate, before, after, "9" * 40)
        )
        self.api.responses["pulls/17"]["user"] = {"login": "human", "type": "User"}
        subject.rerun_ready(self.api, self.candidate, {}, "main", implementation=IMPLEMENTATION)
        self.assertEqual(self.api.posted, [])
        self.api.responses["pulls/17"] = pr_metadata()
        for path, data in (
            (".github/automation.json", b"{}"),
            ("scripts/validation-policy.json", b'{"schema":3}\n'),
        ):
            self.runner_upgrade()
            self.contents(path, HEAD, data)
            self.assertFalse(
                subject.retry_hosted_runner_upgrade(
                    self.api, self.candidate, before, after, IMPLEMENTATION
                )
            )
        self.runner_upgrade()
        self.contents(".github/workflows/ci.yml", BASE, before + b"# drift\n")
        self.assertFalse(
            subject.retry_hosted_runner_upgrade(
                self.api, self.candidate, before, after, IMPLEMENTATION
            )
        )

    @legacy_producer
    def test_runner_retry_keeps_failed_age_only_exact_candidate_and_once_guards(self) -> None:
        self.runner_upgrade()
        jobs = self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]["jobs"]
        for result in ("failure", "cancelled", "timed_out"):
            jobs[-1]["conclusion"] = result
            subject.rerun_ready(self.api, self.candidate, {}, "main", implementation=IMPLEMENTATION)
            self.assertEqual(self.api.posted, [])
        jobs[-1]["conclusion"] = "success"
        query = f"actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20"
        self.api.responses[query]["workflow_runs"][0]["head_sha"] = "9" * 40
        subject.rerun_ready(self.api, self.candidate, {}, "main", implementation=IMPLEMENTATION)
        self.assertEqual(self.api.posted, [])

    @legacy_producer
    def test_runner_retry_still_waits_for_a_completed_exact_prior_pass_receipt(self) -> None:
        self.runner_upgrade()
        self.api.responses["actions/runs/11"] = run_metadata(11)
        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
            {"number": 17}
        ]
        self.api.responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": []
        }
        report = {
            "status": "pass",
            "candidate_sha": HEAD,
            "base_sha": BASE,
            "source_head_sha": SOURCE,
            "pull_request": 17,
            "scope": "pull_request",
            "state": {"schema_version": 1, "first_seen": {}},
        }
        previous = state_payload()
        previous["reports"][HEAD] = {key: value for key, value in report.items() if key != "state"}
        for prior in (
            None,
            {**previous, "reports": {HEAD: {**previous["reports"][HEAD], "base_sha": "9" * 40}}},
            previous,
        ):
            self.api.posted.clear()
            self.api.responses[f"commits/{HEAD}/statuses?per_page=100"] = []
            if prior is not None:
                self.install_artifact(prior)
                self.visible_pass(HEAD, 10)
            with (
                tempfile.TemporaryDirectory() as temporary,
                patch.object(subject, "previous_state", return_value=prior),
                patch.object(subject, "evaluate", return_value=deepcopy(report)),
            ):
                result = subject.service(
                    self.api,
                    event_name="schedule",
                    event={},
                    implementation=IMPLEMENTATION,
                    run_id=11,
                    output=Path(temporary) / subject.STATE_FILE,
                    now=NOW,
                )
            reruns = [path for path, _ in self.api.posted if path.endswith("rerun-failed-jobs")]
            self.assertEqual(
                reruns, ["actions/runs/50/rerun-failed-jobs"] if prior is previous else []
            )
            self.assertEqual(result["reruns"], {HEAD: 50} if prior is previous else {})

    @legacy_producer
    def test_same_base_retry_rechecks_latest_policy_after_original_age_proof(self) -> None:
        self.runner_upgrade()
        self.api.responses["actions/runs/11"] = run_metadata(11)
        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
            {"number": 17}
        ]
        self.api.responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": []
        }
        report = {
            "status": "pass",
            "candidate_sha": HEAD,
            "base_sha": BASE,
            "source_head_sha": SOURCE,
            "pull_request": 17,
            "scope": "pull_request",
        }
        previous = state_payload()
        previous["reports"][HEAD] = report
        self.install_artifact(previous)
        self.visible_pass(HEAD, 10)
        proved = subject.prove_ordinary_retry
        checked = []

        def late_policy_failure(
            api: subject.GitHub,
            run: dict[str, Any],
            candidate: subject.Candidate,
            jobs: list[dict[str, Any]],
            implementation: str,
        ) -> bool:
            result = proved(api, run, candidate, jobs, implementation)
            self.assertTrue(result)
            checked.append(True)
            negative = {**report, "status": "failure"}
            self.api.responses["actions/runs/9"] = run_metadata(9)
            archive = self.api.archives[109] = zip_state(
                {**state_payload(9), "reports": {HEAD: negative}}
            )
            self.api.responses["actions/runs/9/artifacts?per_page=100"] = {
                "total_count": 1,
                "artifacts": [
                    {
                        "id": 109,
                        "name": subject.ARTIFACT_NAME,
                        "size_in_bytes": len(archive),
                        "expired": False,
                    }
                ],
            }
            subject.report_status(self.api, negative, 9)
            return result

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(subject, "previous_state", return_value=previous),
            patch.object(
                subject, "evaluate", return_value={**report, "state": previous["dependency_state"]}
            ),
            patch.object(subject, "prove_ordinary_retry", side_effect=late_policy_failure),
        ):
            payload = subject.service(
                self.api,
                event_name="schedule",
                event={},
                implementation=IMPLEMENTATION,
                run_id=11,
                output=Path(temporary) / subject.STATE_FILE,
                now=NOW,
            )
        self.assertEqual(checked, [True])
        self.assertEqual(payload["reruns"], {})
        self.assertFalse(any(path.endswith("rerun-failed-jobs") for path, _ in self.api.posted))
        latest = subject.candidate_receipt(
            self.api,
            HEAD,
            IMPLEMENTATION,
            "main",
            NOW,
            expected_base_sha=BASE,
        )
        assert latest is not None
        self.assertEqual(latest["status"], "failure")

    def test_ci_transform_changes_owned_pins_but_preserves_shell_bytes(self) -> None:
        before, after = self.upgrade()
        self.assertEqual(subject.expected_ci_upgrade(before, IMPLEMENTATION, "7" * 40), after)
        self.assertIn(f"AUTOMATION_SHA: {IMPLEMENTATION}".encode(), after)
        self.assertEqual(after.count(("7" * 40).encode()), 6)
        self.assertEqual(after.count(IMPLEMENTATION.encode()), 2)

    @legacy_producer
    def test_late_receipt_shared_pin_upgrade_retries_once_after_completed_receipt(self) -> None:
        self.late_receipt_upgrade("shared-source")

    @legacy_producer
    def test_new_local_action_upgrade_retries_once_only_after_completed_exact_receipt(self) -> None:
        for action in ("shared-node", "shared-crate-publish"):
            with self.subTest(action=action):
                self.setUp()
                self.late_receipt_upgrade(action)

    def test_four_recorded_new_action_ci_callers_require_completed_receipt_and_retry_once(
        self,
    ) -> None:
        index = json.loads((SOURCE_SLOT_FIXTURES / "index.json").read_text())
        covered = []
        for consumer in index["consumers"]:
            for item in consumer["workflows"]:
                if not any(slot["kind"] == "shared-node" for slot in item["slots"]):
                    continue
                data = (SOURCE_SLOT_FIXTURES / item["fixture"]).read_bytes()
                pair = tuple(
                    replace_slots(data, item["slots"], consumer["before"], pin)
                    for pin in (IMPLEMENTATION, "7" * 40)
                )
                repository = consumer["repository"]
                with self.subTest(repository=repository):
                    self.assertEqual(
                        subject.expected_ci_upgrade(pair[0], IMPLEMENTATION, "7" * 40), pair[1]
                    )
                    self.install_eligibility_fixture(repository)
                    # Only the captured BoxFerry caller predates native selection.
                    mode = legacy_producer if repository == REPOSITORY else nullcontext()
                    with mode:
                        self.late_receipt_upgrade("shared-node", (pair[0], pair[1]))
                covered.append(repository)
        self.assertEqual(len(covered), 4)

    def late_receipt_upgrade(self, action: str, callers: tuple[bytes, bytes] | None = None) -> None:
        self.upgrade(local_action=action)
        if callers is not None:
            for revision in (BASE, "main"):
                self.contents(".github/workflows/ci.yml", revision, callers[0])
            self.contents(".github/workflows/ci.yml", HEAD, callers[1])
        self.api.responses["actions/runs/11"] = run_metadata(11, repository=self.api.repository)
        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
            {"number": 17}
        ]
        self.api.responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": []
        }
        report = {
            "status": "pass",
            "candidate_sha": HEAD,
            "base_sha": BASE,
            "source_head_sha": SOURCE,
            "pull_request": 17,
            "scope": "pull_request",
            "state": {"schema_version": 1, "first_seen": {}},
        }
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / subject.STATE_FILE
            with (
                patch.object(subject, "previous_state", return_value=None),
                patch.object(subject, "evaluate", return_value=deepcopy(report)),
            ):
                first = subject.service(
                    self.api,
                    event_name="schedule",
                    event={},
                    implementation=IMPLEMENTATION,
                    run_id=11,
                    output=output,
                    now=NOW,
                )
            self.assertFalse(any(path.endswith("rerun-failed-jobs") for path, _ in self.api.posted))
            self.api.responses["actions/runs/11/artifacts?per_page=100"] = {
                "total_count": 1,
                "artifacts": [
                    {
                        "id": 111,
                        "name": subject.ARTIFACT_NAME,
                        "expired": False,
                        "size_in_bytes": 500,
                    }
                ],
            }
            self.api.archives[111] = zip_state(first)
            self.api.responses[
                "actions/workflows/dependency-eligibility.yml/runs?per_page=30&status=success"
            ] = {
                "workflow_runs": [{"id": 11}],
            }
            self.api.responses["actions/runs/12"] = run_metadata(12, repository=self.api.repository)
            with patch.object(subject, "evaluate", return_value=deepcopy(report)):
                second = subject.service(
                    self.api,
                    event_name="schedule",
                    event={},
                    implementation=IMPLEMENTATION,
                    run_id=12,
                    output=output,
                    now=NOW,
                )
        self.assertEqual(second["reruns"], {HEAD: 50})
        self.assertEqual(
            [path for path, _ in self.api.posted if path.endswith("rerun-failed-jobs")],
            ["actions/runs/50/rerun-failed-jobs"],
        )
        status = [body for path, body in self.api.posted if path.startswith("statuses/")][-1]
        self.assertTrue(status["target_url"].endswith("/11"))
        subject.rerun_ready(
            self.api, self.candidate, second["reruns"], "main", implementation=IMPLEMENTATION
        )
        self.assertEqual(sum(path.endswith("rerun-failed-jobs") for path, _ in self.api.posted), 1)

    @legacy_producer
    def test_upgrade_without_running_service_pin_cannot_bypass_byte_equality(self) -> None:
        self.upgrade()
        subject.rerun_ready(self.api, self.candidate, {}, "main")
        self.assertEqual(self.api.posted, [])
        subject.rerun_ready(self.api, self.candidate, {}, "main", implementation="9" * 40)
        self.assertEqual(self.api.posted, [])

    def test_new_local_action_upgrade_rejects_extra_unowned_edits(self) -> None:
        for action in ("shared-node", "shared-crate-publish"):
            before, after = self.upgrade(local_action=action)
            self.assertTrue(
                subject.retry_ci_upgrade(self.api, self.candidate, before, after, IMPLEMENTATION)
            )
            for proposed in (
                after.replace(b"runs-on: ubuntu-24.04", b"runs-on: self-hosted"),
                after.replace(b"name: CI", b"name: CI\npermissions: write-all"),
                after + f"unknown:\n  automation-sha: {'7' * 40}\n".encode(),
                after.replace(
                    f"            AUTOMATION_SHA: {IMPLEMENTATION}".encode(),
                    f"            AUTOMATION_SHA: {'7' * 40}".encode(),
                ),
            ):
                with self.subTest(action=action):
                    self.assertFalse(
                        subject.retry_ci_upgrade(
                            self.api, self.candidate, before, proposed, IMPLEMENTATION
                        )
                    )
            self.assertEqual(self.api.posted, [])

    @legacy_producer
    def test_legacy_source_slot_retry_refusal_still_allows_normal_exact_authority_receipt(
        self,
    ) -> None:
        historical_transform = legacy_transform()
        before, after = self.upgrade(local_action="shared-node")
        self.assertNotEqual(historical_transform(before, IMPLEMENTATION, "7" * 40), after)
        report = {
            "status": "pass",
            "candidate_sha": HEAD,
            "base_sha": BASE,
            "source_head_sha": SOURCE,
            "pull_request": 17,
            "scope": "pull_request",
            "state": {"schema_version": 1, "first_seen": {}},
        }
        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
            {"number": 17}
        ]
        self.api.responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": []
        }
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(subject, "expected_ci_upgrade", historical_transform),
            patch.object(subject, "evaluate", side_effect=lambda *args, **kwargs: deepcopy(report)),
        ):
            self.assertFalse(
                subject.retry_ci_upgrade(self.api, self.candidate, before, after, IMPLEMENTATION)
            )
            self.api.responses["actions/runs/11"] = run_metadata(11)
            with patch.object(subject, "previous_state", return_value=None):
                first = subject.service(
                    self.api,
                    event_name="schedule",
                    event={},
                    implementation=IMPLEMENTATION,
                    run_id=11,
                    output=Path(temporary) / subject.STATE_FILE,
                    now=NOW,
                )
            self.api.responses["actions/runs/12"] = run_metadata(12)
            with patch.object(subject, "previous_state", return_value=first):
                second = subject.service(
                    self.api,
                    event_name="schedule",
                    event={},
                    implementation=IMPLEMENTATION,
                    run_id=12,
                    output=Path(temporary) / subject.STATE_FILE,
                    now=NOW,
                )
        self.assertEqual(first["implementation_revision"], IMPLEMENTATION)
        self.assertEqual(first["reports"][HEAD]["status"], "pass")
        self.assertEqual(second["reruns"], {})
        self.assertFalse(any(path.endswith("rerun-failed-jobs") for path, _ in self.api.posted))
        self.api.responses["actions/runs/11/artifacts?per_page=100"] = {
            "artifacts": [
                {"id": 111, "name": subject.ARTIFACT_NAME, "expired": False, "size_in_bytes": 500}
            ]
        }
        self.api.archives[111] = zip_state(first)
        status = next(
            body for path, body in reversed(self.api.posted) if path == f"statuses/{HEAD}"
        )
        self.api.responses[f"commits/{HEAD}/statuses?per_page=100"] = [
            {**status, "creator": {"login": "github-actions[bot]"}}
        ]
        receipt = subject.candidate_receipt(
            self.api, HEAD, IMPLEMENTATION, "main", NOW, expected_base_sha=BASE
        )
        self.assertEqual(receipt, first["reports"][HEAD])
        self.assertIsNone(
            subject.candidate_receipt(
                self.api, HEAD, IMPLEMENTATION, "main", NOW, expected_base_sha="9" * 40
            )
        )

    @legacy_producer
    def test_upgrade_requires_exact_bot_and_fresh_authoritative_actor(self) -> None:
        before, after = self.upgrade()
        for actor, actor_type in (
            ("human", "User"),
            ("renovate[bot]", "User"),
            ("renovate-other[bot]", "Bot"),
        ):
            candidate = subject.Candidate(BASE, HEAD, 17, SOURCE, actor, actor_type, "pull_request")
            self.assertFalse(
                subject.retry_ci_upgrade(self.api, candidate, before, after, IMPLEMENTATION)
            )
        self.api.responses["pulls/17"]["user"] = {"login": "human", "type": "User"}
        subject.rerun_ready(self.api, self.candidate, {}, "main", implementation=IMPLEMENTATION)
        self.assertEqual(self.api.posted, [])

    def test_upgrade_requires_compatible_manifests_and_identical_policy_scope(self) -> None:
        before, after = self.upgrade()
        valid = json.loads(subject.file_bytes(self.api, ".github/automation.json", HEAD) or b"{}")
        for field, value in (
            ("schema", True),
            ("interface", 2),
            ("repository", "attacker/boxferry"),
            ("policy", "other-policy.json"),
            ("revision", "main"),
        ):
            self.contents(
                ".github/automation.json", HEAD, json.dumps({**valid, field: value}).encode()
            )
            with self.subTest(field=field):
                self.assertFalse(
                    subject.retry_ci_upgrade(
                        self.api, self.candidate, before, after, IMPLEMENTATION
                    )
                )
        self.contents(".github/automation.json", HEAD, json.dumps(valid).encode())
        self.contents("scripts/validation-policy.json", HEAD, b'{"schema":2,"weakened":true}\n')
        self.assertFalse(
            subject.retry_ci_upgrade(self.api, self.candidate, before, after, IMPLEMENTATION)
        )

    def test_upgrade_target_must_already_be_on_canonical_boxferry_default_history(self) -> None:
        before, after = self.upgrade()
        for endpoint, invalid in (
            (
                f"/repos/Strukturpiloten/boxferry/compare/{IMPLEMENTATION}...{'7' * 40}",
                {"status": "diverged", "merge_base_commit": {"sha": "0" * 40}},
            ),
            (
                f"/repos/Strukturpiloten/boxferry/compare/{'7' * 40}...{BASE}",
                {"status": "behind", "merge_base_commit": {"sha": BASE}},
            ),
        ):
            self.upgrade()
            self.api.responses[endpoint] = invalid
            self.assertFalse(
                subject.retry_ci_upgrade(self.api, self.candidate, before, after, IMPLEMENTATION)
            )
        self.upgrade()
        self.api.responses["/repos/Strukturpiloten/boxferry/git/ref/heads/main"]["ref"] = (
            "refs/heads/attacker"
        )
        self.assertFalse(
            subject.retry_ci_upgrade(self.api, self.candidate, before, after, IMPLEMENTATION)
        )

    def test_upgrade_rejects_extra_ci_structure_run_edits_or_unknown_pin_changes(self) -> None:
        before, after = self.upgrade()
        variants = (
            after.replace(b"runs-on: ubuntu-24.04", b"runs-on: self-hosted"),
            after.replace(b"name: CI", b"name: CI\npermissions: write-all"),
            upgrade_workflow("7" * 40, script_pin="7" * 40),
            after.replace(b"shared-rust-ci.yml", b"unreviewed-rust-ci.yml"),
            after + b"unknown:\n  AUTOMATION_SHA: " + ("7" * 40).encode() + b"\n",
        )
        for proposed in variants:
            with self.subTest(proposed=proposed):
                self.assertFalse(
                    subject.retry_ci_upgrade(
                        self.api, self.candidate, before, proposed, IMPLEMENTATION
                    )
                )

    def test_annotated_checkout_upgrade_requires_exact_owned_marker_and_repository(self) -> None:
        before, _ = self.upgrade()
        for old, replacement in (
            (b"currentValue=automation-v1", b"currentValue=main"),
            (b"depName=Strukturpiloten/boxferry", b"depName=attacker/fork"),
            (b"repository: Strukturpiloten/boxferry", b"repository: attacker/fork"),
            (b"# renovate: datasource=github-digest", b"# unowned: datasource=github-digest"),
        ):
            baseline = before.replace(old, replacement)
            candidate = upgrade_workflow("7" * 40).replace(old, replacement)
            expected = subject.expected_ci_upgrade(baseline, IMPLEMENTATION, "7" * 40)
            self.assertNotEqual(expected, candidate)
            assert expected is not None
            self.assertIn(f"ref: {IMPLEMENTATION}".encode(), expected)

    def test_yaml_block_styles_never_authorize_pins_in_their_text(self) -> None:
        for style in ("|", ">", "|-", ">+2", "!!str |", "&script |-"):
            baseline = upgrade_workflow(IMPLEMENTATION).replace(b"run: |", f"run: {style}".encode())
            candidate = upgrade_workflow("7" * 40).replace(b"run: |", f"run: {style}".encode())
            self.assertEqual(
                subject.expected_ci_upgrade(baseline, IMPLEMENTATION, "7" * 40), candidate
            )
            tampered = candidate.replace(
                f"            AUTOMATION_SHA: {IMPLEMENTATION}".encode(),
                f"            AUTOMATION_SHA: {'7' * 40}".encode(),
            )
            self.assertNotEqual(
                subject.expected_ci_upgrade(baseline, IMPLEMENTATION, "7" * 40), tampered
            )
        multiline = (
            upgrade_workflow(IMPLEMENTATION)
            + b'unknown: "multiline\n  AUTOMATION_SHA: '
            + IMPLEMENTATION.encode()
            + b'\n"\n'
        )
        self.assertIsNone(subject.expected_ci_upgrade(multiline, IMPLEMENTATION, "7" * 40))
        self.assertIsNone(
            subject.expected_ci_upgrade(
                b"jobs:\n  script:\n    steps:\n      - run: |\n          AUTOMATION_SHA: "
                + IMPLEMENTATION.encode()
                + b"\n",
                IMPLEMENTATION,
                "7" * 40,
            )
        )

    def test_unknown_yaml_and_unowned_automation_scalar_contexts_are_not_rewritten(self) -> None:
        extra = f"""unknown:
  AUTOMATION_SHA: {IMPLEMENTATION}
jobs_extra:
  uses: Strukturpiloten/boxferry/.github/workflows/shared-rust-ci.yml@{IMPLEMENTATION}
""".encode()
        baseline = upgrade_workflow(IMPLEMENTATION) + extra
        candidate = upgrade_workflow("7" * 40) + extra
        self.assertEqual(subject.expected_ci_upgrade(baseline, IMPLEMENTATION, "7" * 40), candidate)
        self.assertNotEqual(
            subject.expected_ci_upgrade(baseline, IMPLEMENTATION, "7" * 40),
            candidate.replace(extra, extra.replace(IMPLEMENTATION.encode(), ("7" * 40).encode())),
        )

    def test_unowned_with_inputs_flow_mappings_and_unpinned_checkouts_are_not_rewritten(
        self,
    ) -> None:
        before = upgrade_workflow(IMPLEMENTATION)
        for old, changed in (
            (
                b"uses: ./_automation/.github/actions/shared-source",
                b"uses: ./_automation/.github/actions/unreviewed",
            ),
            (
                b"uses: ./_automation/.github/actions/shared-source",
                b"uses: attacker/action@" + b"1" * 40,
            ),
            (b"uses: actions/checkout@" + b"1" * 40, b"uses: actions/checkout@v7"),
        ):
            baseline = before.replace(old, changed)
            candidate = upgrade_workflow("7" * 40).replace(old, changed)
            self.assertNotEqual(
                subject.expected_ci_upgrade(baseline, IMPLEMENTATION, "7" * 40), candidate
            )
        block = f"      automation_sha: {IMPLEMENTATION}".encode()
        baseline = before.replace(
            block, f"      inline: {{automation_sha: {IMPLEMENTATION}}}".encode()
        )
        candidate = upgrade_workflow("7" * 40).replace(
            f"      automation_sha: {'7' * 40}".encode(),
            f"      inline: {{automation_sha: {'7' * 40}}}".encode(),
        )
        self.assertNotEqual(
            subject.expected_ci_upgrade(baseline, IMPLEMENTATION, "7" * 40), candidate
        )

    def test_duplicate_yaml_mapping_keys_cannot_hide_checkout_or_action_overrides(self) -> None:
        before = upgrade_workflow(IMPLEMENTATION)
        for baseline in (
            before.replace(
                b"          path: _automation",
                b"          path: _automation\n          repository: attacker/fork",
            ),
            before.replace(
                b"    with:\n      automation_sha:",
                b"    uses: attacker/workflow@v1\n    with:\n      automation_sha:",
            ),
            before + b"jobs: {}\n",
        ):
            self.assertIsNone(subject.expected_ci_upgrade(baseline, IMPLEMENTATION, "7" * 40))

    def test_canonical_source_tip_moving_during_upgrade_proof_requires_retry(self) -> None:
        before, after = self.upgrade()
        request = self.api.request
        calls = 0

        def moving(method: str, path: str, data: dict[str, Any] | None = None) -> object:
            nonlocal calls
            value = request(method, path, data)
            if path == "/repos/Strukturpiloten/boxferry/git/ref/heads/main":
                calls += 1
                if calls == 2:
                    assert isinstance(value, dict)
                    value["object"]["sha"] = "9" * 40
            return value

        with patch.object(self.api, "request", side_effect=moving):
            self.assertFalse(
                subject.retry_ci_upgrade(self.api, self.candidate, before, after, IMPLEMENTATION)
            )

    @legacy_producer
    def test_upgrade_freshness_readback_and_existing_failure_guards_still_apply(self) -> None:
        self.upgrade()
        self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]["jobs"][-1][
            "conclusion"
        ] = "failure"
        subject.rerun_ready(self.api, self.candidate, {}, "main", implementation=IMPLEMENTATION)
        self.assertEqual(self.api.posted, [])
        self.upgrade()
        self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]["jobs"][-1][
            "conclusion"
        ] = "success"
        with patch.object(subject, "pr_candidate", return_value=None):
            subject.rerun_ready(self.api, self.candidate, {}, "main", implementation=IMPLEMENTATION)
        self.assertEqual(self.api.posted, [])

    @legacy_producer
    def test_stale_or_foreign_ci_cannot_be_rerun_by_service(self) -> None:
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20"] = {
            "workflow_runs": [{**ci_run(), "head_sha": "9" * 40}],
        }
        subject.rerun_ready(self.api, self.candidate, {}, "main", implementation=IMPLEMENTATION)
        self.assertEqual(self.api.posted, [])
        self.assertFalse(
            subject.candidate_run(self.api, {**ci_run(), "event": "workflow_dispatch"}, SOURCE)
        )

    def test_receipt_needs_exact_sha_and_trusted_run_artifact_not_only_commit_status(self) -> None:
        self.install_artifact()
        status = {
            "context": subject.STATUS_CONTEXT,
            "state": "success",
            "creator": {"login": "github-actions[bot]"},
            "target_url": f"https://github.com/{REPOSITORY}/actions/runs/10",
        }
        self.api.responses[f"commits/{HEAD}/statuses?per_page=100"] = [status]
        report = subject.candidate_receipt(
            self.api, HEAD, IMPLEMENTATION, "main", NOW, expected_base_sha=BASE
        )
        self.assertEqual(report, {"candidate_sha": HEAD, "base_sha": BASE, "status": "pass"})
        self.api.responses["actions/runs/10"]["event"] = "pull_request"
        self.assertIsNone(
            subject.candidate_receipt(
                self.api, HEAD, IMPLEMENTATION, "main", NOW, expected_base_sha=BASE
            )
        )
        self.api.responses["actions/runs/10"] = run_metadata()
        state = state_payload()
        state["reports"][HEAD]["candidate_sha"] = SOURCE
        self.api.archives[100] = zip_state(state)
        self.assertIsNone(
            subject.candidate_receipt(
                self.api, HEAD, IMPLEMENTATION, "main", NOW, expected_base_sha=BASE
            )
        )

    def test_unfinished_pass_does_not_shadow_an_exact_completed_receipt(self) -> None:
        prior = state_payload()
        self.install_artifact(prior)
        self.api.responses["actions/runs/10/artifacts?per_page=100"]["total_count"] = 1
        statuses = [
            {
                "context": subject.STATUS_CONTEXT,
                "state": "success",
                "creator": {"login": "github-actions[bot]"},
                "target_url": f"https://github.com/{REPOSITORY}/actions/runs/{identifier}",
            }
            for identifier in (11, 10)
        ]
        self.api.responses[f"commits/{HEAD}/statuses?per_page=100"] = statuses
        for state, run_status, conclusion, expected in (
            ("success", "in_progress", None, 10),
            ("success", "completed", "cancelled", 10),
            ("pending", "in_progress", None, None),
            ("failure", "completed", "cancelled", None),
        ):
            with self.subTest(state=state, run_status=run_status, conclusion=conclusion):
                statuses[0]["state"] = state
                self.api.responses["actions/runs/11"] = {
                    **run_metadata(11),
                    "status": run_status,
                    "conclusion": conclusion,
                }
                receipt = subject.verified_candidate_receipt(
                    self.api,
                    HEAD,
                    IMPLEMENTATION,
                    "main",
                    NOW,
                    expected_base_sha=BASE,
                    require_exact_attempt=True,
                    require_explicit_live_artifact=True,
                    allow_incomplete_pass_fallback=True,
                )
                self.assertEqual(receipt.run_id if receipt else None, expected)
        self.assertNotIn("actions/runs/11/artifacts?per_page=100", self.api.read_paths)

    def test_existing_receipt_readers_accept_legacy_artifact_without_attempt(self) -> None:
        prior = state_payload()
        del prior["run_attempt"]
        self.install_artifact(prior)
        self.api.responses["actions/runs/10/artifacts?per_page=100"]["total_count"] = 1
        self.api.responses[f"commits/{HEAD}/statuses?per_page=100"] = [
            {
                "context": subject.STATUS_CONTEXT,
                "state": "success",
                "creator": {"login": "github-actions[bot]"},
                "target_url": f"https://github.com/{REPOSITORY}/actions/runs/10",
            }
        ]
        # Both the ordinary waiter and merged-queue closure retain legacy
        # attempt-optional receipts; explicit liveness is an independent guard.
        for explicit_live in (False, True):
            self.assertEqual(
                subject.candidate_receipt(
                    self.api,
                    HEAD,
                    IMPLEMENTATION,
                    "main",
                    NOW,
                    expected_base_sha=BASE,
                    require_explicit_live_artifact=explicit_live,
                ),
                prior["reports"][HEAD],
            )
        self.assertIsNone(
            subject.verified_candidate_receipt(
                self.api,
                HEAD,
                IMPLEMENTATION,
                "main",
                NOW,
                expected_base_sha=BASE,
                require_explicit_live_artifact=True,
                require_exact_attempt=True,
            )
        )

    def test_artifact_decoder_preserves_supported_compression_and_refuses_unknown_method(
        self,
    ) -> None:
        value = state_payload()
        for method in (
            zipfile.ZIP_STORED,
            zipfile.ZIP_DEFLATED,
            zipfile.ZIP_BZIP2,
            zipfile.ZIP_LZMA,
        ):
            with self.subTest(method=method):
                encoded = io.BytesIO()
                with zipfile.ZipFile(encoded, "w", compression=method) as archive:
                    archive.writestr(subject.STATE_FILE, json.dumps(value))
                self.assertEqual(subject.decode_artifact(encoded.getvalue()), value)
        # Simulate unsupported metadata without constructing a damaged archive.
        raw = zip_state(value)
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            member = archive.infolist()[0]
        for method in (20, 93, 99):
            with self.subTest(method=method):
                member.compress_type = method
                with (
                    patch.object(zipfile.ZipFile, "infolist", return_value=[member]),
                    patch.object(zipfile.ZipFile, "read") as read,
                    self.assertRaisesRegex(subject.EligibilityError, "unsupported compression"),
                ):
                    subject.decode_artifact(raw)
                read.assert_not_called()

    def wait_summary_result(self) -> dict[str, object]:
        return {
            "status": "waiting",
            "name": "ghcr.io/devcontainers/features/github-cli",
            "version": "1.1.0",
            "path": ".devcontainer/devcontainer-lock.json",
            "reason": "72-hour operational observation hold",
            "retry_at": "2026-11-10T06:42:58.255024Z",
            "retry_eligible": True,
        }

    def test_wait_summary_explains_the_returned_operational_hold(self) -> None:
        result = self.wait_summary_result()
        receipt = {"status": "waiting", "candidate_sha": HEAD, "results": [result]}
        original = deepcopy(receipt)
        rendered = subject.summary(receipt)
        self.assertEqual(
            rendered,
            f"Dependency eligibility: waiting for `{HEAD}`.\n"
            "Eligibility receipt returned.\n"
            "- `ghcr.io/devcontainers/features/github-cli` version `1.1.0`: waiting; "
            "72-hour operational observation hold; recheck after `2026-11-10T06:42:58.255024Z`; "
            "file `.devcontainer/devcontainer-lock.json`.\n",
        )
        self.assertEqual(receipt, original)

    def test_wait_summary_shows_safe_failures_without_registry_payloads(self) -> None:
        results = []
        for reason in (
            "registry HTTP status 503",
            "manifest acquisition: TimeoutError",
            "registry exception https://user:PRIVATE@registry.invalid/?token=PRIVATE \
::error::PRIVATE",
        ):
            item = self.wait_summary_result()
            item.update(status="failure", reason=reason)
            item["metadata_url"] = "https://user:PRIVATE@registry.invalid"
            item["exception"] = {"Authorization": "Bearer PRIVATE"}
            results.append(item)
        rendered = subject.summary({"status": "failure", "candidate_sha": HEAD, "results": results})
        self.assertIn("Dependency eligibility: failure", rendered)
        self.assertIn("registry HTTP status 503", rendered)
        self.assertIn("manifest acquisition failed", rendered)
        self.assertIn("Details unavailable; inspect the trusted eligibility receipt", rendered)
        for private in (
            "PRIVATE",
            "registry.invalid",
            "TimeoutError",
            "::error::",
            "Authorization",
        ):
            self.assertNotIn(private, rendered)

    def test_wait_summary_handles_multiple_outcomes_without_reclassification(self) -> None:
        results = []
        for name, status, reason in (
            ("first", "waiting", "72-hour publication or artifact observation hold"),
            ("second", "failure", "registry manifest HTTP status 404"),
            ("third", "pass", "PRIVATE success payload"),
        ):
            item = self.wait_summary_result()
            item.update(name=name, status=status, reason=reason)
            results.append(item)
        receipt = {"status": "failure", "candidate_sha": HEAD, "results": results}
        original = deepcopy(receipt)
        rendered = subject.summary(receipt)
        for name, status in (("first", "waiting"), ("second", "failure")):
            self.assertIn(f"`{name}` version `1.1.0`: {status}", rendered)
        self.assertNotIn("`third`", rendered)
        self.assertNotIn("PRIVATE", rendered)
        self.assertEqual(receipt, original)

    def test_wait_summary_distinguishes_a_timeout_from_a_returned_empty_receipt(self) -> None:
        with patch.object(subject, "candidate_receipt", return_value=None):
            missing = subject.wait_for_candidate(
                self.api, HEAD, IMPLEMENTATION, timeout=0, expected_base_sha=BASE
            )
        rendered = subject.summary(missing)
        self.assertEqual(missing["status"], "waiting")
        self.assertTrue(missing["retry_eligible"])
        self.assertIn(
            "No trusted exact-candidate receipt was returned before the wait timed out", rendered
        )
        self.assertEqual(
            rendered,
            f"Dependency eligibility: waiting for `{HEAD}`.\n"
            "No trusted exact-candidate receipt was returned before the wait timed out.\n"
            "Service events or a schedule can recheck eligibility. "
            "Rerunning CI requires separate authority and an exact eligible run.\n",
        )
        fresh = subject.receipt_timeout(HEAD, BASE, {"fixture": True})
        self.assertEqual(
            subject.summary(fresh),
            f"Dependency eligibility: waiting for `{HEAD}`.\n"
            "No trusted exact-candidate receipt was returned before the wait timed out.\n"
            "Completion callbacks and schedules can evaluate later; "
            "this source binding does not authorize an automatic rerun.\n",
        )
        returned = subject.summary({"status": "waiting", "candidate_sha": HEAD, "results": []})
        self.assertIn("Eligibility receipt returned.", returned)
        self.assertIn("No dependency result details were returned", returned)
        self.assertNotIn("wait timed out", returned)

    def test_wait_summary_ignores_malformed_types_without_stringifying_objects(self) -> None:
        class PrivateValue:
            def __str__(self) -> str:
                raise AssertionError("must not stringify private data")

            def __repr__(self) -> str:
                raise AssertionError("must not represent private data")

        private = PrivateValue()
        for results in (
            None,
            17,
            {"PRIVATE": private},
            "PRIVATE",
            [None, 17, [private]],
            [{"status": [private], "name": private}],
        ):
            rendered = subject.summary(
                {"status": [private], "candidate_sha": private, "results": results}
            )
            self.assertIn("unavailable", rendered)
            self.assertNotIn("PRIVATE", rendered)
            self.assertLessEqual(len(rendered.encode()), 4096)
        result = self.wait_summary_result()
        for field in ("name", "version", "path", "retry_at", "reason"):
            result[field] = private
        rendered = subject.summary(
            {"status": "waiting", "candidate_sha": HEAD, "results": [result]}
        )
        self.assertIn("Details unavailable", rendered)

    def test_wait_summary_omits_controls_markdown_commands_and_credentials(self) -> None:
        for field in ("name", "version", "path", "retry_at", "reason"):
            for hostile in (
                "value\n::error::PRIVATE",
                "`[PRIVATE](https://registry.invalid)",
                "\x1b[31mPRIVATE",
                "\u202ePRIVATE",
                "https://user:PRIVATE@registry.invalid/?token=PRIVATE",
                "github_pat_PRIVATE",
            ):
                with self.subTest(field=field, hostile=hostile):
                    result = self.wait_summary_result()
                    result[field] = hostile
                    rendered = subject.summary(
                        {"status": "waiting", "candidate_sha": HEAD, "results": [result]}
                    )
                    for forbidden in ("PRIVATE", "::", "https://", "\x1b", "\u202e", "[PRIVATE]"):
                        self.assertNotIn(forbidden, rendered)
        for path in (
            "../private/Cargo.lock",
            "/home/private/Cargo.lock",
            "a//Cargo.lock",
            "a/./Cargo.lock",
            "a\\Cargo.lock",
        ):
            result = self.wait_summary_result()
            result["path"] = path
            self.assertNotIn(
                "file `",
                subject.summary({"status": "waiting", "candidate_sha": HEAD, "results": [result]}),
            )
        for retry in ("2026-02-30T12:00:00Z", "2026-11-10T12:00:00+01:00", "2026-11-10"):
            result = self.wait_summary_result()
            result["retry_at"] = retry
            self.assertNotIn(
                "recheck after",
                subject.summary({"status": "waiting", "candidate_sha": HEAD, "results": [result]}),
            )

    def test_wait_summary_shows_a_sixth_hold_after_five_passing_results(self) -> None:
        passed = []
        for index in range(5):
            result = self.wait_summary_result()
            result.update(status="pass", name=f"completed-{index}")
            passed.append(result)
        held = self.wait_summary_result()
        receipt = {"status": "waiting", "candidate_sha": HEAD, "results": [*passed, held]}
        original = deepcopy(receipt)
        rendered = subject.summary(receipt)
        self.assertIn("ghcr.io/devcontainers/features/github-cli", rendered)
        self.assertIn("72-hour operational observation hold", rendered)
        self.assertIn("2026-11-10T06:42:58.255024Z", rendered)
        self.assertNotIn("completed-", rendered)
        self.assertNotIn("results omitted", rendered)
        self.assertEqual(rendered.count("\n- `"), 1)
        self.assertLessEqual(len(rendered.encode()), 4096)
        self.assertEqual(receipt, original)

    def test_wait_summary_shows_a_later_failure_among_passing_results(self) -> None:
        results = []
        for index in range(8):
            result = self.wait_summary_result()
            result.update(status="pass", name=f"completed-{index}")
            results.append(result)
        held = self.wait_summary_result()
        held["name"] = "held-dependency"
        failed = self.wait_summary_result()
        failed.update(status="failure", name="failed-dependency", reason="registry HTTP status 503")
        results.insert(5, held)
        results.append(failed)
        receipt = {"status": "failure", "candidate_sha": HEAD, "results": results}
        original = deepcopy(receipt)
        rendered = subject.summary(receipt)
        self.assertIn("`held-dependency` version `1.1.0`: waiting", rendered)
        self.assertIn("`failed-dependency` version `1.1.0`: failure", rendered)
        self.assertIn("registry HTTP status 503", rendered)
        self.assertIn("2026-11-10T06:42:58.255024Z", rendered)
        self.assertNotIn("completed-", rendered)
        self.assertNotIn("results omitted", rendered)
        self.assertEqual(rendered.count("\n- `"), 2)
        self.assertLessEqual(len(rendered.encode()), 4096)
        self.assertEqual(receipt, original)

    def test_wait_summary_prioritizes_a_failure_after_five_waiting_results(self) -> None:
        results = []
        for index in range(5):
            held = self.wait_summary_result()
            held["name"] = f"held-{index}"
            results.append(held)
        failed = self.wait_summary_result()
        failed.update(status="failure", name="blocking-failure", reason="registry HTTP status 503")
        results.append(failed)
        receipt = {"status": "failure", "candidate_sha": HEAD, "results": results}
        original = deepcopy(receipt)
        rendered = subject.summary(receipt)
        self.assertIn("`blocking-failure` version `1.1.0`: failure", rendered)
        self.assertIn("registry HTTP status 503", rendered)
        positions = [rendered.index("`blocking-failure`")]
        for index in range(4):
            self.assertIn(f"`held-{index}`", rendered)
            positions.append(rendered.index(f"`held-{index}`"))
        self.assertEqual(positions, sorted(positions))
        self.assertNotIn("`held-4`", rendered)
        self.assertIn("1 additional waiting or failed dependency results omitted", rendered)
        self.assertEqual(rendered.count("\n- `"), 5)
        self.assertLessEqual(len(rendered.encode()), 4096)
        self.assertEqual(receipt, original)

    def test_wait_summary_row_budget_and_omission_count_ignore_passing_results(self) -> None:
        results = []
        for index in range(8):
            passed = self.wait_summary_result()
            passed.update(status="pass", name=f"completed-{index}")
            actionable = self.wait_summary_result()
            actionable["name"] = f"actionable-{index}"
            if index % 2:
                actionable.update(status="failure", reason="registry HTTP status 503")
            results.extend([passed, actionable])
        extra_pass = self.wait_summary_result()
        extra_pass.update(status="pass", name="completed-extra")
        results.extend([extra_pass] * 5)
        # Malformed records are bounded notices, never blockers ahead of valid outcomes.
        results.insert(0, {"status": "PRIVATE", "name": "PRIVATE"})
        receipt = {"status": "failure", "candidate_sha": HEAD, "results": results}
        original = deepcopy(receipt)
        rendered = subject.summary(receipt)
        self.assertEqual(rendered.count("\n- `actionable-"), 5)
        selected = (1, 3, 5, 7, 0)
        positions = []
        for index in selected:
            self.assertIn(f"`actionable-{index}`", rendered)
            positions.append(rendered.index(f"`actionable-{index}`"))
        self.assertEqual(positions, sorted(positions))
        for index in (2, 4, 6):
            self.assertNotIn(f"`actionable-{index}`", rendered)
        self.assertIn("3 additional waiting or failed dependency results omitted", rendered)
        self.assertNotIn("completed-", rendered)
        self.assertNotIn("PRIVATE", rendered)
        self.assertLessEqual(len(rendered.encode()), 4096)
        self.assertEqual(receipt, original)

    def test_wait_summary_bounds_rows_fields_and_reports_the_omitted_count(self) -> None:
        results = []
        for index in range(12):
            result = self.wait_summary_result()
            result["name"] = f"dep-{index}"
            results.append(result)
        rendered = subject.summary({"status": "waiting", "candidate_sha": HEAD, "results": results})
        self.assertEqual(rendered.count("\n- `dep-"), 5)
        self.assertIn("7 additional waiting or failed dependency results omitted", rendered)
        for index in range(5, 12):
            self.assertNotIn(f"`dep-{index}`", rendered)
        self.assertLessEqual(len(rendered.encode()), 4096)
        maximum = self.wait_summary_result()
        maximum.update(name="n" * 96, version="1" + "a" * 63, path="p" * 85 + "/Cargo.lock")
        rendered = subject.summary(
            {"status": "waiting", "candidate_sha": HEAD, "results": [maximum] * 5}
        )
        self.assertEqual(rendered.count("72-hour operational observation hold"), 5)
        self.assertLessEqual(len(rendered.encode()), 4096)
        huge = self.wait_summary_result()
        for field in ("name", "version", "path", "retry_at", "reason"):
            huge[field] = "PRIVATE" * 1000
        rendered = subject.summary(
            {"status": "waiting", "candidate_sha": "PRIVATE" * 1000, "results": [huge] * 12}
        )
        self.assertNotIn("PRIVATE", rendered)
        self.assertLessEqual(len(rendered.encode()), 4096)

    def test_zero_timeout_refuses_an_available_receipt_without_reading_it(self) -> None:
        self.install_artifact()
        self.api.responses[f"commits/{HEAD}/statuses?per_page=100"] = [
            {
                "context": subject.STATUS_CONTEXT,
                "state": "success",
                "creator": {"login": "github-actions[bot]"},
                "target_url": f"https://github.com/{REPOSITORY}/actions/runs/10",
            }
        ]
        options = [
            "wait",
            "--repository",
            REPOSITORY,
            "--implementation-revision",
            IMPLEMENTATION,
            "--candidate-sha",
            HEAD,
            "--expected-base-sha",
            BASE,
            "--timeout",
        ]
        with (
            patch.dict("os.environ", {"GH_TOKEN": "fixture-token"}, clear=True),
            patch.object(subject, "GitHub", return_value=self.api),
            patch("builtins.print") as printed,
        ):
            self.assertEqual(subject.main([*options, "0"]), 1)
            self.assertIn("wait timed out", printed.call_args.args[0])
            self.assertNotIn("pass", printed.call_args.args[0])
            self.assertEqual(self.api.read_paths, [])
            self.assertEqual(subject.main([*options, "1"]), 0)
            self.assertIn("Dependency eligibility: pass", printed.call_args.args[0])
            self.assertIn("actions/runs/10/artifacts?per_page=100", self.api.read_paths)

    def test_wait_summary_keeps_wait_exit_codes_and_receipts_unchanged(self) -> None:
        for status, expected in (("waiting", 1), ("failure", 1), ("pass", 0)):
            result = self.wait_summary_result()
            result["status"] = status
            receipt = {"status": status, "candidate_sha": HEAD, "results": [result]}
            original = deepcopy(receipt)
            with (
                patch.dict("os.environ", {"GH_TOKEN": "test-token"}, clear=True),
                patch.object(subject, "GitHub", return_value=self.api),
                patch.object(subject, "wait_for_candidate", return_value=receipt),
                patch("builtins.print") as printed,
            ):
                code = subject.main(
                    [
                        "wait",
                        "--repository",
                        REPOSITORY,
                        "--implementation-revision",
                        IMPLEMENTATION,
                        "--candidate-sha",
                        HEAD,
                        "--expected-base-sha",
                        BASE,
                        "--timeout",
                        "1",
                    ]
                )
            self.assertEqual(code, expected)
            self.assertIn(f"Dependency eligibility: {status}", printed.call_args.args[0])
            self.assertEqual(receipt, original)

    def test_wait_renderer_leaves_aggregate_recovery_and_callback_prose_unchanged(self) -> None:
        retry = "2026-11-10T06:42:58Z"
        payload = {
            "state_source": "trusted-run",
            "reports": {HEAD: {"pull_request": 7, "status": "waiting", "retry_at": retry}},
            "recoveries": {
                "recovery": {
                    "kind": "pin",
                    "original_run_id": 17,
                    "phase": "reserved",
                    "reason": "verified authority.",
                }
            },
            "deferred_candidates": [
                {
                    "pull_request": 8,
                    "source_head_sha": SOURCE,
                    "reason": "computing",
                    "next_action": "hourly schedule.",
                }
            ],
            "no_action_candidates": [
                {
                    "pull_request": 9,
                    "source_head_sha": SOURCE,
                    "reason": "closed",
                    "next_action": "retained evidence.",
                }
            ],
            "infrastructure_errors": ["recorded"],
        }
        self.assertEqual(
            subject.summary(payload),
            (
                "Dependency eligibility (metadata only)\n\n"
                "First-seen evidence: trusted-run.\n\n"
                f"- PR #7, `{HEAD}`: waiting; earliest metadata recheck after `{retry}`.\n"
                "- Older-base pin for CI run 17: reserved. verified authority.\n"
                f"- Deferred PR #8, source `{SOURCE}`: computing. hourly schedule.\n"
                f"- No action for PR #9, source `{SOURCE}`: closed. retained evidence.\n"
                "- Infrastructure: recorded.\n"
            ),
        )

    def test_listener_console_shows_safe_waits_with_distinct_age_thresholds(self) -> None:
        early = "2026-11-10T06:42:58.100001Z"
        latest = "2026-11-11T00:01:02.300001Z"
        results = [
            dict(
                self.wait_summary_result(),
                name="first-observed",
                age_evidence="manifest-first-seen",
                retry_at=early,
            ),
            dict(
                self.wait_summary_result(),
                name="registry-published",
                version="2.1.0",
                age_evidence="registry-publication",
                reason="72-hour publication or artifact observation hold",
                retry_at=latest,
            ),
            dict(
                self.wait_summary_result(),
                name="token_PRIVATE",
                version="`::error::PRIVATE",
                reason="registry error https://user:PRIVATE@example.invalid",
                retry_at="2026-11-19T00:00:00Z\n::error::PRIVATE",
                path="private/Cargo.lock",
            ),
            dict(self.wait_summary_result(), name="third-observed"),
            dict(self.wait_summary_result(), name="fourth-observed"),
            dict(self.wait_summary_result(), name="omitted-dependency"),
            "malformed-PRIVATE",
        ]
        payload = {
            "state_source": "trusted-run",
            "reports": {
                HEAD: {
                    "pull_request": 7,
                    "status": "waiting",
                    "retry_at": early.replace("Z", "+00:00"),
                    "results": results,
                }
            },
            "infrastructure_errors": ["Recovery suspended: fixture has unresolved history"],
        }
        original = deepcopy(payload)
        rendered = subject.summary(payload)
        self.assertIn(f"earliest metadata recheck after `{early}`", rendered)
        self.assertIn(
            f"Latest known age threshold: `{latest}`. Other eligibility checks apply.", rendered
        )
        self.assertIn(
            "`first-observed` version `1.1.0`: waiting; 72-hour operational observation hold; "
            f"recheck after `{early}`.",
            rendered,
        )
        self.assertIn(
            "`registry-published` version `2.1.0`: waiting; "
            "72-hour publication or artifact observation hold; "
            f"recheck after `{latest}`.",
            rendered,
        )
        self.assertIn("dependency (identity unavailable): waiting; Details unavailable", rendered)
        self.assertIn("Dependency result details unavailable.", rendered)
        self.assertIn("1 additional waiting or failed dependency results omitted.", rendered)
        self.assertIn("Recovery suspended: fixture has unresolved history", rendered)
        for hidden in ("omitted-dependency", "PRIVATE", "file `", "automatic", "example.invalid"):
            self.assertNotIn(hidden, rendered)
        self.assertLessEqual(len(rendered.encode()), 4096)
        self.assertEqual(payload, original)

    def test_listener_console_missing_wait_details_and_invalid_times_are_not_inferred(self) -> None:
        payload = {
            "state_source": "trusted-run",
            "reports": {
                HEAD: {"pull_request": 7, "status": "waiting", "retry_at": {"private": "PRIVATE"}},
                SOURCE: {"pull_request": 8, "status": "failure"},
            },
            "infrastructure_errors": [],
        }
        self.assertEqual(
            subject.summary(payload),
            "Dependency eligibility (metadata only)\n\n"
            "First-seen evidence: trusted-run.\n\n"
            f"- PR #7, `{HEAD}`: waiting.\n"
            f"- PR #8, `{SOURCE}`: failure.\n",
        )

    def test_waiting_and_policy_failure_are_distinct_from_pass_and_required_ci(self) -> None:
        for result, expected in (
            ("waiting", "pending"),
            ("failure", "failure"),
            ("pass", "success"),
        ):
            subject.report_status(
                self.api,
                {"status": result, "candidate_sha": HEAD, "retry_at": "2026-11-06T12:00:00Z"},
                10,
            )
            self.assertEqual(self.api.posted[-1][1]["state"], expected)
            self.assertEqual(self.api.posted[-1][1]["context"], "Dependency eligibility")
        self.api.responses[f"commits/{HEAD}/statuses?per_page=100"] = []
        result = subject.wait_for_candidate(
            self.api, HEAD, IMPLEMENTATION, timeout=0, expected_base_sha=BASE
        )
        self.assertEqual(result["status"], "waiting")
        self.assertTrue(result["retry_eligible"])

    @legacy_producer
    def test_shadowed_or_out_of_page_pass_requires_a_new_completed_publication(self) -> None:
        inventory = "actions/workflows/dependency-eligibility.yml/runs?per_page=30&status=success"
        statuses = f"commits/{HEAD}/statuses?per_page=100"
        report = {
            "status": "pass",
            "candidate_sha": HEAD,
            "base_sha": BASE,
            "source_head_sha": SOURCE,
            "scope": "pull_request",
            "pull_request": 17,
            "state": {"schema_version": 1, "first_seen": {}},
        }

        def link(state: str, run_id: int) -> dict[str, Any]:
            return {
                "context": subject.STATUS_CONTEXT,
                "state": state,
                "created_at": (
                    NOW if run_id == 11 else NOW - timedelta(seconds=1 if run_id == 9 else 2)
                ).isoformat(),
                "target_url": f"https://github.com/{REPOSITORY}/actions/runs/{run_id}",
                "creator": {"login": "github-actions[bot]"},
            }

        for state, expired, predecessor in (
            ("pending", False, False),
            ("pending", True, True),
            ("failure", False, True),
            ("failure", True, False),
            ("page", False, True),
        ):
            with self.subTest(state=state, expired=expired, predecessor=predecessor):
                self.api.posted.clear()
                self.install_rerun_hint()
                prior = run_metadata(10)
                self.api.responses["actions/runs/10"] = prior
                self.api.archives[110] = zip_state(
                    {
                        **state_payload(10),
                        "reports": {HEAD: {k: v for k, v in report.items() if k != "state"}},
                    }
                )
                self.api.responses["actions/runs/10/artifacts?per_page=100"] = {
                    "total_count": 1,
                    "artifacts": [
                        {
                            "id": 110,
                            "name": subject.ARTIFACT_NAME,
                            "size_in_bytes": len(self.api.archives[110]),
                            "expired": False,
                        }
                    ],
                }
                self.api.responses["actions/runs/9"] = run_metadata(9)
                shadow = [{"name": subject.ARTIFACT_NAME, "expired": True}] if expired else []
                self.api.responses["actions/runs/9/artifacts?per_page=100"] = {
                    "total_count": len(shadow),
                    "artifacts": shadow,
                }
                self.api.responses[statuses] = (
                    [
                        {
                            "context": "another check",
                            "state": "success",
                            "creator": {"login": "other"},
                        }
                        for _ in range(100)
                    ]
                    if state == "page"
                    else [link(state, 9), link("success", 10)]
                )
                self.api.responses[inventory] = {"workflow_runs": [{"id": 10}]}
                self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
                    {"number": 17}
                ]
                self.api.responses[
                    "actions/workflows/ci.yml/runs?event=merge_group&per_page=20"
                ] = {
                    "workflow_runs": [],
                }
                self.api.responses["actions/runs/11"] = {
                    **run_metadata(11),
                    "status": "in_progress",
                    "conclusion": None,
                }
                self.api.responses["actions/runs/13"] = {
                    **run_metadata(13),
                    "status": "in_progress",
                    "conclusion": None,
                }

                with (
                    tempfile.TemporaryDirectory() as temporary,
                    patch.object(subject, "evaluate", side_effect=lambda *args: deepcopy(report)),
                ):
                    output = Path(temporary) / subject.STATE_FILE
                    result = subject.service(
                        self.api,
                        event_name="schedule",
                        event={},
                        implementation=IMPLEMENTATION,
                        run_id=11,
                        output=output,
                        now=NOW,
                    )
                    self.assertEqual(
                        self.api.posted,
                        [
                            (
                                f"statuses/{HEAD}",
                                {
                                    "state": "success",
                                    "context": subject.STATUS_CONTEXT,
                                    "description": (
                                        "Dependency policy satisfied; "
                                        "compatibility checks remain required"
                                    ),
                                    "target_url": link("success", 11)["target_url"],
                                },
                            )
                        ],
                    )
                    self.assertIsNone(
                        subject.candidate_receipt(
                            self.api,
                            HEAD,
                            IMPLEMENTATION,
                            "main",
                            NOW,
                            expected_base_sha=BASE,
                        )
                    )
                    self.api.responses["actions/runs/11"].update(
                        status="completed", conclusion="success"
                    )
                    self.api.archives[111] = zip_state(result)
                    self.api.responses["actions/runs/11/artifacts?per_page=100"] = {
                        "total_count": 1,
                        "artifacts": [
                            {
                                "id": 111,
                                "name": subject.ARTIFACT_NAME,
                                "size_in_bytes": len(self.api.archives[111]),
                                "expired": False,
                            }
                        ],
                    }
                    readback = subject.candidate_receipt(
                        self.api,
                        HEAD,
                        IMPLEMENTATION,
                        "main",
                        NOW,
                        expected_base_sha=BASE,
                    )
                    assert readback is not None
                    self.assertEqual(readback["status"], "pass")
                    if predecessor:
                        self.api.responses[inventory] = {"workflow_runs": [{"id": 11}]}
                        self.api.responses[statuses] = []
                    else:
                        self.api.responses[inventory] = {"workflow_runs": []}
                    final = subject.service(
                        self.api,
                        event_name="schedule",
                        event={},
                        implementation=IMPLEMENTATION,
                        run_id=13,
                        output=output,
                        now=NOW,
                    )
                    self.assertEqual(final["reruns"], {} if predecessor else {HEAD: 50})
                    self.assertEqual(
                        self.api.posted[-1][0],
                        f"statuses/{HEAD}" if predecessor else "actions/runs/50/rerun-failed-jobs",
                    )

    @legacy_producer
    def test_rerun_never_repairs_rust_failure_or_user_cancellation(self) -> None:
        query = f"actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20"
        self.install_rerun_hint()
        self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]["jobs"][-1][
            "conclusion"
        ] = "failure"
        subject.rerun_ready(self.api, self.candidate, {}, "main", implementation=IMPLEMENTATION)
        self.assertEqual(self.api.posted, [])
        self.api.responses[query]["workflow_runs"][0]["conclusion"] = "cancelled"
        subject.rerun_ready(self.api, self.candidate, {}, "main", implementation=IMPLEMENTATION)
        self.assertEqual(self.api.posted, [])
        self.assertNotIn("actions/runs/50/artifacts?per_page=100", self.api.read_paths)

    @legacy_producer
    def test_first_pass_defers_rerun_until_completed_prior_receipt(self) -> None:
        self.check_first_pass_and_completed_receipt(legacy=True)

    def test_native_receipt_reuse_does_not_authorize_legacy_retry(self) -> None:
        self.assertIs(
            retry_selection.source_policy(self.api.repository),
            retry_selection.ProducerPolicy.NATIVE_PREFIX,
        )
        self.check_first_pass_and_completed_receipt(legacy=False)

    def check_first_pass_and_completed_receipt(self, *, legacy: bool) -> None:
        self.api.responses["actions/runs/11"] = {
            **run_metadata(11),
            "status": "in_progress",
            "conclusion": None,
        }
        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
            {"number": 17}
        ]
        self.api.responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": []
        }
        report = {
            "status": "pass",
            "candidate_sha": HEAD,
            "base_sha": BASE,
            "source_head_sha": SOURCE,
            "scope": "pull_request",
            "pull_request": 17,
            "state": {"schema_version": 1, "first_seen": {}},
        }
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(subject, "previous_state", return_value=None),
            patch.object(subject, "evaluate", return_value=deepcopy(report)),
            patch.object(subject, "rerun_ready") as rerun,
        ):
            subject.service(
                self.api,
                event_name="schedule",
                event={},
                implementation=IMPLEMENTATION,
                run_id=11,
                output=Path(temporary) / subject.STATE_FILE,
                now=NOW,
            )
            rerun.assert_not_called()
        self.assertTrue(self.api.posted[-1][1]["target_url"].endswith("/11"))
        previous = state_payload()
        previous["reports"][HEAD] = {key: value for key, value in report.items() if key != "state"}
        self.install_artifact(previous)
        self.visible_pass(HEAD, 10)
        self.api.posted.clear()
        # The new service is still running; its evaluation may take arbitrarily
        # longer than the candidate wait. The target must stay completed run10.
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(subject, "previous_state", return_value=previous),
            patch.object(subject, "evaluate", return_value=deepcopy(report)),
            patch.object(subject, "rerun_ready") as rerun,
        ):
            subject.service(
                self.api,
                event_name="schedule",
                event={},
                implementation=IMPLEMENTATION,
                run_id=11,
                output=Path(temporary) / subject.STATE_FILE,
                now=NOW,
            )
            if legacy:
                rerun.assert_called_once()
            else:
                rerun.assert_not_called()
        self.assertEqual(self.api.posted, [])
        self.assertTrue(
            self.api.responses[f"commits/{HEAD}/statuses?per_page=100"][0]["target_url"].endswith(
                "/10"
            )
        )

    @legacy_producer
    def test_completed_receipt_reuse_requires_the_current_fedora_proof(self) -> None:
        from boxferry_ci import recovery

        digest = "sha256:" + "d" * 64
        ordinary_row = {
            "path": "scripts/native-runtime-pins.sh",
            "status": "pass",
            "artifact_key": "e" * 64,
            "integrity": [digest],
        }
        verified = {
            **ordinary_row,
            "tag_evidence": {"reference": "registry.fedoraproject.org/fedora:45", "digest": digest},
        }
        waived = {**verified, "age_policy": "podman-fedora-45-digest-only"}
        cases = (
            ("waiver to ordinary", waived, ordinary_row, False),
            ("ordinary to waiver", ordinary_row, waived, False),
            ("waiver to verified mature", waived, verified, False),
            ("verified mature to waiver", verified, waived, False),
            (
                "changed digest",
                waived,
                {
                    **waived,
                    "tag_evidence": {**verified["tag_evidence"], "digest": "sha256:" + "a" * 64},
                },
                False,
            ),
            (
                "changed reference",
                waived,
                {**waived, "tag_evidence": {**verified["tag_evidence"], "reference": "other"}},
                False,
            ),
            ("equivalent waiver", waived, {**waived, "evidence_at": NOW.isoformat()}, True),
            ("ordinary repeat", ordinary_row, ordinary_row, True),
        )
        responses = deepcopy(self.api.responses)
        statuses = f"commits/{HEAD}/statuses?per_page=100"
        for label, old_row, new_row, reuse in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                self.api = API()
                self.api.responses = deepcopy(responses)
                previous = state_payload()
                report = {
                    "status": "pass",
                    "candidate_sha": HEAD,
                    "base_sha": BASE,
                    "source_head_sha": SOURCE,
                    "scope": "pull_request",
                    "pull_request": 17,
                    "results": [new_row],
                }
                previous["reports"][HEAD] = {**report, "results": [old_row]}
                self.install_artifact(previous)
                self.api.responses["actions/runs/11"] = {
                    **run_metadata(11),
                    "status": "in_progress",
                    "conclusion": None,
                }
                self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
                    {"number": 17}
                ]
                self.api.responses[
                    "actions/workflows/ci.yml/runs?event=merge_group&per_page=20"
                ] = {"workflow_runs": []}
                self.api.responses[statuses] = [
                    {
                        "context": subject.STATUS_CONTEXT,
                        "state": "success",
                        "target_url": f"https://github.com/{REPOSITORY}/actions/runs/10",
                        "creator": {"login": "github-actions[bot]"},
                    }
                ]
                output = Path(temporary) / subject.STATE_FILE
                with (
                    patch.object(subject, "previous_state", return_value=previous),
                    patch.object(
                        subject,
                        "evaluate",
                        return_value={**report, "state": previous["dependency_state"]},
                    ),
                    patch.object(subject, "ordinary_receipt_context", return_value=None),
                    patch.object(recovery, "probe_retained", return_value=None),
                    patch.object(recovery, "recover", side_effect=lambda *args, **_kwargs: args[3]),
                    patch.object(subject, "rerun_ready") as rerun,
                ):
                    result = subject.service(
                        self.api,
                        event_name="schedule",
                        event={},
                        implementation=IMPLEMENTATION,
                        run_id=11,
                        output=output,
                        now=NOW,
                    )
                if not reuse:
                    rerun.assert_not_called()
                self.assertEqual(result["reports"][HEAD], report)
                self.assertEqual(result["dependency_state"], previous["dependency_state"])
                if reuse:
                    self.assertEqual(self.api.posted, [])
                else:
                    self.assertEqual(self.api.posted[-1][0], f"statuses/{HEAD}")
                status = self.api.responses[statuses][0]
                expected_run = 10 if reuse else 11
                self.assertEqual(
                    status["target_url"],
                    f"https://github.com/{REPOSITORY}/actions/runs/{expected_run}",
                )
                if not reuse:
                    self.assertIsNone(
                        subject.verified_candidate_receipt(
                            self.api,
                            HEAD,
                            IMPLEMENTATION,
                            "main",
                            NOW,
                            expected_base_sha=BASE,
                        )
                    )
                    self.api.responses["actions/runs/11"].update(
                        status="completed", conclusion="success"
                    )
                    self.api.archives[111] = zip_state(result)
                    self.api.responses["actions/runs/11/artifacts?per_page=100"] = {
                        "total_count": 1,
                        "artifacts": [
                            {
                                "id": 111,
                                "name": subject.ARTIFACT_NAME,
                                "size_in_bytes": len(self.api.archives[111]),
                                "expired": False,
                            }
                        ],
                    }
                receipt = subject.verified_candidate_receipt(
                    self.api,
                    HEAD,
                    IMPLEMENTATION,
                    "main",
                    NOW,
                    expected_base_sha=BASE,
                )
                assert receipt is not None
                self.assertEqual(receipt.run_id, expected_run)
                self.assertEqual(receipt.report["results"], [old_row if reuse else new_row])
                self.assertEqual(
                    "hold was waived" in subject.summary(receipt.report),
                    new_row.get("age_policy") == "podman-fedora-45-digest-only",
                )

    @legacy_producer
    def test_ordinary_cargo_retry_survives_other_pr_and_queue_only_scans(self) -> None:
        from test_dependencies import OLD, YOUNG, cargo_metadata, cargo_record

        self.install_rerun_hint()
        self.install_protected_retry()
        queue = subject.Candidate(BASE, "d" * 40, 18, "9" * 40, "human", "User", "merge_group")
        other = subject.Candidate(BASE, "8" * 40, 18, "9" * 40, "human", "User", "pull_request")
        selected = self.candidate
        previous = None
        clock = NOW
        ordinary_subject = recovery.ordinary_subject(17, SOURCE)

        def snapshot(
            api: subject.GitHub,
            head: str,
            destination: Path,
            paths: list[str],
            cache: object = None,
        ) -> None:
            (destination / "Cargo.toml").write_text('[workspace.dependencies]\nserde = "1.0"\n')
            graph = (
                cargo_record("serde", "1.0.219")
                if head == BASE
                else (
                    cargo_record("serde", "1.0.228", dependencies=("serde_core 1.0.228",))
                    + cargo_record("serde_core", "1.0.228")
                )
            )
            (destination / "Cargo.lock").write_text("version = 4\n" + graph)

        def fetch(api: subject.GitHub, url: str, headers: object = None) -> bytes:
            name, version = url.rsplit("/", 2)[1:]
            return cargo_metadata(name, version, YOUNG if name == "serde_core" else OLD)

        original_post = self.api.post

        def post(path: str, data: dict[str, Any]) -> object:
            created = original_post(path, data)
            if path.endswith("rerun-failed-jobs"):
                # The actual immutable reader can consume a completed receipt
                # at the instant the original retry is requested.
                receipt = subject.candidate_receipt(
                    self.api, HEAD, IMPLEMENTATION, "main", clock, expected_base_sha=BASE
                )
                self.assertIsNotNone(receipt)
                assert receipt is not None
                self.assertEqual(receipt["status"], "pass")
                raise subject.EligibilityError("GitHub metadata transport failed: TimeoutError")
            return created

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(subject, "previous_state", side_effect=lambda *args, **kwargs: previous),
            patch.object(recovery, "probe_retained", return_value=None),
            patch.object(recovery, "recover", side_effect=lambda *args, **kwargs: args[3]),
            patch.object(subject, "pr_candidate", side_effect=lambda *args, **kwargs: selected),
            patch.object(
                subject, "_queue_entries", return_value=[{"headCommit": {"oid": queue.head}}]
            ),
            patch.object(subject, "queue_candidate", side_effect=lambda *args: selected),
            patch.object(subject, "still_current", return_value=True),
            patch.object(subject, "changed_paths", return_value=["Cargo.lock"]),
            patch.object(subject, "snapshot", side_effect=snapshot),
            patch.object(subject, "registry_fetch", side_effect=fetch),
            patch.object(self.api, "post", side_effect=post),
        ):
            output = Path(temporary) / subject.STATE_FILE
            for index, selected in zip(
                (11, 12, 13, 14, 16, 17, 18),
                (
                    self.candidate,
                    self.candidate,
                    other,
                    queue,
                    self.candidate,
                    self.candidate,
                    self.candidate,
                ),
                strict=True,
            ):
                clock = NOW if index == 11 else NOW + timedelta(hours=73)
                self.api.status_clock = clock
                self.api.responses[f"actions/runs/{index}"] = {
                    **run_metadata(index),
                    "status": "in_progress",
                    "conclusion": None,
                }
                self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = (
                    [] if selected.scope == "merge_group" else [{"number": selected.number}]
                )
                self.api.responses[
                    "actions/workflows/ci.yml/runs?event=merge_group&per_page=20"
                ] = {
                    "workflow_runs": [{**ci_run(), "event": "merge_group", "head_sha": queue.head}]
                    if selected.scope == "merge_group"
                    else []
                }
                if index == 16:
                    self.api.responses["actions/runs/15"] = {
                        **run_metadata(15),
                        "status": "completed",
                        "conclusion": "cancelled",
                    }
                    statuses = self.api.responses[f"commits/{HEAD}/statuses?per_page=100"]
                    statuses.insert(
                        0,
                        {
                            **statuses[0],
                            "id": next(self.api.status_ids),
                            "target_url": f"https://github.com/{REPOSITORY}/actions/runs/15",
                        },
                    )
                if index == 18:
                    reloaded = subject.previous_run_state(
                        self.api, 17, IMPLEMENTATION, "main", clock, history=None
                    )
                    self.assertIsNotNone(reloaded)
                    assert reloaded is not None
                    self.assertEqual(reloaded, json.loads(output.read_text(encoding="utf-8")))
                    self.assertIsNot(reloaded, previous)
                    self.assertEqual(reloaded["reruns"], {HEAD: 50})
                    self.assertEqual(reloaded["ordinary_subjects"], {ordinary_subject: 50})
                    original_run = self.api.get("actions/runs/50")
                    self.assertEqual(
                        (
                            original_run["run_attempt"],
                            original_run["status"],
                            original_run["conclusion"],
                        ),
                        (1, "completed", "failure"),
                    )
                    self.assertEqual(self.api.get("actions/runs/50/attempts/1"), original_run)
                    previous = reloaded
                previous = subject.service(
                    self.api,
                    event_name="schedule",
                    event={},
                    implementation=IMPLEMENTATION,
                    run_id=index,
                    output=output,
                    now=clock,
                )
                self.assertEqual(
                    previous["reports"][selected.head]["status"],
                    "waiting" if index == 11 else "pass",
                )
                results = previous["reports"][selected.head]["results"]
                self.assertEqual({result["name"] for result in results}, {"serde", "serde_core"})
                self.assertEqual(
                    {result["name"] for result in results if result["status"] == "waiting"},
                    {"serde_core"} if index == 11 else set(),
                )
                self.api.responses[f"actions/runs/{index}"] = run_metadata(index)
                self.api.responses[f"actions/runs/{index}/artifacts?per_page=100"] = {
                    "total_count": 1,
                    "artifacts": [
                        {
                            "id": index,
                            "name": subject.ARTIFACT_NAME,
                            "expired": False,
                            "size_in_bytes": 1000,
                        }
                    ],
                }
                self.api.archives[index] = zip_state(
                    json.loads(output.read_text(encoding="utf-8")) if index == 17 else previous
                )
                if index in (13, 14):
                    self.assertNotIn(HEAD, previous["reports"])
                if index == 17:
                    self.assertEqual(previous["reruns"], {HEAD: 50})
                    self.assertEqual(
                        previous["infrastructure_errors"],
                        ["PR 17: GitHub metadata transport failed: TimeoutError"],
                    )
                retries = [
                    path for path, _ in self.api.posted if path.endswith("rerun-failed-jobs")
                ]
                self.assertEqual(
                    retries,
                    ["actions/runs/50/rerun-failed-jobs"] if index >= 17 else [],
                    "failed-job request history",
                )
                if index == 18:
                    self.assertEqual(previous["reruns"], {HEAD: 50})
                    self.assertEqual(previous["ordinary_subjects"], {ordinary_subject: 50})
                    self.assertEqual(previous["infrastructure_errors"], [])
                    self.assertEqual(json.loads(output.read_text(encoding="utf-8")), previous)

    @legacy_producer
    def test_prior_failure_or_stale_binding_never_authorizes_rerun(self) -> None:
        self.api.responses["actions/runs/11"] = {
            **run_metadata(11),
            "status": "in_progress",
            "conclusion": None,
        }
        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
            {"number": 17}
        ]
        self.api.responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": []
        }
        report = {
            "status": "pass",
            "candidate_sha": HEAD,
            "base_sha": BASE,
            "source_head_sha": SOURCE,
            "scope": "pull_request",
            "pull_request": 17,
            "state": {"schema_version": 1, "first_seen": {}},
        }
        for key, value in (
            ("status", "failure"),
            ("base_sha", "0" * 40),
            ("source_head_sha", "0" * 40),
            ("scope", "merge_group"),
            ("fresh_binding", {"capability": "fresh-pr-base-v1"}),
        ):
            previous = state_payload()
            previous["reports"][HEAD] = {**report, key: value}
            with (
                tempfile.TemporaryDirectory() as temporary,
                patch.object(subject, "previous_state", return_value=previous),
                patch.object(subject, "evaluate", return_value=deepcopy(report)),
                patch.object(subject, "rerun_ready") as rerun,
            ):
                subject.service(
                    self.api,
                    event_name="schedule",
                    event={},
                    implementation=IMPLEMENTATION,
                    run_id=11,
                    output=Path(temporary) / subject.STATE_FILE,
                    now=NOW,
                )
                rerun.assert_not_called()

    def test_candidate_receipt_fallback_keeps_refusals_and_durable_state(self) -> None:
        from test_fresh_binding import C, Fixture, P, X

        from boxferry_ci import fresh_binding

        binding = fresh_binding.resolve(
            Fixture(),
            candidate_sha=X,
            implementation=C,
            number=17,
            run_id=50,
            run_attempt=1,
            event_base=P,
            now=NOW,
        ).descriptor
        # A valid fresh descriptor for the same object/base is still a different
        # receipt capability; neither its context nor a relabelled report retries CI.
        binding = dict(
            binding,
            repository=REPOSITORY,
            repository_id=fresh_binding.IDENTITIES[REPOSITORY][0],
            workflow_id=fresh_binding.IDENTITIES[REPOSITORY][1],
            candidate_sha=HEAD,
            base_sha=BASE,
            source_head_sha=SOURCE,
            policy_automation_sha=IMPLEMENTATION,
            service_implementation_sha=IMPLEMENTATION,
            bootstrap_ref=f"{fresh_binding.PLAN_PATH}@{IMPLEMENTATION}",
            reader_ref=f"{fresh_binding.READER_PATH}@{IMPLEMENTATION}",
        )
        fresh_binding.validate_descriptor(binding, now=NOW)
        report = {
            "status": "pass",
            "candidate_sha": HEAD,
            "base_sha": BASE,
            "source_head_sha": SOURCE,
            "pull_request": 17,
            "scope": "pull_request",
        }
        cases = (
            "expired",
            "missing",
            "duplicate",
            "incomplete-list",
            "wrong-base",
            "wrong-source",
            "wrong-pr",
            "wrong-scope",
            "wrong-authority",
            "wrong-provider",
            "fresh-context",
            "fresh-report",
            "wrong-run-id",
            "wrong-attempt",
            "missing-attempt",
            "malformed-size",
            "invalid-url",
            "missing-run",
            "malformed-archive",
            "malformed-status",
            "malformed-provider",
            "malformed-result",
            "malformed-event",
            "malformed-comparison",
            "decompression-error",
            "lzma-error",
            "unsupported-compression",
            "unsupported-directory",
            "truncated-archive",
            "programming-error",
            "budget",
            "waiting",
            "failure",
            "drift",
            "non-age-failure",
            "consumed",
            "fenced",
            "uncertain",
        )
        initial_responses = deepcopy(self.api.responses)
        for case in cases:
            with self.subTest(case=case):
                self.api = API()
                self.api.responses = deepcopy(initial_responses)
                prior = state_payload()
                prior["reports"][HEAD] = deepcopy(report)
                self.install_artifact(prior)
                listing = self.api.responses["actions/runs/10/artifacts?per_page=100"]
                listing["total_count"] = 1
                status = {
                    "context": subject.STATUS_CONTEXT,
                    "state": "success",
                    "creator": {"login": "github-actions[bot]"},
                    "target_url": f"https://github.com/{REPOSITORY}/actions/runs/10",
                }
                self.api.responses[f"commits/{HEAD}/statuses?per_page=100"] = [status]
                if case == "expired":
                    listing["artifacts"][0]["expired"] = True
                elif case == "missing":
                    listing.update(total_count=0, artifacts=[])
                elif case == "duplicate":
                    listing["artifacts"] *= 2
                    listing["total_count"] = 2
                elif case == "incomplete-list":
                    listing["total_count"] = 2
                elif case in {"wrong-base", "wrong-source", "wrong-pr", "wrong-scope"}:
                    key, value = {
                        "wrong-base": ("base_sha", "0" * 40),
                        "wrong-source": ("source_head_sha", "0" * 40),
                        "wrong-pr": ("pull_request", 18),
                        "wrong-scope": ("scope", "merge_group"),
                    }[case]
                    prior["reports"][HEAD][key] = value
                    self.api.archives[100] = zip_state(prior)
                elif case == "wrong-authority":
                    self.api.responses["actions/runs/10"] = run_metadata(10, "0" * 40)
                elif case == "wrong-provider":
                    status["creator"] = {"login": "attacker"}
                elif case == "fresh-context":
                    status["context"] = fresh_binding.status_context(binding)
                    prior["reports"][HEAD]["fresh_binding"] = binding
                    self.api.archives[100] = zip_state(prior)
                elif case == "fresh-report":
                    prior["reports"][HEAD]["fresh_binding"] = binding
                    self.api.archives[100] = zip_state(prior)
                elif case == "wrong-run-id":
                    self.api.responses["actions/runs/10"]["id"] = 9
                elif case == "wrong-attempt":
                    self.api.responses["actions/runs/10"]["run_attempt"] = 2
                elif case == "missing-attempt":
                    del prior["run_attempt"]
                    self.api.archives[100] = zip_state(prior)
                elif case == "malformed-size":
                    listing["artifacts"][0]["size_in_bytes"] = None
                elif case == "invalid-url":
                    status["target_url"] = {"untrusted": "data"}
                elif case == "missing-run":
                    del self.api.responses["actions/runs/10"]
                elif case == "malformed-archive":
                    self.api.archives[100] = b"not a zip"
                elif case == "malformed-status":
                    self.api.responses[f"commits/{HEAD}/statuses?per_page=100"] = [None]
                elif case == "malformed-provider":
                    status["creator"] = None
                elif case == "malformed-result":
                    prior["reports"][HEAD]["status"] = []
                    self.api.archives[100] = zip_state(prior)
                elif case == "malformed-event":
                    self.api.responses["actions/runs/10"]["event"] = []
                elif case == "malformed-comparison":
                    service_head = "7" * 40
                    self.api.responses["actions/runs/10"]["head_sha"] = service_head
                    self.api.responses[f"compare/{service_head}...main"] = {"status": {}}
                self.api.responses["actions/runs/11"] = run_metadata(11)
                self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
                    {"number": 17}
                ]
                self.api.responses[
                    "actions/workflows/ci.yml/runs?event=merge_group&per_page=20"
                ] = {"workflow_runs": []}
                self.api.responses[
                    f"actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20"
                ] = {"workflow_runs": [ci_run()]}
                for ref in ("main", HEAD):
                    self.contents(".github/workflows/ci.yml", ref, b"permissions: read-all\n")
                if case == "non-age-failure":
                    self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]["jobs"][2][
                        "conclusion"
                    ] = "failure"
                previous = state_payload(9)
                previous["reports"] = {}
                if case == "consumed":
                    previous["reruns"] = {HEAD: 50}
                current_state = deepcopy(previous["dependency_state"])
                current_state["first_seen"]["0" * 64] = NOW.isoformat()
                fresh = {**report, "state": current_state}
                if case in {"waiting", "failure"}:
                    fresh["status"] = case
                context = recovery.ServiceContext(
                    previous,
                    {
                        "protocol": 1,
                        "floor": NOW.isoformat(),
                        "service_created_at": NOW.isoformat(),
                        "authority": case != "fenced",
                        "fence": "retained uncertainty" if case == "fenced" else None,
                        "pending": [{"run_id": 8, "run_attempt": 1}] if case == "uncertain" else [],
                    },
                    NOW,
                    11,
                    1,
                    case not in {"fenced", "uncertain"},
                    case not in {"fenced", "uncertain"},
                )
                with (
                    tempfile.TemporaryDirectory() as temporary,
                    patch.object(subject, "previous_state", return_value=previous),
                    patch.object(recovery, "service_context", return_value=context),
                    patch.object(recovery, "probe_retained", return_value=None),
                    patch.object(recovery, "recover", side_effect=lambda *args, **kwargs: args[3]),
                    patch.object(subject, "evaluate", return_value=fresh),
                    patch.object(subject, "still_current", return_value=case != "drift"),
                    contextlib.ExitStack() as stack,
                ):
                    if case == "budget":
                        stack.enter_context(
                            patch.object(
                                subject,
                                "verified_candidate_receipt",
                                side_effect=subject.EligibilityError("metadata budget exhausted"),
                            )
                        )
                    elif case == "decompression-error":
                        stack.enter_context(
                            patch.object(
                                zipfile.ZipFile,
                                "read",
                                side_effect=zlib.error("damaged compressed stream"),
                            )
                        )
                    elif case in {"lzma-error", "unsupported-compression", "truncated-archive"}:
                        error = {
                            "lzma-error": lzma.LZMAError("invalid compressed stream"),
                            "unsupported-compression": NotImplementedError(
                                "unsupported ZIP feature"
                            ),
                            "truncated-archive": EOFError("truncated member"),
                        }[case]
                        stack.enter_context(
                            patch.object(zipfile.ZipFile, "read", side_effect=error)
                        )
                    elif case == "unsupported-directory":
                        stack.enter_context(
                            patch.object(
                                zipfile.ZipFile,
                                "infolist",
                                side_effect=NotImplementedError("unsupported ZIP directory"),
                            )
                        )
                    elif case == "programming-error":
                        stack.enter_context(
                            patch.object(
                                zipfile.ZipFile,
                                "read",
                                side_effect=RuntimeError("unexpected programming failure"),
                            )
                        )
                    output = Path(temporary) / subject.STATE_FILE
                    if case == "programming-error":
                        with self.assertRaisesRegex(RuntimeError, "unexpected programming failure"):
                            subject.service(
                                self.api,
                                event_name="schedule",
                                event={},
                                implementation=IMPLEMENTATION,
                                run_id=11,
                                output=output,
                                now=NOW,
                            )
                        continue
                    result = subject.service(
                        self.api,
                        event_name="schedule",
                        event={},
                        implementation=IMPLEMENTATION,
                        run_id=11,
                        output=output,
                        now=NOW,
                    )
                    self.assertTrue(output.is_file())
                    self.assertEqual(result["dependency_state"], current_state)
                    self.assertEqual(result["scan_cursor"], 17)
                    self.assertEqual(result["reruns"], previous["reruns"])
                    self.assertFalse(
                        any(path.endswith("rerun-failed-jobs") for path, _ in self.api.posted)
                    )
                    refused_publication = {
                        "duplicate",
                        "incomplete-list",
                        "wrong-authority",
                        "wrong-provider",
                        "wrong-run-id",
                        "malformed-size",
                        "invalid-url",
                        "missing-run",
                        "malformed-archive",
                        "malformed-status",
                        "malformed-provider",
                        "malformed-event",
                        "malformed-comparison",
                        "decompression-error",
                        "lzma-error",
                        "unsupported-compression",
                        "unsupported-directory",
                        "truncated-archive",
                        "budget",
                        "drift",
                    }
                    if case in refused_publication:
                        self.assertNotIn(HEAD, result["reports"])
                        self.assertEqual(self.api.posted, [])
                    else:
                        self.assertEqual(result["reports"][HEAD], fresh)
                    if case == "fenced":
                        self.assertEqual(
                            result["recovery_frontier"]["fence"], "retained uncertainty"
                        )

    def test_service_refuses_candidate_context_even_if_event_payload_claims_trust(self) -> None:
        with self.assertRaises(subject.EligibilityError):
            subject.service(
                self.api,
                event_name="merge_group",
                event={},
                implementation=IMPLEMENTATION,
                run_id=10,
                output=Path("unused"),
                now=NOW,
            )
        self.api.responses["actions/runs/10"] = {
            **run_metadata(),
            "path": ".github/workflows/ci.yml",
        }
        with self.assertRaises(subject.EligibilityError):
            subject.service(
                self.api,
                event_name="schedule",
                event={},
                implementation=IMPLEMENTATION,
                run_id=10,
                output=Path("unused"),
                now=NOW,
            )

    def pending_callback(self, kind: str) -> None:
        current = run_metadata(11)
        current["event"] = "workflow_run"
        self.api.responses["actions/runs/11"] = current
        self.api.responses[
            "actions/workflows/dependency-eligibility.yml/runs?per_page=30&status=success"
        ] = {"workflow_runs": []}
        source = ci_run()
        source.update(
            event=kind,
            head_sha=HEAD if kind == "merge_group" else SOURCE,
            status="in_progress",
            conclusion=None,
        )
        self.api.responses["actions/runs/50"] = source
        if kind == "merge_group":
            self.queue([self.node()])
        self.api.responses["pulls/17"].update(mergeable=None, merge_commit_sha=None)

    def test_workflow_callbacks_defer_null_then_bind_computed_exact_candidate(self) -> None:
        for kind in ("pull_request", "merge_group"):
            with self.subTest(source_event=kind):
                self.setUp()
                self.pending_callback(kind)
                if kind == "pull_request":
                    caller = (
                        f"name: CI\njobs:\n  lockfile-release-age:\n"
                        f"    uses: {recovery.READER_PATH}@{IMPLEMENTATION}\n"
                    ).encode()
                    self.api.responses["contents/.github/workflows/ci.yml?ref=main"] = {
                        "type": "file",
                        "encoding": "base64",
                        "content": base64.b64encode(caller).decode(),
                        "size": len(caller),
                    }
                report = {
                    "status": "pass",
                    "candidate_sha": HEAD,
                    "base_sha": BASE,
                    "source_head_sha": SOURCE,
                    "pull_request": 17,
                    "scope": kind,
                    "state": {"schema_version": 1, "first_seen": {}},
                }
                with (
                    tempfile.TemporaryDirectory() as temporary,
                    patch.object(subject, "evaluate", return_value=deepcopy(report)) as evaluate,
                    patch.object(subject, "rerun_ready") as retry,
                ):
                    output = Path(temporary) / subject.STATE_FILE
                    pending = subject.service(
                        self.api,
                        event_name="workflow_run",
                        event={"action": "requested", "workflow_run": {"id": 50}},
                        implementation=IMPLEMENTATION,
                        run_id=11,
                        output=output,
                        now=NOW,
                    )
                    self.assertEqual(json.loads(output.read_text()), pending)
                    self.assertEqual(pending["reports"], {})
                    self.assertEqual(pending["infrastructure_errors"], [])
                    self.assertEqual(len(pending["deferred_candidates"]), 1)
                    deferred = pending["deferred_candidates"][0]
                    self.assertEqual(deferred["pull_request"], 17)
                    self.assertEqual(deferred["source_run_id"], 50)
                    self.assertEqual(
                        deferred["source_head_sha"], HEAD if kind == "merge_group" else SOURCE
                    )
                    self.assertIn("computing", deferred["reason"])
                    self.assertIn("completed CI callback", deferred["next_action"])
                    self.assertIn("hourly schedule", subject.summary(pending))
                    self.assertEqual(self.api.posted, [])
                    evaluate.assert_not_called()
                    retry.assert_not_called()

                    self.api.responses["pulls/17"] = pr_metadata()
                    self.api.responses["actions/runs/50"].update(
                        status="completed", conclusion="success"
                    )
                    next_run = run_metadata(12)
                    next_run["event"] = "workflow_run"
                    self.api.responses["actions/runs/12"] = next_run
                    completed = subject.service(
                        self.api,
                        event_name="workflow_run",
                        event={"action": "completed", "workflow_run": {"id": 50}},
                        implementation=IMPLEMENTATION,
                        run_id=12,
                        output=output,
                        now=NOW,
                    )
                    self.assertEqual(completed["deferred_candidates"], [])
                    self.assertEqual(set(completed["reports"]), {HEAD})
                    candidate = evaluate.call_args.args[1]
                    self.assertEqual(
                        (candidate.head, candidate.source_head, candidate.scope),
                        (HEAD, SOURCE, kind),
                    )
                    self.assertEqual([path for path, _ in self.api.posted], [f"statuses/{HEAD}"])
                    self.assertEqual(self.api.posted[0][1]["state"], "success")
                    self.assertEqual(self.api.read_paths.count("actions/runs/50"), 2)
                    retry.assert_not_called()

    def test_completed_callbacks_for_owned_closed_pr_are_no_action_not_authorization(self) -> None:
        for kind in ("pull_request", "merge_group"):
            for merged in (False, True):
                with self.subTest(source_event=kind, merged=merged):
                    self.setUp()
                    self.pending_callback(kind)
                    self.api.responses["actions/runs/50"].update(
                        status="completed", conclusion="success"
                    )
                    self.api.responses["pulls/17"] = {
                        **pr_metadata(),
                        "state": "closed",
                        "mergeable": None,
                        "merged": merged,
                    }
                    with self.assertRaises(subject.ClosedPullRequest):
                        subject.pr_candidate(self.api, 17)
                    previous = state_payload()
                    previous["reruns"] = {HEAD: 50}
                    with (
                        tempfile.TemporaryDirectory() as temporary,
                        patch.object(subject, "previous_state", return_value=previous),
                        patch.object(subject, "evaluate") as evaluate,
                        patch.object(subject, "rerun_ready") as retry,
                    ):
                        output = Path(temporary) / subject.STATE_FILE
                        payload = subject.service(
                            self.api,
                            event_name="workflow_run",
                            event={"action": "completed", "workflow_run": {"id": 50}},
                            implementation=IMPLEMENTATION,
                            run_id=11,
                            output=output,
                            now=NOW,
                        )
                        self.assertEqual(json.loads(output.read_text()), payload)
                    self.assertEqual(payload["reports"], {})
                    self.assertEqual(payload["deferred_candidates"], [])
                    self.assertEqual(payload["infrastructure_errors"], [])
                    self.assertEqual(payload["dependency_state"], previous["dependency_state"])
                    self.assertEqual(payload["reruns"], previous["reruns"])
                    self.assertEqual(len(payload["no_action_candidates"]), 1)
                    item = payload["no_action_candidates"][0]
                    self.assertEqual((item["pull_request"], item["source_run_id"]), (17, 50))
                    self.assertEqual(
                        item["source_head_sha"], HEAD if kind == "merge_group" else SOURCE
                    )
                    self.assertNotIn("candidate_sha", item)
                    self.assertIn("No action", subject.summary(payload))
                    self.assertEqual(self.api.posted, [])
                    evaluate.assert_not_called()
                    retry.assert_not_called()

    def test_closed_callback_requires_completed_source_and_exact_owned_metadata(self) -> None:
        for defect in (
            "foreign",
            "branch",
            "actor",
            "source",
            "merge",
            "mergeable",
            "stale-source",
            "requested",
            "running",
            "open-conflict",
        ):
            with self.subTest(defect=defect):
                self.setUp()
                self.pending_callback("pull_request")
                self.api.responses["actions/runs/50"].update(status="completed")
                record: dict[str, Any] = {**pr_metadata(), "state": "closed", "mergeable": None}
                action = "completed"
                if defect == "foreign":
                    record["base"]["repo"]["full_name"] = "Other/project"
                elif defect == "branch":
                    record["base"]["ref"] = "bad\nref"
                elif defect == "actor":
                    record["user"] = {"login": "", "type": "Bot"}
                elif defect == "source":
                    record["head"]["sha"] = "invalid"
                elif defect == "merge":
                    record["merge_commit_sha"] = "invalid"
                elif defect == "mergeable":
                    record.pop("mergeable")
                elif defect == "stale-source":
                    record["head"]["sha"] = "9" * 40
                    record["merge_commit_sha"] = None
                elif defect == "requested":
                    action = "requested"
                    caller = (
                        f"name: CI\njobs:\n  lockfile-release-age:\n"
                        f"    uses: {recovery.READER_PATH}@{IMPLEMENTATION}\n"
                    ).encode()
                    self.api.responses["contents/.github/workflows/ci.yml?ref=main"] = {
                        "type": "file",
                        "encoding": "base64",
                        "size": len(caller),
                        "content": base64.b64encode(caller).decode(),
                    }
                elif defect == "running":
                    self.api.responses["actions/runs/50"]["status"] = "in_progress"
                else:
                    record.update(state="open", mergeable=False)
                self.api.responses["pulls/17"] = record
                with (
                    tempfile.TemporaryDirectory() as temporary,
                    patch.object(subject, "evaluate") as evaluate,
                    patch.object(subject, "rerun_ready") as retry,
                ):
                    output = Path(temporary) / subject.STATE_FILE
                    with self.assertRaises(subject.EligibilityError):
                        subject.service(
                            self.api,
                            event_name="workflow_run",
                            event={"action": action, "workflow_run": {"id": 50}},
                            implementation=IMPLEMENTATION,
                            run_id=11,
                            output=output,
                            now=NOW,
                        )
                    self.assertFalse(output.exists())
                    self.assertEqual(self.api.posted, [])
                    evaluate.assert_not_called()
                    retry.assert_not_called()

    def test_closed_queue_no_action_requires_existing_exact_queue_binding(self) -> None:
        for defect in ("empty", "foreign-source", "wrong-head", "wrong-target"):
            with self.subTest(defect=defect):
                self.setUp()
                self.pending_callback("merge_group")
                self.api.responses["actions/runs/50"].update(status="completed")
                record: dict[str, Any] = {**pr_metadata(), "state": "closed", "mergeable": None}
                self.api.responses["pulls/17"] = record
                if defect == "empty":
                    self.queue([])
                elif defect == "foreign-source":
                    self.queue([self.node(source="9" * 40)])
                elif defect == "wrong-head":
                    self.queue([self.node(head="9" * 40)])
                else:
                    record["base"]["ref"] = "release/next"
                with (
                    tempfile.TemporaryDirectory() as temporary,
                    patch.object(subject, "evaluate") as evaluate,
                ):
                    output = Path(temporary) / subject.STATE_FILE
                    with self.assertRaises(subject.EligibilityError):
                        subject.service(
                            self.api,
                            event_name="workflow_run",
                            event={"action": "completed", "workflow_run": {"id": 50}},
                            implementation=IMPLEMENTATION,
                            run_id=11,
                            output=output,
                            now=NOW,
                        )
                    self.assertFalse(output.exists())
                    self.assertEqual(self.api.posted, [])
                    evaluate.assert_not_called()

    def test_deferred_callback_retains_trusted_observations_without_a_receipt(self) -> None:
        self.pending_callback("pull_request")
        previous = state_payload()
        previous["reruns"] = {HEAD: 50}
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(subject, "previous_state", return_value=previous),
            patch.object(subject, "evaluate") as evaluate,
        ):
            payload = subject.service(
                self.api,
                event_name="workflow_run",
                event={"workflow_run": {"id": 50}},
                implementation=IMPLEMENTATION,
                run_id=11,
                output=Path(temporary) / subject.STATE_FILE,
                now=NOW,
            )
        self.assertEqual(payload["dependency_state"], previous["dependency_state"])
        self.assertEqual(payload["reruns"], previous["reruns"])
        self.assertEqual(payload["reports"], {})
        self.assertNotIn("candidate_sha", payload["deferred_candidates"][0])
        self.assertEqual(self.api.posted, [])
        evaluate.assert_not_called()

    def test_workflow_null_mergeability_never_defers_terminal_or_malformed_pr(self) -> None:
        terminal: list[dict[str, Any]] = []
        for key, value in (
            ("state", "closed"),
            ("mergeable", False),
            ("mergeable", 1),
            ("mergeable", "pending"),
            ("merge_commit_sha", "main"),
            ("user", None),
            ("user", {"login": "bot", "type": []}),
        ):
            record = {**pr_metadata(), "mergeable": None, key: value}
            terminal.append(record)
        missing = pr_metadata()
        missing.pop("mergeable")
        terminal.append(missing)
        for section, field, value in (
            ("head", "sha", "broken"),
            ("base", "ref", ""),
            ("base", "ref", "bad\nref"),
        ):
            record = pr_metadata()
            record["mergeable"] = None
            record[section][field] = value
            terminal.append(record)
        foreign = pr_metadata()
        foreign["mergeable"] = None
        foreign["base"]["repo"]["full_name"] = "Other/project"
        terminal.append(foreign)
        stale = pr_metadata(source_head="9" * 40)
        stale["mergeable"] = None
        terminal.append(stale)
        for record in terminal:
            with self.subTest(metadata=record):
                self.setUp()
                self.pending_callback("pull_request")
                self.api.responses["pulls/17"] = record
                with (
                    tempfile.TemporaryDirectory() as temporary,
                    patch.object(subject, "evaluate") as evaluate,
                    patch.object(subject, "rerun_ready") as retry,
                ):
                    output = Path(temporary) / subject.STATE_FILE
                    with self.assertRaises(subject.EligibilityError) as raised:
                        subject.service(
                            self.api,
                            event_name="workflow_run",
                            event={"workflow_run": {"id": 50}},
                            implementation=IMPLEMENTATION,
                            run_id=11,
                            output=output,
                            now=NOW,
                        )
                    self.assertNotIsInstance(raised.exception, subject.CandidateComputationPending)
                    self.assertFalse(output.exists())
                    self.assertEqual(self.api.posted, [])
                    evaluate.assert_not_called()
                    retry.assert_not_called()

    def test_pending_queue_requires_exact_source_and_default_target(self) -> None:
        for mutation in ("target", "source"):
            with self.subTest(mutation=mutation):
                self.setUp()
                self.pending_callback("merge_group")
                if mutation == "target":
                    self.api.responses["pulls/17"]["base"]["ref"] = "release/next"
                else:
                    self.queue([self.node(source="9" * 40)])
                with (
                    tempfile.TemporaryDirectory() as temporary,
                    patch.object(subject, "evaluate") as evaluate,
                ):
                    output = Path(temporary) / subject.STATE_FILE
                    with self.assertRaises(subject.EligibilityError) as raised:
                        subject.service(
                            self.api,
                            event_name="workflow_run",
                            event={"workflow_run": {"id": 50}},
                            implementation=IMPLEMENTATION,
                            run_id=11,
                            output=output,
                            now=NOW,
                        )
                    self.assertNotIsInstance(raised.exception, subject.CandidateComputationPending)
                    self.assertFalse(output.exists())
                    self.assertEqual(self.api.posted, [])
                    evaluate.assert_not_called()

    def test_callback_readback_source_or_target_change_cannot_be_deferred(self) -> None:
        for mutation in ("source", "target"):
            with self.subTest(mutation=mutation):
                self.setUp()
                self.pending_callback("pull_request")
                self.api.responses["pulls/17"] = pr_metadata()
                get, reads = self.api.get, 0

                def moving(
                    suffix: str,
                    mutation: str = mutation,
                    get: Callable[[str], dict[str, Any]] = get,
                ) -> dict[str, Any]:
                    nonlocal reads
                    value = get(suffix)
                    if suffix == "pulls/17":
                        reads += 1
                        if reads == 2:
                            value.update(mergeable=None, merge_commit_sha=None)
                            if mutation == "source":
                                value["head"]["sha"] = "9" * 40
                            else:
                                value["base"]["ref"] = "release/next"
                    return value

                with (
                    tempfile.TemporaryDirectory() as temporary,
                    patch.object(self.api, "get", side_effect=moving),
                    patch.object(subject, "evaluate") as evaluate,
                ):
                    output = Path(temporary) / subject.STATE_FILE
                    with self.assertRaises(subject.EligibilityError) as raised:
                        subject.service(
                            self.api,
                            event_name="workflow_run",
                            event={"workflow_run": {"id": 50}},
                            implementation=IMPLEMENTATION,
                            run_id=11,
                            output=output,
                            now=NOW,
                        )
                    self.assertNotIsInstance(raised.exception, subject.CandidateComputationPending)
                    self.assertEqual(self.api.posted, [])
                    self.assertFalse(output.exists())
                    evaluate.assert_not_called()

    def test_service_persists_new_firstseen_even_when_dependency_policy_waits(self) -> None:
        self.api.responses["actions/runs/10"] = run_metadata()
        self.api.responses[
            "actions/workflows/dependency-eligibility.yml/runs?per_page=30&status=success"
        ] = {"workflow_runs": []}
        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
            {"number": 17}
        ]
        self.api.responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": []
        }
        report = {
            "status": "waiting",
            "candidate_sha": HEAD,
            "pull_request": 17,
            "retry_at": "2026-11-06T12:00:00Z",
            "state": {"schema_version": 1, "first_seen": {"d" * 64: NOW.isoformat()}},
        }
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(subject, "evaluate", return_value=report),
        ):
            output = Path(temporary) / subject.STATE_FILE
            payload = subject.service(
                self.api,
                event_name="schedule",
                event={},
                implementation=IMPLEMENTATION,
                run_id=10,
                output=output,
                now=NOW,
            )
            self.assertTrue(output.is_file())
        self.assertEqual(payload["reports"][HEAD]["status"], "waiting")
        self.assertEqual(payload["dependency_state"]["first_seen"]["d" * 64], NOW.isoformat())
        self.assertEqual(self.api.posted[-1][1]["state"], "pending")

    def test_scheduled_acquisition_refusal_preserves_next_candidate_receipt_and_state(self) -> None:
        import hashlib

        from test_dependencies import cargo_metadata

        from boxferry_ci.cargo_tools import COVERAGE_FILE
        from boxferry_ci.operational import OperationalError, SnapshotCache

        next_head = "d" * 40
        self.api.responses["actions/runs/11"] = run_metadata(11)
        self.api.responses["pulls/18"] = pr_metadata(18, merge=next_head)
        self.bind_merge(next_head)
        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
            {"number": 17},
            {"number": 18},
        ]
        self.api.responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": []
        }
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20"] = {
            "workflow_runs": []
        }
        data = b"0.9.0\n"
        digest = hashlib.sha1(
            b"blob " + str(len(data)).encode() + b"\0" + data, usedforsecurity=False
        ).hexdigest()
        self.api.responses[f"git/trees/{BASE}?recursive=1"] = {"truncated": False, "tree": []}
        for head in (HEAD, next_head):
            self.api.responses[f"compare/{BASE}...{head}?per_page=100"] = {
                "merge_base_commit": {"sha": BASE},
                "files": [{"filename": COVERAGE_FILE}],
            }
            self.api.responses[f"git/trees/{head}?recursive=1"] = {
                "truncated": False,
                "tree": [{"path": COVERAGE_FILE, "type": "blob", "mode": "100644", "sha": digest}],
            }
            self.contents(COVERAGE_FILE, head, data)
        original_file, original_snapshot = subject.file_bytes, subject.snapshot
        previous = state_payload()
        for fault in ("regular-file", "snapshot"):
            visited: list[str] = []
            self.api.posted.clear()
            self.api.responses[f"commits/{next_head}/statuses?per_page=100"] = []

            def read(
                api: subject.GitHub, path: str, head: str, *, visited: list[str] = visited
            ) -> bytes | None:
                if path == COVERAGE_FILE:
                    visited.append(head)
                    if head == HEAD:
                        raise OperationalError("simulated regular-file refusal")
                return original_file(api, path, head)

            def snapshot(
                api: subject.GitHub,
                head: str,
                destination: Path,
                paths: list[str],
                cache: SnapshotCache | None = None,
                *,
                visited: list[str] = visited,
            ) -> None:
                visited.append(head)
                if head == HEAD:
                    raise OperationalError("simulated snapshot refusal")
                original_snapshot(api, head, destination, paths, cache)

            with (
                self.subTest(fault=fault),
                tempfile.TemporaryDirectory() as temporary,
                patch.object(subject, "previous_state", return_value=deepcopy(previous)),
                patch.object(recovery, "probe_retained", return_value=None),
                patch.object(
                    subject,
                    "registry_fetch",
                    return_value=cargo_metadata("cargo-llvm-cov", "0.9.0"),
                ),
                contextlib.ExitStack() as stack,
            ):
                if fault == "regular-file":
                    stack.enter_context(patch.object(subject, "file_bytes", side_effect=read))
                else:
                    stack.enter_context(patch.object(subject, "snapshot", side_effect=snapshot))
                output = Path(temporary) / subject.STATE_FILE
                payload = subject.service(
                    self.api,
                    event_name="schedule",
                    event={},
                    implementation=IMPLEMENTATION,
                    run_id=11,
                    output=output,
                    now=NOW,
                )
                saved = json.loads(output.read_text())
                self.assertEqual(saved, payload)
                self.assertIn(HEAD, visited)
                self.assertIn(next_head, visited)
                self.assertEqual(len(payload["infrastructure_errors"]), 1)
                self.assertIn("PR 17: simulated", payload["infrastructure_errors"][0])
                self.assertNotIn(HEAD, payload["reports"])
                self.assertEqual(payload["reports"][next_head]["status"], "pass")
                self.assertEqual(payload["reports"][next_head]["base_sha"], BASE)
                self.assertEqual(payload["reports"][next_head]["pull_request"], 18)
                self.assertEqual(payload["dependency_state"], previous["dependency_state"])
                self.assertEqual(payload["scan_cursor"], 18)
                self.assertEqual(len(self.api.posted), 1)
                self.assertEqual(self.api.posted[-1][0], f"statuses/{next_head}")
                self.assertEqual(self.api.posted[-1][1]["state"], "success")

    def test_operational_error_outside_candidate_acquisition_remains_batch_wide(self) -> None:
        from boxferry_ci.operational import OperationalError

        self.api.responses["actions/runs/11"] = run_metadata(11)
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(subject, "previous_state", side_effect=OperationalError("batch refusal")),
        ):
            output = Path(temporary) / subject.STATE_FILE
            with self.assertRaisesRegex(OperationalError, "batch refusal"):
                subject.service(
                    self.api,
                    event_name="schedule",
                    event={},
                    implementation=IMPLEMENTATION,
                    run_id=11,
                    output=output,
                    now=NOW,
                )
            self.assertFalse(output.exists())
            self.assertEqual(self.api.posted, [])

    def test_repository_metadata_uses_github_canonical_endpoint_without_trailing_slash(
        self,
    ) -> None:
        api = subject.GitHub(REPOSITORY, "token")
        with patch.object(api, "request", return_value={"default_branch": "main"}) as request:
            self.assertEqual(api.get(""), {"default_branch": "main"})
        request.assert_called_once_with("GET", f"/repos/{REPOSITORY}")

    def test_scheduled_scan_cursor_rotates_instead_of_starving_older_prs(self) -> None:
        self.api.responses["actions/runs/11"] = run_metadata(11)
        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
            {"number": number} for number in (20, 19, 18, 17)
        ]
        self.api.responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": []
        }
        previous = state_payload()
        previous.update(scan_cursor=18, scan_after="fixture-18")
        visited: list[int] = []

        def absent_candidate(api: subject.GitHub, number: int) -> subject.Candidate:
            visited.append(number)
            raise subject.EligibilityError("still computing merge candidate")

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(subject, "MAX_SCHEDULED_PRS", 2),
            patch.object(subject, "previous_state", return_value=previous),
            patch.object(subject, "pr_candidate", side_effect=absent_candidate),
        ):
            payload = subject.service(
                self.api,
                event_name="schedule",
                event={},
                implementation=IMPLEMENTATION,
                run_id=11,
                output=Path(temporary) / subject.STATE_FILE,
                now=NOW,
            )
            self.assertEqual(visited, [19, 20])
            self.assertEqual(payload["scan_cursor"], 20)
            previous.update(payload)
            visited.clear()
            subject.service(
                self.api,
                event_name="schedule",
                event={},
                implementation=IMPLEMENTATION,
                run_id=11,
                output=Path(temporary) / subject.STATE_FILE,
                now=NOW,
            )
            self.assertEqual(visited, [17, 18])

    def test_budget_exhaustion_advances_only_the_started_pr_cursor(self) -> None:
        self.api.responses["actions/runs/11"] = run_metadata(11)
        self.api.responses["pulls/18"] = pr_metadata(18, merge="d" * 40)
        self.bind_merge("d" * 40)
        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
            {"number": 17},
            {"number": 18},
        ]
        self.api.responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": []
        }
        previous = state_payload()
        previous["scan_cursor"] = 16
        report = {
            "status": "waiting",
            "candidate_sha": HEAD,
            "pull_request": 17,
            "state": {"schema_version": 1, "first_seen": {}},
        }

        def evaluate(
            api: subject.GitHub, candidate: subject.Candidate, state: dict[str, Any], now: datetime
        ) -> dict[str, Any]:
            if candidate.number == 18:
                api.requests = 500
                raise subject.EligibilityError("network budget exhausted")
            return deepcopy(report)

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(subject, "previous_state", return_value=previous),
            patch.object(subject, "evaluate", side_effect=evaluate),
        ):
            payload = subject.service(
                self.api,
                event_name="schedule",
                event={},
                implementation=IMPLEMENTATION,
                run_id=11,
                output=Path(temporary) / subject.STATE_FILE,
                now=NOW,
            )
        self.assertEqual(payload["scan_cursor"], 17)
        self.assertEqual(set(payload["reports"]), {HEAD})

    def test_registry_budget_reserves_time_and_api_capacity_to_persist_state(self) -> None:
        self.api.requests = 450
        with self.assertRaises(URLError):
            subject.registry_fetch(self.api, "https://registry.npmjs.org/pkg/1.0.0")
        self.api.requests = 0
        with patch.object(subject.time, "monotonic", return_value=self.api.deadline - 10):
            with self.assertRaises(URLError):
                subject.registry_fetch(self.api, "https://registry.npmjs.org/pkg/1.0.0")

    def test_fixed_origin_allowlist_prevents_remote_expansion(self) -> None:
        with self.assertRaises(subject.EligibilityError):
            subject.GitHub("attacker/project", "token")
        with self.assertRaises(subject.EligibilityError):
            subject.GitHub(REPOSITORY, "token").request("GET", "https://attacker.invalid")


if __name__ == "__main__":
    unittest.main()
