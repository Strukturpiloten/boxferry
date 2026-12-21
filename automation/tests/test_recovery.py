"""Independent graph, provider, crash and finite-effect recovery regressions."""

from __future__ import annotations

import ast
import base64
import contextlib
import hashlib
import io
import json
import os
import tarfile
import tempfile
import unittest
import zipfile
from collections.abc import Callable
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from functools import partial
from itertools import count
from pathlib import Path
from typing import Any
from unittest.mock import call, patch

from test_eligibility import install_ordinary_provider

from boxferry_ci import bootstrap
from boxferry_ci import eligibility as core
from boxferry_ci import recovery as subject

P, B, H, OLD_MERGE, N, C = (letter * 40 for letter in "abcdef")
REPOSITORY = "Strukturpiloten/compose-lens"
NOW = datetime(2026, 11, 4, 12, tzinfo=UTC)
CANDIDATE = core.Candidate(B, N, 17, H, "renovate[bot]", "Bot", "pull_request")
HISTORICAL = core.Candidate(P, OLD_MERGE, 17, H, "renovate[bot]", "Bot", "pull_request")

BASE_EXPRESSION = (
    "${{ github.event.pull_request.base.sha || github.event.merge_group.base_sha || github.sha }}"
)

# Fixed caller facts are independent expected inputs: the original run is H in
# REST, while the untrusted hint names OLD_MERGE. No fixture equates H, OLD_MERGE, N or actual X.
CALLER = f"""---
on:
  pull_request:
  merge_group:
    types: [checks_requested]
jobs:
  lockfile-release-age:
    name: Dependency eligibility
    needs: validation-plan
    if: needs.validation-plan.outputs.select_lockfile_release_age == 'true'
    permissions:
      actions: read
      contents: read
      statuses: read
    uses: {subject.READER_PATH}@{C}
    with:
      candidate_sha: ${{{{ github.sha }}}}
      automation_sha: {C}
      policy_sha: {BASE_EXPRESSION}
  pr-gate:
    name: Required CI
    if: always()
    needs: [validation-plan, lockfile-release-age]
    steps:
      - env:
          BASE_SHA: ${{{{ github.event.merge_group.base_sha }}}}
          HEAD_SHA: ${{{{ github.event.pull_request.head.sha || github.sha }}}}
          AUTOMATION_SHA: {C}
        run: |
          python -m boxferry_ci gate \\
            --tested-sha "${{GITHUB_SHA}}" --policy-sha "${{POLICY_SHA}}" \\
            --plan-json "${{PLAN_JSON}}" --needs-json "${{NEEDS_JSON}}"
""".encode()


def passing(candidate: core.Candidate) -> dict[str, Any]:
    return {
        "status": "pass",
        "candidate_sha": candidate.head,
        "base_sha": candidate.base,
        "source_head_sha": H,
        "pull_request": 17,
        "scope": "pull_request",
    }


def blob(data: bytes) -> str:
    return hashlib.sha1(
        b"blob " + str(len(data)).encode() + b"\0" + data, usedforsecurity=False
    ).hexdigest()


def archive(payload: dict[str, Any], name: str = subject.HINT_FILE) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as writer:
        writer.writestr(name, json.dumps(payload))
    return output.getvalue()


def install_continuing_checkpoint(api: API) -> dict[str, Any]:
    """Author a healthy predecessor without treating a new pin as clean history."""
    predecessor = {
        "id": 99,
        "run_attempt": 1,
        "created_at": "2026-11-04T10:00:00+00:00",
        "event": "schedule",
        "path": core.WORKFLOW_PATH,
        "head_branch": "main",
        "head_sha": B,
        "status": "completed",
        "conclusion": "success",
        "repository": {"full_name": REPOSITORY},
        "referenced_workflows": [{"path": f"{core.SHARED_WORKFLOW_PATH}@{C}", "sha": C}],
    }
    payload = {
        "schema": 1,
        "repository": REPOSITORY,
        "workflow_path": core.WORKFLOW_PATH,
        "implementation_revision": C,
        "run_id": 99,
        "run_attempt": 1,
        "observed_at": predecessor["created_at"],
        "dependency_state": {"schema_version": 1, "first_seen": {}},
        "reports": {},
        "reruns": {},
        "recoveries": {},
        "recovery_frontier": {
            "protocol": 1,
            "floor": "2026-11-03T12:00:00+00:00",
            "service_created_at": predecessor["created_at"],
            "authority": True,
            "fence": None,
            "pending": [],
            "predecessor_run_id": None,
        },
    }
    api.responses["actions/runs/99"] = predecessor
    api.archives[99] = archive(payload, core.STATE_FILE)
    api.responses["actions/runs/99/artifacts?per_page=100"] = {
        "total_count": 1,
        "artifacts": [
            {
                "id": 99,
                "name": core.ARTIFACT_NAME,
                "size_in_bytes": len(api.archives[99]),
                "expired": False,
                "digest": "sha256:" + hashlib.sha256(api.archives[99]).hexdigest(),
            }
        ],
    }
    return payload


def admit_original_reader(api: API) -> str:
    from boxferry_ci.retry_cutover import PATH

    raw = json.dumps({"schema": 2, "repository": api.repository, "mode": "continuing"}).encode()
    api.responses[f"contents/{PATH}?ref={P}"] = {
        "type": "file",
        "encoding": "base64",
        "size": len(raw),
        "content": base64.b64encode(raw).decode(),
    }
    api.responses[""] = {"default_branch": "main"}
    return core.ordinary_status_name(C, 17)


def original_waiter(api: API, *, expected: int = 0) -> str:
    """The provider-routed attempt-two waiter, with only attempt-one plan data."""
    with (
        tempfile.TemporaryDirectory() as directory,
        patch.object(core, "GitHub", return_value=api),
        contextlib.redirect_stdout(io.StringIO()) as stdout,
    ):
        event = Path(directory) / "event.json"
        event.write_text(json.dumps({"pull_request": {"number": 17, "base": {"sha": P}}}))
        with patch.dict(
            os.environ,
            {
                "GH_TOKEN": "fixture",
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_EVENT_PATH": str(event),
                "GITHUB_REPOSITORY": api.repository,
                "GITHUB_SHA": OLD_MERGE,
                "GITHUB_RUN_ATTEMPT": "2",
            },
        ):
            actual = core.main(
                [
                    "wait",
                    "--repository",
                    api.repository,
                    "--candidate-sha",
                    OLD_MERGE,
                    "--expected-base-sha",
                    P,
                    "--implementation-revision",
                    C,
                    "--timeout",
                    "1",
                ]
            )
        assert actual == expected, stdout.getvalue()
        return stdout.getvalue()


def complete_receipt(
    api: API,
    reports: dict[str, Any],
    run_id: int = 100,
    *,
    recoveries: dict[str, Any] | None = None,
) -> dict[str, Any]:
    api.responses[f"compare/{B}...main"] = {"status": "ahead"}
    api.responses[f"actions/runs/{run_id}"] = {
        "id": run_id,
        "run_attempt": 1,
        "created_at": (NOW - timedelta(seconds=30)).isoformat(),
        "updated_at": NOW.isoformat(),
        "event": "workflow_run",
        "path": core.WORKFLOW_PATH,
        "head_branch": "main",
        "head_sha": B,
        "status": "completed",
        "conclusion": "success",
        "repository": {"full_name": api.repository},
        "referenced_workflows": [{"path": f"{core.SHARED_WORKFLOW_PATH}@{C}", "sha": C}],
    }
    payload = {
        "schema": 1,
        "repository": api.repository,
        "workflow_path": core.WORKFLOW_PATH,
        "implementation_revision": C,
        "run_id": run_id,
        "run_attempt": 1,
        "observed_at": NOW.isoformat(),
        "reports": deepcopy(reports),
        "reruns": {},
        "dependency_state": {"schema_version": 1, "first_seen": {}},
    }
    if recoveries is not None:
        payload["recoveries"] = deepcopy(recoveries)
    raw = archive(payload, core.STATE_FILE)
    api.archives[run_id] = raw
    api.responses[f"actions/runs/{run_id}/artifacts?per_page=100"] = {
        "total_count": 1,
        "artifacts": [
            {
                "id": run_id,
                "name": core.ARTIFACT_NAME,
                "expired": False,
                "size_in_bytes": len(raw),
                "digest": "sha256:" + hashlib.sha256(raw).hexdigest(),
            }
        ],
    }
    return payload


class API(core.GitHub):
    def __init__(self) -> None:
        super().__init__(REPOSITORY, "test-token")
        self.responses: dict[str, Any] = {}
        self.archives: dict[int, bytes] = {}
        self.posts: list[tuple[str, dict[str, Any]]] = []
        self.fail_post = False
        self.status_ids = count(1)
        self.status_clock = NOW
        self.history: dict[str, Any] = {"workflow_runs": [], "total_count": 0}
        self.timeline: dict[str, Any] = {
            "data": {
                "repository": {
                    "nameWithOwner": REPOSITORY,
                    "pullRequest": {
                        "number": 17,
                        "state": "OPEN",
                        "headRefOid": H,
                        "timelineItems": {
                            "totalCount": 1000,
                            "nodes": [],
                            "pageInfo": {
                                "hasPreviousPage": False,
                                "hasNextPage": False,
                                "startCursor": None,
                                "endCursor": None,
                            },
                        },
                    },
                }
            }
        }

    def get(self, suffix: str) -> dict[str, Any]:
        if suffix.startswith("actions/workflows/dependency-eligibility.yml/runs?"):
            return deepcopy(self.history)
        value = self.responses.get(suffix)
        if not isinstance(value, dict):
            raise core.MissingResource(suffix)
        return deepcopy(value)

    def items(self, suffix: str) -> list[dict[str, Any]]:
        default = [] if suffix.startswith("commits/") and "/statuses?" in suffix else None
        value = self.responses.get(suffix, default)
        if not isinstance(value, list):
            raise core.MissingResource(suffix)
        if suffix.startswith("commits/") and "/statuses?" in suffix:
            for row in value:
                if isinstance(row, dict) and "id" not in row:
                    row["id"] = next(self.status_ids)
                if isinstance(row, dict):
                    row.setdefault("created_at", self.status_clock.isoformat())
        return deepcopy(value)

    def artifact(self, artifact_id: int) -> bytes:
        return self.archives[artifact_id]

    def step_log(self, job_id: int, step: int) -> bytes:
        value = self.responses.get(f"actions/jobs/{job_id}/steps/{step}/logs")
        if not isinstance(value, bytes):
            raise core.MissingResource("fixture has no exact step log")
        return value

    def request(self, method: str, path: str, data: dict[str, Any] | None = None) -> object:
        if method == "GET" and path == f"/repos/Strukturpiloten/boxferry/git/commits/{C}":
            return {"sha": C, "committer": {"date": "2026-11-03T12:00:00Z"}}
        if method != "POST" or path != "/graphql" or data is None:
            raise AssertionError("unexpected external request")
        if "pullRequests(first:" in data["query"]:
            from test_eligibility import scheduled_page_fixture

            rows = self.items("pulls?state=open&per_page=100&sort=updated&direction=desc")
            return scheduled_page_fixture(self.repository, data, rows)
        if "itemTypes:[LABELED_EVENT,UNLABELED_EVENT]" not in data["query"]:
            raise AssertionError("label history must exclude unrelated timeline events")
        return deepcopy(self.timeline)

    def post(self, suffix: str, data: dict[str, Any]) -> object:
        self.posts.append((suffix, data))
        if suffix.startswith("statuses/"):
            path = f"commits/{suffix.removeprefix('statuses/')}/statuses?per_page=100"
            status = {
                **data,
                "creator": {"login": "github-actions[bot]"},
                "id": next(self.status_ids),
                "created_at": self.status_clock.isoformat(),
            }
            self.responses.setdefault(path, []).insert(0, status)
            return deepcopy(status)
        if self.fail_post and not suffix.startswith("statuses/"):
            raise core.EligibilityError("transport timeout after request acceptance")
        return None

    def files(self, sha: str, files: dict[str, bytes]) -> None:
        self.responses[f"git/trees/{sha}?recursive=1"] = {
            "truncated": False,
            "tree": [
                {"path": path, "type": "blob", "mode": "100644", "sha": blob(data)}
                for path, data in files.items()
            ],
        }
        for path, data in files.items():
            self.responses[f"contents/{path}?ref={sha}"] = {
                "type": "file",
                "size": len(data),
                "encoding": "base64",
                "content": base64.b64encode(data).decode(),
            }


class RecoveryTests(unittest.TestCase):
    def test_common_preset_uses_trusted_fixed_label_without_permanent_keep_updated(self) -> None:
        root = Path(__file__).resolve().parents[2]
        common = json.loads((root / "renovate-presets/common.json").read_text())
        self.assertEqual(common["rebaseLabel"], subject.REBASE_LABEL)
        self.assertFalse(common.get("keepUpdatedLabel"))

    def setUp(self) -> None:
        self.api = API()
        self.original: dict[str, Any] = {
            "id": 50,
            "run_attempt": 1,
            "name": "CI",
            "check_suite_id": 750,
            "workflow_id": 751,
            "path": ".github/workflows/ci.yml",
            "repository": {"full_name": REPOSITORY},
            "head_repository": {"full_name": REPOSITORY},
            "head_sha": H,
            "event": "pull_request",
            "status": "completed",
            "conclusion": "failure",
            "created_at": "2026-11-01T12:00:00Z",
            "pull_requests": [{"number": 17, "head": {"sha": H}, "base": {"sha": P}}],
            "referenced_workflows": [{"path": f"{subject.READER_PATH}@{C}", "sha": C}],
        }
        self.api.responses["actions/runs/50"] = self.original
        self.jobs: list[dict[str, Any]] = [
            {
                "name": "Dependency eligibility / Dependency eligibility",
                "status": "completed",
                "conclusion": "failure",
                "run_id": 50,
                "run_attempt": 1,
            },
            {
                "name": "Required CI",
                "run_id": 50,
                "run_attempt": 1,
                "status": "completed",
                "conclusion": "failure",
                "check_run_url": f"https://api.github.com/repos/{REPOSITORY}/check-runs/800",
            },
            {"name": "Rust quality", "status": "completed", "conclusion": "success"},
        ]
        self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"] = {
            "jobs": self.jobs,
            "total_count": 3,
        }
        install_ordinary_provider(self.api, self.original, HISTORICAL)
        self.check = self.api.responses["check-runs/800"]
        self.hint = {
            "schema": 1,
            "repository": REPOSITORY,
            "run_id": 50,
            "run_attempt": 1,
            "pull_request": 17,
            "source_head_sha": H,
            "candidate_sha": OLD_MERGE,
            "base_sha": P,
        }
        self.api.archives[1] = archive(self.hint)
        self.api.responses["actions/runs/50/artifacts?per_page=100"] = {
            "total_count": 1,
            "artifacts": [
                {
                    "id": 1,
                    "name": "dependency-candidate-hint-50-1",
                    "size_in_bytes": 500,
                    "expired": False,
                }
            ],
        }
        for head, base in ((OLD_MERGE, P), (N, B)):
            self.api.responses[f"git/commits/{head}"] = {
                "sha": head,
                "parents": [{"sha": base}, {"sha": H}],
            }
        self.api.responses[f"compare/{P}...{B}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": P},
        }
        manifest = json.dumps(
            {
                "schema": 1,
                "interface": 1,
                "repository": "Strukturpiloten/boxferry",
                "revision": C,
                "policy": "scripts/validation-policy.json",
            }
        ).encode()
        files = {
            ".github/workflows/ci.yml": CALLER,
            ".github/automation.json": manifest,
            "scripts/validation-policy.json": b'{"schema": 1}',
        }
        for sha in (P, B, H, OLD_MERGE, N):
            self.api.files(sha, files)
        self.rules: list[dict[str, Any]] = [
            {
                "type": "merge_queue",
                "ruleset_id": 9,
                "parameters": {
                    "max_entries_to_build": 1,
                    "max_entries_to_merge": 1,
                    "grouping_strategy": "ALLGREEN",
                },
            },
            {
                "type": "required_status_checks",
                "ruleset_id": 9,
                "parameters": {"required_status_checks": [{"context": "Required CI"}]},
            },
        ]
        self.api.responses["rules/branches/main?per_page=100&page=1"] = self.rules
        self.api.responses["rulesets/9?includes_parents=true"] = {
            "id": 9,
            "bypass_actors": [
                {"actor_type": "OrganizationAdmin", "actor_id": None, "bypass_mode": "always"}
            ],
        }
        self.api.responses["labels/rebase"] = {"name": "rebase"}
        self.api.responses["issues/17/labels?per_page=100"] = []
        self.api.responses["issues/17/events?per_page=100"] = []
        self.reservations: dict[str, Any] = {}
        self.reports = {N: passing(CANDIDATE)}

    def recover(
        self,
        previous: dict[str, Any] | None = None,
        *,
        effect_guard: Callable[..., None] | None = None,
        evaluated_state: dict[str, Any] | None = None,
        historical_status: str = "pass",
    ) -> dict[str, Any]:
        service_run = 100 if previous is None else previous["run_id"] + 1
        self.api.responses.setdefault(
            "git/ref/heads/main", {"ref": "refs/heads/main", "object": {"type": "commit", "sha": B}}
        )
        current_receipt = None
        with contextlib.suppress(core.EligibilityError):
            before = core.observe_receipt_status_page(self.api, N)
            if isinstance(before, core.PROOF_TIMEOUTS):
                raise before
            current_receipt = core.verified_candidate_receipt(
                self.api,
                N,
                C,
                "main",
                NOW,
                expected_base_sha=B,
                require_explicit_live_artifact=True,
                require_exact_attempt=True,
                strict_discovery=True,
                expected_status_page=before,
            )
        with (
            patch.object(subject, "reader_closure"),
            patch.object(subject, "require_effect", side_effect=effect_guard),
            patch.object(core, "still_current", return_value=True),
            patch.object(
                core,
                "evaluate",
                side_effect=lambda api, candidate, state, now, *, historical: {
                    **passing(candidate),
                    "status": historical_status,
                    "state": state if evaluated_state is None else evaluated_state,
                },
            ),
        ):
            return subject.recover_run(
                self.api,
                50,
                CANDIDATE,
                passing(CANDIDATE),
                {},
                previous,
                self.reservations,
                self.reports,
                implementation=C,
                service_run=service_run,
                branch="main",
                now=NOW,
                context=subject.ServiceContext(
                    previous,
                    {"fence": None},
                    NOW,
                    service_run,
                    1,
                    True,
                    previous is not None,
                ),
                current_receipt=current_receipt,
            )

    def effects(self) -> list[tuple[str, dict[str, Any]]]:
        return [(path, data) for path, data in self.api.posts if not path.startswith("statuses/")]

    def prepared(self) -> dict[str, Any]:
        self.recover()
        self.api.responses[f"commits/{N}/statuses?per_page=100"] = [
            {
                "context": core.STATUS_CONTEXT,
                "state": "success",
                "target_url": f"https://github.com/{self.api.repository}/actions/runs/100",
                "creator": {"login": "github-actions[bot]"},
            }
        ]
        return complete_receipt(self.api, self.reports, recoveries=self.reservations)

    def test_hint_is_bounded_and_run_attempt_scoped_without_claiming_actual_x(self) -> None:
        self.assertEqual(
            subject.candidate_hint(self.api, self.original, CANDIDATE)["candidate_sha"], OLD_MERGE
        )
        for key, value in (
            ("run_id", 51),
            ("run_attempt", 2),
            ("source_head_sha", N),
            ("schema", True),
        ):
            altered = {**self.hint, key: value}
            self.api.archives[1] = archive(altered)
            with self.subTest(key=key), self.assertRaises(ValueError):
                subject.candidate_hint(self.api, self.original, CANDIDATE)
        self.api.archives[1] = archive(self.hint, "../dependency-candidate-hint.json")
        with self.assertRaises(ValueError):
            subject.candidate_hint(self.api, self.original, CANDIDATE)

    def test_ordered_direct_parents_are_required_even_when_ancestry_would_pass(self) -> None:
        subject.ordered_merge(self.api, OLD_MERGE, P, H)
        for parents in ([H, P], [P], [P, H, B], [P, N]):
            self.api.responses[f"git/commits/{OLD_MERGE}"]["parents"] = [
                {"sha": sha} for sha in parents
            ]
            with self.subTest(parents=parents), self.assertRaises(ValueError):
                subject.ordered_merge(self.api, OLD_MERGE, P, H)

    def test_original_run_checks_actual_job_provider_and_never_equates_rest_h_to_o(self) -> None:
        self.assertEqual(subject.original_run(self.api, 50, CANDIDATE, C)["head_sha"], H)
        for field, value in (("head_sha", OLD_MERGE), ("id", 900), ("name", "Another CI")):
            with self.subTest(field=field):
                original = self.check[field]
                self.check[field] = value
                with self.assertRaises(ValueError):
                    subject.original_run(self.api, 50, CANDIDATE, C)
                self.check[field] = original
        self.check["app"] = {"id": 1, "slug": "github-actions"}
        with self.assertRaises(ValueError):
            subject.original_run(self.api, 50, CANDIDATE, C)

    def test_duplicate_aggregate_wrong_attempt_and_other_job_failure_refuse(self) -> None:
        for mutation in (
            lambda: self.jobs.append(deepcopy(self.jobs[1])),
            lambda: self.jobs[1].update(run_attempt=2),
            lambda: self.jobs[2].update(conclusion="failure"),
            lambda: self.jobs[1].update(check_run_url="https://attacker.invalid/check-runs/800"),
        ):
            saved = deepcopy(self.jobs)
            mutation()
            self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]["total_count"] = len(
                self.jobs
            )
            with self.assertRaises(ValueError):
                subject.original_run(self.api, 50, CANDIDATE, C)
            self.jobs[:] = saved

    def test_unbound_rule_is_truthfully_recorded_but_wrong_provider_and_bypass_refuse(self) -> None:
        self.assertEqual(subject.protection(self.api, "main")["required_ci_binding"], "any-app")
        check = self.rules[1]["parameters"]["required_status_checks"][0]
        check["integration_id"] = 15368
        self.assertEqual(
            subject.protection(self.api, "main")["required_ci_binding"], "github-actions"
        )
        check["integration_id"] = 7
        with self.assertRaises(ValueError):
            subject.protection(self.api, "main")
        check.pop("integration_id")
        self.api.responses["rulesets/9?includes_parents=true"]["bypass_actors"] = [
            {"actor_type": "Integration", "actor_id": 1, "bypass_mode": "always"}
        ]
        with self.assertRaises(ValueError):
            subject.protection(self.api, "main")

    def two_level_rulesets(self) -> tuple[str, str]:
        """Recorded API 2022-11-28 shape; authored minimal protection context."""
        organization = "rulesets/17023551?includes_parents=true"
        repository = "rulesets/26438263?includes_parents=true"
        self.rules[0].update(
            ruleset_id=26438263,
            ruleset_source_type="Repository",
            ruleset_source=REPOSITORY,
        )
        self.rules[1].update(
            ruleset_id=17023551,
            ruleset_source_type="Organization",
            ruleset_source="Strukturpiloten",
        )
        for path, identifier in ((organization, 17023551), (repository, 26438263)):
            self.api.responses[path] = {
                "id": identifier,
                "bypass_actors": [
                    {"actor_type": "OrganizationAdmin", "actor_id": None, "bypass_mode": "always"},
                    {"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"},
                ],
            }
        return organization, repository

    def test_visible_two_level_null_admin_and_explicit_empty_facts(self) -> None:
        organization, repository = self.two_level_rulesets()
        facts = subject.protection(self.api, "main")
        self.assertEqual(
            facts["bypass_actors"],
            self.api.responses[organization]["bypass_actors"]
            + self.api.responses[repository]["bypass_actors"],
        )
        # The provider ignores OrganizationAdmin's integer ID, rather than
        # assigning this actor an artificial required ID of one.
        for identifier in (None, 1, 17):
            self.api.responses[organization]["bypass_actors"][0]["actor_id"] = identifier
            with self.subTest(identifier=identifier):
                subject.protection(self.api, "main")
        self.api.responses[organization]["bypass_actors"] = [
            {"actor_type": "OrganizationAdmin", "actor_id": None, "bypass_mode": "always"}
        ] * 20
        self.assertEqual(len(subject.protection(self.api, "main")["bypass_actors"]), 22)
        for path in (organization, repository):
            self.api.responses[path]["bypass_actors"] = []
        self.assertEqual(subject.protection(self.api, "main")["bypass_actors"], [])

    def test_unavailable_or_invalid_rulesets_refuse_before_any_recovery_effect(self) -> None:
        organization, repository = self.two_level_rulesets()
        cases = (
            ({"id": 17023551}, "not returned; bypass proof unavailable"),
            ({"id": 17023551, "bypass_actors": None}, "malformed bypass_actors"),
            ({"id": 17023551, "bypass_actors": {}}, "malformed bypass_actors"),
            ({"id": 17023551, "bypass_actors": "SECRET"}, "malformed bypass_actors"),
            ({"id": 17023551, "bypass_actors": [None] * 21}, "oversized bypass_actors"),
            ({"id": 26438263, "bypass_actors": []}, "wrong-identity"),
            ({"id": "17023551", "bypass_actors": []}, "wrong-identity"),
            ({"id": True, "bypass_actors": []}, "wrong-identity"),
            ({"bypass_actors": []}, "wrong-identity"),
            ({"id": 17023551, "bypass_actors": [None]}, "malformed bypass actor"),
        )
        for detail, reason in cases:
            with self.subTest(detail=detail):
                self.api.responses[organization] = detail
                with self.assertRaises(subject.RecoveryRefused) as caught:
                    self.recover()
                message = str(caught.exception)
                self.assertIn(reason, message)
                self.assertIn("ruleset 17023551 (Organization Strukturpiloten)", message)
                self.assertNotIn("SECRET", message)
                self.assertEqual(self.reservations, {})
                self.assertEqual(self.api.posts, [])
                self.assertEqual(self.reports, {N: passing(CANDIDATE)})
        # Complete inherited facts cannot compensate for an omitted repository list.
        self.api.responses[organization] = {"id": 17023551, "bypass_actors": []}
        self.api.responses[repository] = {"id": 26438263}
        with self.assertRaisesRegex(
            subject.RecoveryRefused, r"26438263 \(Repository Strukturpiloten/compose-lens\)"
        ):
            self.recover()
        self.assertEqual((self.reservations, self.api.posts), ({}, []))
        self.assertEqual(self.reports, {N: passing(CANDIDATE)})

    def test_bypass_actor_policy_keeps_type_id_and_mode_controls(self) -> None:
        organization, _ = self.two_level_rulesets()
        invalid: list[dict[str, Any]] = [
            {"actor_type": kind, "actor_id": 5, "bypass_mode": "always"}
            for kind in ("Integration", "Team", "User", "DeployKey", "Unknown")
        ]
        invalid.extend(
            {"actor_type": kind, "actor_id": identifier, "bypass_mode": mode}
            for kind, identifier, mode in (
                ("OrganizationAdmin", None, "pull_request"),
                ("OrganizationAdmin", None, "exempt"),
                ("OrganizationAdmin", True, "always"),
                ("OrganizationAdmin", "1", "always"),
                ("OrganizationAdmin", [], "always"),
                ("RepositoryRole", None, "always"),
                ("RepositoryRole", "5", "always"),
                ("RepositoryRole", 5.0, "always"),
                ("RepositoryRole", True, "always"),
                ("RepositoryRole", 1, "always"),
                ("RepositoryRole", 5, "pull_request"),
            )
        )
        invalid.extend(
            [
                {"actor_type": "OrganizationAdmin", "bypass_mode": "always"},
                {"actor_type": "RepositoryRole", "actor_id": 5},
            ]
        )
        for actor in invalid:
            with self.subTest(actor=actor):
                self.api.responses[organization]["bypass_actors"] = [actor]
                with self.assertRaises(subject.RecoveryRefused):
                    self.recover()
                self.assertEqual((self.reservations, self.api.posts), ({}, []))
                self.assertEqual(self.reports, {N: passing(CANDIDATE)})

    def test_inaccessible_and_client_failures_are_bounded_without_raw_error_bodies(self) -> None:
        self.two_level_rulesets()
        errors = (
            (core.MissingResource("SECRET"), "inaccessible"),
            (core.EligibilityError("GitHub metadata request failed with HTTP 403"), "inaccessible"),
            (core.EligibilityError("GitHub metadata transport failed: SECRET"), "transport failed"),
            (core.EligibilityError("GitHub metadata response is not valid JSON"), "malformed"),
            (core.EligibilityError("GitHub metadata response must be an object"), "malformed"),
            (core.EligibilityError("SECRET" * 1000), "inaccessible"),
        )
        original_get = self.api.get
        for error, reason in errors:

            def unavailable(path: str, failure: core.EligibilityError = error) -> dict[str, Any]:
                if path.startswith("rulesets/"):
                    raise failure
                return original_get(path)

            with (
                self.subTest(reason=reason),
                patch.object(self.api, "get", side_effect=unavailable),
            ):
                with self.assertRaises(subject.RecoveryRefused) as caught:
                    self.recover()
                message = str(caught.exception)
                self.assertIn(reason, message)
                self.assertIn("17023551 (Organization Strukturpiloten)", message)
                self.assertLess(len(message), 250)
                self.assertNotIn("SECRET", message)
                self.assertEqual((self.reservations, self.api.posts), ({}, []))
                self.assertEqual(self.reports, {N: passing(CANDIDATE)})

    def test_actual_client_oversized_detail_refuses_without_recovery_effects(self) -> None:
        self.two_level_rulesets()
        provider = core.GitHub(REPOSITORY, "synthetic-token")
        original_get = self.api.get

        def detail_from_client(path: str) -> dict[str, Any]:
            if path.startswith("rulesets/"):
                return provider.get(path)
            return original_get(path)

        with (
            patch.object(core, "build_opener") as transport,
            patch.object(self.api, "get", side_effect=detail_from_client),
            self.assertRaises(subject.RecoveryRefused) as caught,
        ):
            response = transport.return_value.open.return_value.__enter__.return_value
            response.read.return_value = b"x" * (core.MAX_JSON_BYTES + 1)
            self.recover()
        self.assertEqual(
            str(caught.exception),
            "ruleset 17023551 (Organization Strukturpiloten): oversized detail response",
        )
        response.read.assert_called_once_with(core.MAX_JSON_BYTES + 1)
        transport.assert_called_once_with(core.NoRedirect)
        request = transport.return_value.open.call_args.args[0]
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(
            request.full_url,
            "https://api.github.com/repos/Strukturpiloten/compose-lens/"
            "rulesets/17023551?includes_parents=true",
        )
        self.assertEqual(provider.requests, 1)
        self.assertEqual((self.reservations, self.api.posts), ({}, []))
        self.assertEqual(self.reports, {N: passing(CANDIDATE)})

    def test_queue_and_provider_refusals_keep_all_recovery_effects_closed(self) -> None:
        original = deepcopy(self.rules)
        cases = []
        cases.append([])
        cases.append([original[1]])
        cases.append([*original, deepcopy(original[0])])
        for field, value in (
            ("grouping_strategy", "HEADGREEN"),
            ("max_entries_to_build", 2),
            ("max_entries_to_merge", 2),
        ):
            changed = deepcopy(original)
            changed[0]["parameters"][field] = value
            cases.append(changed)
        changed = deepcopy(original)
        changed[1]["parameters"]["required_status_checks"][0]["integration_id"] = 7
        cases.append(changed)
        for rules in cases:
            with self.subTest(rules=rules):
                self.rules[:] = rules
                with self.assertRaises(ValueError):
                    self.recover()
                self.assertEqual((self.reservations, self.api.posts), ({}, []))
                self.assertEqual(self.reports, {N: passing(CANDIDATE)})
        self.rules[:] = original

    def test_lost_bypass_visibility_before_consume_cannot_issue_retry_or_label(self) -> None:
        previous = self.prepared()
        reservation = next(iter(self.reservations.values()))
        self.api.responses["rulesets/9?includes_parents=true"] = {"id": 9}
        before_posts, before_reports = deepcopy(self.api.posts), deepcopy(self.reports)
        for kind in ("retained-graph", "handoff", "native-legacy-handoff"):
            reservation["kind"] = kind
            with (
                self.subTest(kind=kind),
                patch.object(subject, "require_effect"),
                self.assertRaisesRegex(subject.RecoveryRefused, "bypass proof unavailable"),
            ):
                subject.consume(
                    self.api,
                    self.original,
                    CANDIDATE,
                    reservation,
                    C,
                    101,
                    "main",
                    NOW,
                    subject.ServiceContext(previous, {"fence": None}, NOW, 101, 1, True, True),
                )
            self.assertEqual(reservation["phase"], "prepared")
            self.assertEqual(self.api.posts, before_posts)
            self.assertEqual(self.reports, before_reports)

    def test_workflow_added_changed_reader_or_truncated_inventory_refuse(self) -> None:
        with patch.object(subject, "reader_closure"):
            historical, kind, reader, excluded = subject.graph_proof(
                self.api, self.original, CANDIDATE, C
            )
        self.assertEqual(
            (historical, kind, reader, excluded), (HISTORICAL, "retained-graph", C, frozenset())
        )
        tree = self.api.responses[f"git/trees/{H}?recursive=1"]
        tree["tree"].append(
            {
                "path": ".github/workflows/duplicate.yml",
                "type": "blob",
                "mode": "100644",
                "sha": "9" * 40,
            }
        )
        with self.assertRaises(ValueError):
            subject.graph_proof(self.api, self.original, CANDIDATE, C)
        tree["truncated"] = True
        with self.assertRaises(ValueError):
            subject.inventory(self.api, H)
        with self.assertRaises(ValueError):
            subject.reader_shape(
                CALLER.replace(b"candidate_sha: ${{ github.sha }}", b"candidate_sha: wrong"), C
            )

    def test_prepare_completed_reports_then_one_effect_and_no_second_attempt(self) -> None:
        previous = self.prepared()
        self.assertEqual(self.effects(), [])
        self.assertEqual(next(iter(self.reservations.values()))["phase"], "prepared")
        self.assertEqual(set(self.reports), {OLD_MERGE, N})
        self.assertNotIn(H, self.reports)
        self.recover(previous)
        self.assertEqual(self.effects(), [("actions/runs/50/rerun-failed-jobs", {})])
        self.recover(previous)
        self.assertEqual(len(self.effects()), 1)

    def test_adopted_historical_graph_is_readable_by_exact_attempt_two_waiter(self) -> None:
        scope = admit_original_reader(self.api)
        previous = self.prepared()
        report = previous["reports"][OLD_MERGE]
        self.assertEqual(report["ordinary_receipt_context"], scope)
        self.assertEqual(report["evidence_kind"], subject.HISTORICAL_REPORT)
        self.assertNotIn("protected_queue_required", report)
        self.api.post(
            f"statuses/{OLD_MERGE}",
            {
                "context": core.STATUS_CONTEXT,
                "state": "failure",
                "target_url": f"https://github.com/{REPOSITORY}/actions/runs/99",
            },
        )
        self.assertIn("Dependency eligibility: pass", original_waiter(self.api))
        self.assertEqual(self.effects(), [])
        self.recover(previous)
        self.assertEqual(self.effects(), [("actions/runs/50/rerun-failed-jobs", {})])
        self.assertIn("Dependency eligibility: pass", original_waiter(self.api))
        self.assertNotIn("actions/runs/50/attempts/2", self.api.responses)

    def test_retained_graph_uses_completed_links_after_unrelated_pr_and_queue_scans(self) -> None:
        admit_original_reader(self.api)
        prepared = self.prepared()
        previous = prepared
        for run_id, scope, head in (
            (101, "pull_request", "7" * 40),
            (102, "merge_group", "8" * 40),
        ):
            other = core.Candidate(B, head, 18, "9" * 40, "human", "User", scope)
            unrelated = passing(other)
            core.report_status(self.api, unrelated, run_id)
            previous = complete_receipt(
                self.api, {head: unrelated}, run_id, recoveries=prepared["recoveries"]
            )
        self.assertNotIn(OLD_MERGE, previous["reports"])
        self.assertNotIn(N, previous["reports"])
        self.assertIn("Dependency eligibility: pass", original_waiter(self.api))
        with patch.object(self.api, "artifact", wraps=self.api.artifact) as download:
            self.recover(previous)
        # Both routes authenticate their own status and inventory. Their shared
        # publisher's identical archive needs only one download.
        self.assertEqual(download.call_args_list.count(call(100)), 1)
        self.assertEqual(self.effects(), [("actions/runs/50/rerun-failed-jobs", {})])
        self.recover(previous)
        self.assertEqual(len(self.effects()), 1)

    def test_retained_graph_rechecks_both_distinct_publishers_before_dispatch(self) -> None:
        for publisher in (100, 101):
            for fault in ("failure", "disappears", "attempt", "archive", "status"):
                with self.subTest(publisher=publisher, fault=fault):
                    self.setUp()
                    scope = admit_original_reader(self.api)
                    prepared = self.prepared()
                    old, current = (prepared["reports"][head] for head in (OLD_MERGE, N))
                    complete_receipt(self.api, {OLD_MERGE: old}, 100)
                    complete_receipt(self.api, {N: current}, 101)
                    core.report_status(self.api, current, 101)
                    previous = complete_receipt(self.api, {}, 102, recoveries=self.reservations)
                    initial = deepcopy(self.reservations)
                    head, context = (
                        (OLD_MERGE, scope) if publisher == 100 else (N, core.STATUS_CONTEXT)
                    )

                    def lose_proof(
                        *_: object,
                        run: int = publisher,
                        issue: str = fault,
                        sha: str = head,
                        name: str = context,
                    ) -> None:
                        route = f"actions/runs/{run}"
                        if issue == "failure":
                            self.api.responses[route]["conclusion"] = "failure"
                        elif issue == "disappears":
                            del self.api.responses[route]
                        elif issue == "attempt":
                            self.api.responses[route]["run_attempt"] += 1
                        elif issue == "archive":
                            self.api.responses[f"{route}/artifacts?per_page=100"]["artifacts"][0][
                                "expired"
                            ] = True
                        else:
                            self.api.post(
                                f"statuses/{sha}",
                                {
                                    "state": "failure",
                                    "context": name.upper(),
                                    "target_url": f"https://github.com/{REPOSITORY}/actions/runs/104",
                                },
                            )

                    self.recover(previous, effect_guard=lose_proof)
                    self.assertEqual(self.effects(), [])
                    self.assertEqual(self.reservations, initial)

    def test_retained_graph_and_waiter_use_archive_time_for_a_competing_status(self) -> None:
        for competing, seconds in ((99, 10), (99, 20), (104, 40)):
            with self.subTest(publisher=competing, negative_seconds_before_visit=seconds):
                self.setUp()
                scope = admit_original_reader(self.api)
                prepared = self.prepared()
                old = prepared["reports"][OLD_MERGE]
                payload = complete_receipt(self.api, prepared["reports"], 100)
                payload["observed_at"] = (NOW - timedelta(seconds=20)).isoformat()
                raw = self.api.archives[100] = archive(payload, core.STATE_FILE)
                run = self.api.responses["actions/runs/100"]
                entry = self.api.responses["actions/runs/100/artifacts?per_page=100"]["artifacts"][
                    0
                ]
                entry.update(
                    size_in_bytes=len(raw), digest="sha256:" + hashlib.sha256(raw).hexdigest()
                )
                previous = complete_receipt(self.api, {}, 102, recoveries=prepared["recoveries"])
                negative_at = NOW - timedelta(seconds=seconds)
                negative = {**old, "status": "failure"}
                checkpoint = complete_receipt(self.api, {OLD_MERGE: negative}, competing)
                checkpoint["observed_at"] = (negative_at - timedelta(seconds=5)).isoformat()
                blocked = self.api.responses[f"actions/runs/{competing}"]
                blocked.update(
                    created_at=(negative_at - timedelta(seconds=20)).isoformat(),
                    updated_at=(negative_at + timedelta(seconds=2)).isoformat(),
                )
                raw = self.api.archives[competing] = archive(checkpoint, core.STATE_FILE)
                listing = self.api.responses[f"actions/runs/{competing}/artifacts?per_page=100"]
                listing["artifacts"][0].update(
                    size_in_bytes=len(raw),
                    digest="sha256:" + hashlib.sha256(raw).hexdigest(),
                )
                self.assertLess(core.utc(run["created_at"]), NOW)
                self.api.responses[f"commits/{OLD_MERGE}/statuses?per_page=100"].append(
                    {
                        "id": next(self.api.status_ids),
                        "context": scope.upper(),
                        "state": "failure",
                        "creator": {"login": "github-actions[bot]"},
                        "created_at": negative_at.isoformat(),
                        "target_url": f"https://github.com/{REPOSITORY}/actions/runs/{competing}",
                    }
                )
                older = seconds > 20
                self.assertIn(
                    "Dependency eligibility: pass" if older else "Dependency eligibility: waiting",
                    original_waiter(self.api, expected=0 if older else 1),
                )
                self.recover(previous)
                self.assertEqual(
                    self.effects(), [("actions/runs/50/rerun-failed-jobs", {})] if older else []
                )

    def test_retained_waiter_checks_newer_positive_publisher_chronology(self) -> None:
        def instant(seconds: int) -> str:
            return (NOW + timedelta(seconds=seconds)).isoformat()

        cases = (
            (-15, -3, "in_progress", None, (-10,), None),
            (
                -5,
                -3,
                "in_progress",
                None,
                (-10,),
                "candidate status predates its claimed publisher",
            ),
            (
                -15,
                -16,
                "completed",
                "cancelled",
                (-10,),
                "candidate publisher completion predates its creation",
            ),
            (-10, -3, "in_progress", None, (-8, -9), None),
            (
                -10,
                -3,
                "in_progress",
                None,
                (-8, -11),
                "candidate status predates its claimed publisher",
            ),
        )
        for opened, updated, state, conclusion, pointers, refusal in cases:
            with self.subTest(publisher_state=state, publisher_opened=opened, pointers=pointers):
                self.setUp()
                scope = admit_original_reader(self.api)
                report = self.prepared()["reports"][OLD_MERGE]
                payload = complete_receipt(self.api, {OLD_MERGE: report}, 100)
                payload["observed_at"] = instant(-25)
                old_run = self.api.responses["actions/runs/100"]
                old_run.update(created_at=instant(-30), updated_at=instant(-20))
                raw = self.api.archives[100] = archive(payload, core.STATE_FILE)
                listing = self.api.responses["actions/runs/100/artifacts?per_page=100"]
                listing["artifacts"][0].update(
                    size_in_bytes=len(raw), digest="sha256:" + hashlib.sha256(raw).hexdigest()
                )
                self.api.responses["actions/runs/101"] = {
                    **old_run,
                    "id": 101,
                    "status": state,
                    "conclusion": conclusion,
                    "created_at": instant(opened),
                    "updated_at": instant(updated),
                }
                path = f"commits/{OLD_MERGE}/statuses?per_page=100"
                links = [(101, posted) for posted in pointers] + [(100, -23)]
                statuses = self.api.responses[path] = [
                    {
                        "id": next(self.api.status_ids),
                        "context": scope,
                        "state": "success",
                        "target_url": f"https://github.com/{REPOSITORY}/actions/runs/{publisher}",
                        "creator": {"login": "github-actions[bot]"},
                        "created_at": instant(posted),
                    }
                    for publisher, posted in links
                ]

                discover = partial(
                    core.verified_candidate_receipt,
                    self.api,
                    OLD_MERGE,
                    C,
                    "main",
                    NOW,
                    expected_base_sha=P,
                    ordinary_context=scope,
                    require_exact_attempt=True,
                    require_explicit_live_artifact=True,
                    allow_incomplete_pass_fallback=True,
                    strict_discovery=True,
                    publication_run_id=103,
                    expected_status_page=core.receipt_status_page(statuses),
                )
                if refusal is None:
                    receipt = discover()
                    assert receipt is not None
                    self.assertEqual(receipt.run_id, 100)
                else:
                    with self.assertRaisesRegex(core.EligibilityError, refusal):
                        discover()
                with (
                    patch.object(self.api, "items", wraps=self.api.items) as items,
                    patch.object(self.api, "get", wraps=self.api.get) as get,
                ):
                    output = original_waiter(self.api, expected=0 if refusal is None else 1)
                if refusal is None:
                    self.assertIn("Dependency eligibility: pass", output)
                else:
                    self.assertIn("Dependency eligibility: waiting", output)
                    self.assertNotIn("Dependency eligibility: pass", output)
                self.assertEqual(items.call_args_list.count(call(path)), 1)
                self.assertEqual(get.call_args_list.count(call("actions/runs/101")), 1)
                self.assertEqual(self.effects(), [])

    def check_retained_waiter_page_arrival(self, *, corrected: bool) -> None:
        for selected_at, prefix in ((-2, ()), (1, ()), (3600, ()), (-2, (3602, 3601))):
            with self.subTest(selected_at=selected_at, prefix=prefix):
                self._check_retained_waiter_page(selected_at, prefix, corrected=corrected)

    def _check_retained_waiter_page(
        self, selected_at: int, prefix: tuple[int, ...], *, corrected: bool
    ) -> None:
        self.setUp()
        scope = admit_original_reader(self.api)
        report = self.prepared()["reports"][OLD_MERGE]
        complete_receipt(self.api, {OLD_MERGE: report}, 100)
        old_run = self.api.responses["actions/runs/100"]
        # Historical evaluation and completion precede both poll times.
        payload = core.decode_artifact(self.api.archives[100])
        payload["observed_at"] = (NOW - timedelta(seconds=25)).isoformat()
        old_run["updated_at"] = (NOW - timedelta(seconds=20)).isoformat()
        raw = self.api.archives[100] = archive(payload, core.STATE_FILE)
        self.api.responses["actions/runs/100/artifacts?per_page=100"]["artifacts"][0].update(
            size_in_bytes=len(raw), digest="sha256:" + hashlib.sha256(raw).hexdigest()
        )
        self.api.responses["actions/runs/101"] = {
            **old_run,
            "id": 101,
            "status": "in_progress",
            "conclusion": None,
        }
        path = f"commits/{OLD_MERGE}/statuses?per_page=100"
        statuses = self.api.responses[path] = [
            {
                "id": next(self.api.status_ids),
                "context": scope,
                "state": "success",
                "target_url": f"https://github.com/{REPOSITORY}/actions/runs/{publisher}",
                "creator": {"login": "github-actions[bot]"},
                "created_at": (NOW + timedelta(seconds=at)).isoformat(),
            }
            for publisher, at in [*((101, at) for at in prefix), (100, selected_at)]
        ]
        if selected_at > 0 or prefix:
            with self.assertRaisesRegex(core.EligibilityError, "lacks older scoped chronology"):
                core.verified_candidate_receipt(
                    self.api,
                    OLD_MERGE,
                    C,
                    "main",
                    NOW,
                    expected_base_sha=P,
                    ordinary_context=scope,
                    strict_discovery=True,
                    publication_run_id=103,
                    expected_status_page=core.receipt_status_page(statuses),
                    allow_incomplete_pass_fallback=True,
                )

        items = self.api.items
        wall_clock = NOW
        monotonic = 1000.0

        def read(suffix: str) -> list[dict[str, Any]]:
            nonlocal wall_clock
            result = items(suffix)
            if suffix == path:
                wall_clock = NOW + timedelta(seconds=2)
            return result

        def sleep(seconds: float) -> None:
            nonlocal monotonic
            monotonic += seconds

        future = max((selected_at, *prefix)) > 2
        with (
            patch.object(core, "datetime", wraps=datetime) as clock,
            patch.object(core.time, "monotonic", side_effect=lambda: monotonic),
            patch.object(core.time, "sleep", side_effect=sleep),
            patch.object(self.api, "items", side_effect=read) as page,
            patch.object(self.api, "get", wraps=self.api.get) as get,
        ):
            self.api.deadline = 1480.0
            clock.now.side_effect = lambda _zone: wall_clock
            output = original_waiter(self.api, expected=int(corrected and future))
        self.assertIn(
            "Dependency eligibility: waiting"
            if corrected and future
            else "Dependency eligibility: pass",
            output,
        )
        self.assertEqual(page.call_args_list.count(call(path)), 1)
        self.assertEqual(get.call_args_list.count(call("actions/runs/100")), 1)
        self.assertEqual(get.call_args_list.count(call("actions/runs/101")), int(bool(prefix)))
        self.assertEqual(self.effects(), [])

    def test_retained_waiter_bounds_visited_statuses_at_page_arrival(self) -> None:
        self.check_retained_waiter_page_arrival(corrected=True)

    def test_retained_graph_reads_both_statuses_after_both_publisher_inventories(self) -> None:
        for publisher in (100, 101):
            with self.subTest(contrary_publisher=publisher):
                self.setUp()
                admit_original_reader(self.api)
                prepared = self.prepared()
                old, current = (prepared["reports"][head] for head in (OLD_MERGE, N))
                complete_receipt(self.api, {OLD_MERGE: old}, 100)
                complete_receipt(self.api, {N: current}, 101)
                core.report_status(self.api, current, 101)
                previous = complete_receipt(self.api, {}, 102, recoveries=self.reservations)
                blocked = old if publisher == 100 else current
                other = 101 if publisher == 100 else 100
                armed = [False]
                get = self.api.get

                def guard(*_: object, marker: list[bool] = armed) -> None:
                    marker[0] = True

                def metadata(
                    path: str,
                    *,
                    read: Callable[[str], dict[str, Any]] = get,
                    other_run: int = other,
                    report: dict[str, Any] = blocked,
                    marker: list[bool] = armed,
                ) -> dict[str, Any]:
                    result = read(path)
                    if marker[0] and path == f"actions/runs/{other_run}/artifacts?per_page=100":
                        core.report_status(self.api, {**report, "status": "failure"}, 104)
                    return result

                with patch.object(self.api, "get", side_effect=metadata):
                    self.recover(previous, effect_guard=guard)
                self.assertTrue(armed[0])
                self.assertEqual(self.effects(), [])
                self.assertEqual(next(iter(self.reservations.values()))["phase"], "prepared")

    def test_historical_graph_requires_visible_exact_completed_receipt(self) -> None:
        for fault in (
            "wrong-context",
            "newer-hold",
            "wrong-source",
            "wrong-kind",
            "missing",
            "unfinished",
            "incomplete",
        ):
            with self.subTest(fault=fault):
                self.setUp()
                scope = admit_original_reader(self.api)
                previous = self.prepared()
                status_path = f"commits/{OLD_MERGE}/statuses?per_page=100"
                listing = self.api.responses["actions/runs/100/artifacts?per_page=100"]
                if fault == "wrong-context":
                    self.api.responses[status_path][0]["context"] = core.STATUS_CONTEXT
                elif fault == "newer-hold":
                    complete_receipt(self.api, {}, 108)
                    self.api.responses["actions/runs/108/artifacts?per_page=100"]["artifacts"][0][
                        "expired"
                    ] = True
                    self.api.post(
                        f"statuses/{OLD_MERGE}",
                        {
                            "context": scope,
                            "state": "pending",
                            "target_url": f"https://github.com/{REPOSITORY}/actions/runs/108",
                        },
                    )
                elif fault in {"wrong-source", "wrong-kind"}:
                    altered = deepcopy(previous["reports"])
                    if fault == "wrong-source":
                        altered[OLD_MERGE]["source_head_sha"] = "8" * 40
                    else:
                        altered[OLD_MERGE].pop("evidence_kind")
                    complete_receipt(self.api, altered)
                elif fault == "missing":
                    del self.api.responses["actions/runs/100/artifacts?per_page=100"]
                elif fault == "unfinished":
                    self.api.responses["actions/runs/100"].update(
                        status="in_progress", conclusion=None
                    )
                else:
                    listing["total_count"] = 2
                # The current report may get a new URL, but it has not completed yet.
                complete_receipt(self.api, {}, 101)
                self.api.responses["actions/runs/101"].update(status="in_progress", conclusion=None)
                for _ in range(2):
                    self.recover(previous)
                    self.assertEqual(self.effects(), [])
                    self.assertEqual(next(iter(self.reservations.values()))["phase"], "prepared")
                if fault == "newer-hold":
                    self.assertIn("wait timed out", original_waiter(self.api, expected=1))
                    complete_receipt(self.api, self.reports, 101)
                    self.assertIn("wait timed out", original_waiter(self.api, expected=1))

    def test_current_base_churn_requires_a_new_completed_report_without_resetting_budget(
        self,
    ) -> None:
        previous = self.prepared()
        wrong_base = deepcopy(previous["reports"])
        wrong_base[N]["base_sha"] = "1" * 40
        complete_receipt(self.api, wrong_base, recoveries=self.reservations)
        self.recover(previous)
        self.assertEqual(self.effects(), [])
        self.assertEqual(len(self.reservations), 1)
        self.assertEqual(next(iter(self.reservations.values()))["phase"], "prepared")

    def test_transport_timeout_consumes_budget_even_if_attempt_did_not_yet_advance(self) -> None:
        previous = self.prepared()
        self.api.fail_post = True
        self.recover(previous)
        self.assertEqual(next(iter(self.reservations.values()))["phase"], "uncertain")
        self.recover(previous)
        self.assertEqual(len(self.effects()), 1)

    def test_incremented_original_attempt_cannot_receive_another_post(self) -> None:
        previous = self.prepared()
        self.original["run_attempt"] = 2
        with self.assertRaises(ValueError):
            self.recover(previous)
        self.assertEqual(self.effects(), [])
        self.assertEqual(next(iter(self.reservations.values()))["phase"], "suspended")

    def test_fixed_label_is_never_readded_after_bot_removal_or_when_missing(self) -> None:
        subject.label_unused(self.api, 17, NOW, source_head=H, since=self.original["created_at"])
        timeline = self.api.timeline["data"]["repository"]["pullRequest"]["timelineItems"]
        timeline["nodes"] = [
            {
                "__typename": "UnlabeledEvent",
                "label": {"name": "rebase"},
                "createdAt": "2026-11-04T11:00:00Z",
            }
        ]
        with self.assertRaisesRegex(ValueError, "already consumed"):
            subject.label_unused(
                self.api, 17, NOW, source_head=H, since=self.original["created_at"]
            )
        self.api.responses.pop("labels/rebase")
        with self.assertRaisesRegex(ValueError, "provision the fixed"):
            subject.label_unused(
                self.api, 17, NOW, source_head=H, since=self.original["created_at"]
            )

    def live_handoff(self) -> dict[str, Any]:
        pull = {
            "number": 17,
            "state": "open",
            "draft": False,
            "mergeable": True,
            "merge_commit_sha": N,
            "user": {"login": "renovate[bot]", "type": "Bot"},
            "base": {"ref": "main", "repo": {"full_name": REPOSITORY}, "sha": P},
            "head": {"ref": "renovate/dependency", "repo": {"full_name": REPOSITORY}, "sha": H},
        }
        self.api.responses["pulls/17"] = pull
        self.api.responses["git/ref/heads/main"] = {
            "ref": "refs/heads/main",
            "object": {"type": "commit", "sha": B},
        }
        for parent in (B, H):
            self.api.responses[f"compare/{parent}...{N}"] = {
                "status": "ahead",
                "merge_base_commit": {"sha": parent},
            }
        return pull

    def test_handoff_only_applies_one_fixed_label_and_never_claims_ci_success(self) -> None:
        self.live_handoff()
        with patch.object(
            subject, "graph_proof", return_value=(HISTORICAL, "handoff", C, frozenset())
        ):
            previous = self.prepared()
            self.assertEqual(self.effects(), [])
            (reservation,) = self.reservations.values()
            self.assertEqual(reservation["phase"], "prepared")
            reservation["prepared_service_run"] = 101
            self.recover(previous)
            self.assertEqual(self.effects(), [])
            self.assertEqual(reservation["phase"], "prepared")
            reservation["prepared_service_run"] = 100
            self.recover(previous)
            self.assertEqual(reservation["phase"], "attempted")
            self.recover(previous)
        self.assertEqual(self.effects(), [("issues/17/labels", {"labels": ["rebase"]})])
        self.assertNotIn(H, self.reports)
        self.assertFalse(any(data.get("context") == "Required CI" for _, data in self.api.posts))

    def test_historical_first_snapshot_deferral_preserves_existing_preparation(self) -> None:
        state = {"schema_version": 1, "first_seen": {"a" * 64: NOW.isoformat()}}
        status_page = f"commits/{OLD_MERGE}/statuses?per_page=100"
        for kind in ("retained-graph", "handoff"):
            for prepared in (False, True):
                for response in ("clipped", "buffered", "waiting", "failure"):
                    with self.subTest(kind=kind, prepared=prepared, response=response):
                        self.setUp()
                        if kind == "handoff":
                            self.live_handoff()
                        with patch.object(
                            subject, "graph_proof", return_value=(HISTORICAL, kind, C, frozenset())
                        ):
                            previous = self.prepared() if prepared else None
                            saved = deepcopy(self.reservations)
                            self.reports.pop(OLD_MERGE, None)
                            self.api.posts.clear()
                            items = self.api.items
                            expected = (
                                core.ProofDeadline("late buffered snapshot")
                                if response == "buffered"
                                else core.ClippedSocketTimeout("clipped snapshot")
                            )

                            def read(
                                path: str,
                                fault: core.EligibilityError = expected,
                                original: Callable[[str], list[dict[str, Any]]] = items,
                            ) -> list[dict[str, Any]]:
                                if path == status_page:
                                    raise fault
                                return original(path)

                            if response in {"clipped", "buffered"}:
                                with (
                                    patch.object(self.api, "items", side_effect=read) as pages,
                                    self.assertRaisesRegex(
                                        subject.RecoveryProofDeferred, str(expected)
                                    ) as error,
                                ):
                                    self.recover(previous, evaluated_state=state)
                                self.assertEqual(error.exception.dependency_state, state)
                                self.assertEqual(self.reservations, saved)
                                self.assertNotIn(OLD_MERGE, self.reports)
                                self.assertEqual(self.api.posts, [])
                            else:
                                # Isolate negative publication from effect invocation.
                                with (
                                    patch.object(self.api, "items", side_effect=read) as pages,
                                    patch.object(subject, "consume") as consume,
                                ):
                                    self.assertEqual(
                                        self.recover(
                                            previous,
                                            evaluated_state=state,
                                            historical_status=response,
                                        ),
                                        state,
                                    )
                                self.assertEqual(self.reports[OLD_MERGE]["status"], response)
                                self.assertIn(
                                    (
                                        f"statuses/{OLD_MERGE}",
                                        "pending" if response == "waiting" else "failure",
                                    ),
                                    [(path, data.get("state")) for path, data in self.api.posts],
                                )
                                # The hinted label has a separate readiness predicate. The recorded
                                # current pass and real prior proof may reach that predicate.
                                if kind == "retained-graph":
                                    consume.assert_not_called()
                            self.assertEqual(pages.call_args_list.count(call(status_page)), 1)
                            self.assertEqual(self.effects(), [])

    def test_hinted_handoff_refuses_binding_and_transport_before_invocation(self) -> None:
        for fault in ("binding", "transport"):
            with self.subTest(fault=fault):
                self.setUp()
                self.live_handoff()
                with patch.object(
                    subject, "graph_proof", return_value=(HISTORICAL, "handoff", C, frozenset())
                ):
                    previous = self.prepared()
                    (entry,) = self.reservations.values()
                    if fault == "binding":
                        entry["hinted_candidate_sha"] = "7" * 40
                    refusal = (
                        "early proof transport error"
                        if fault == "transport"
                        else "prepared recovery binding changed"
                    )
                    transport = (
                        patch.object(
                            core,
                            "ordinary_receipt_context",
                            side_effect=core.EligibilityError(refusal),
                        )
                        if fault == "transport"
                        else contextlib.nullcontext()
                    )
                    with transport, self.assertRaisesRegex(subject.RecoveryRefused, refusal):
                        self.recover(previous)
                self.assertEqual(entry["phase"], "suspended")
                self.assertEqual(self.effects(), [])

    def test_nonowners_never_prepare_handoff_or_replace_existing_evidence(self) -> None:
        for field, value in (
            ("draft", True),
            ("user", {"login": "renovate[bot]", "type": "User"}),
            ("user", {"login": "another[bot]", "type": "Bot"}),
            ("head", {"sha": H, "ref": "feature", "repo": {"full_name": REPOSITORY}}),
            ("head", {"sha": H, "ref": "renovate/dependency", "repo": {"full_name": "Fork/lens"}}),
        ):
            with self.subTest(field=field, value=value):
                self.setUp()
                pull = self.live_handoff()
                with patch.object(
                    subject, "graph_proof", return_value=(HISTORICAL, "handoff", C, frozenset())
                ):
                    pull[field] = value
                    self.recover()
                    self.assertEqual((self.reservations, self.api.posts), ({}, []))
                    self.assertEqual(self.reports, {N: passing(CANDIDATE)})

                    pull = self.live_handoff()
                    previous = self.prepared()
                    pull[field] = value
                    evidence = deepcopy((self.reservations, self.reports, self.api.posts))
                    self.recover(previous)
                    self.assertEqual((self.reservations, self.reports, self.api.posts), evidence)
                    self.assertFalse(subject.spent_reservation(self.reservations, 50, CANDIDATE))

    def test_handoff_rereads_ownership_after_label_history_before_effect(self) -> None:
        for field, value in (
            ("draft", True),
            ("user", {"login": "Maintainer", "type": "User"}),
            ("head", {"sha": H, "ref": "feature", "repo": {"full_name": REPOSITORY}}),
            ("head", {"sha": H, "ref": "renovate/renamed", "repo": {"full_name": REPOSITORY}}),
            ("head", {"sha": H, "ref": "renovate/dependency", "repo": {"full_name": "Fork/lens"}}),
        ):
            with self.subTest(field=field, value=value):
                self.setUp()
                self.live_handoff()

                def drift(
                    method: str,
                    path: str,
                    data: dict[str, Any] | None = None,
                    *,
                    change: tuple[str, object] = (field, value),
                ) -> object:
                    result = API.request(self.api, method, path, data)
                    key, new_value = change
                    self.api.responses["pulls/17"][key] = new_value
                    return result

                with patch.object(
                    subject, "graph_proof", return_value=(HISTORICAL, "handoff", C, frozenset())
                ):
                    previous = self.prepared()
                    evidence = deepcopy((self.reservations, self.reports))
                    with patch.object(self.api, "request", side_effect=drift) as history:
                        self.recover(previous)
                    history.assert_called_once()
                    self.assertEqual((self.reservations, self.reports), evidence)
                    self.assertEqual(self.effects(), [])
                    self.assertEqual(
                        [path for path, _ in self.api.posts], [f"statuses/{OLD_MERGE}"]
                    )
                    self.assertFalse(subject.spent_reservation(self.reservations, 50, CANDIDATE))

    def test_handoff_draft_drift_during_discovery_or_status_refuses_preparation(self) -> None:
        for during_discovery in (True, False):
            with self.subTest(during_discovery=during_discovery):
                self.setUp()
                self.live_handoff()

                def items(path: str, *, change: bool = during_discovery) -> list[dict[str, Any]]:
                    if change and path == f"commits/{OLD_MERGE}/statuses?per_page=100":
                        self.api.responses["pulls/17"]["draft"] = True
                    return API.items(self.api, path)

                def post(
                    path: str, data: dict[str, Any], *, change: bool = not during_discovery
                ) -> object:
                    created = API.post(self.api, path, data)
                    if change and path == f"statuses/{OLD_MERGE}":
                        self.api.responses["pulls/17"]["draft"] = True
                    return created

                with (
                    patch.object(
                        subject, "graph_proof", return_value=(HISTORICAL, "handoff", C, frozenset())
                    ),
                    patch.object(self.api, "items", side_effect=items),
                    patch.object(self.api, "post", side_effect=post),
                ):
                    self.recover()
                self.assertEqual(self.reservations, {})
                self.assertEqual(self.effects(), [])
                if during_discovery:
                    self.assertEqual(self.api.posts, [])
                    self.assertNotIn(OLD_MERGE, self.reports)
                else:
                    self.assertEqual(
                        [path for path, _ in self.api.posts], [f"statuses/{OLD_MERGE}"]
                    )
                    self.assertIn(OLD_MERGE, self.reports)

    def test_handoff_status_failure_suspends_before_label(self) -> None:
        self.live_handoff()
        with patch.object(
            subject, "graph_proof", return_value=(HISTORICAL, "handoff", C, frozenset())
        ):
            previous = self.prepared()
            prior_report = deepcopy(self.reports[OLD_MERGE])
            self.api.responses[f"commits/{OLD_MERGE}/statuses?per_page=100"] = []
            with (
                patch.object(self.api, "post", side_effect=core.EligibilityError("status refused")),
                self.assertRaisesRegex(subject.RecoveryRefused, "status refused"),
            ):
                self.recover(previous)
            self.recover(previous)
        self.assertEqual(self.effects(), [])
        self.assertEqual(self.reports[OLD_MERGE], prior_report)
        (reservation,) = self.reservations.values()
        self.assertEqual(reservation["phase"], "suspended")

    def test_handoff_suspends_changed_or_unavailable_graph_even_with_owner_exclusion(self) -> None:
        """Only a typed pre-dispatch deadline leaves the preparation available."""
        for fault in (
            "target",
            "merge",
            "target-and-merge",
            "source",
            "transport",
            "timeout",
            "missing-draft",
        ):
            with self.subTest(fault=fault):
                self.setUp()
                self.check_handoff_graph_fault(fault)

    def check_handoff_graph_fault(self, fault: str) -> None:
        pull = self.live_handoff()
        next_base, next_merge, next_head = ("7" * 40, "8" * 40, "9" * 40)
        self.api.responses[f"compare/{next_base}...{N}"] = {
            "status": "diverged",
            "merge_base_commit": {"sha": B},
        }
        for parent in (B, next_base, H, next_head):
            self.api.responses[f"compare/{parent}...{next_merge}"] = {
                "status": "ahead",
                "merge_base_commit": {"sha": parent},
            }
        fail_next_read = False

        def drift(method: str, path: str, data: dict[str, Any] | None = None) -> object:
            nonlocal fail_next_read
            result = API.request(self.api, method, path, data)
            if fault in {"target", "target-and-merge"}:
                self.api.responses["git/ref/heads/main"]["object"]["sha"] = next_base
            if fault in {"merge", "target-and-merge", "source"}:
                pull["merge_commit_sha"] = next_merge
            if fault == "source":
                pull["head"]["sha"] = next_head
            if fault == "missing-draft":
                del pull["draft"]
            elif fault != "merge":
                pull["draft"] = True
            fail_next_read = True
            return result

        def get(path: str) -> dict[str, Any]:
            nonlocal fail_next_read
            if fail_next_read and path == "pulls/17":
                fail_next_read = False
                # A subsequent read could see draft metadata but cannot erase this result.
                if fault == "transport":
                    raise core.ServiceUnavailable("fixture PR unavailable")
                if fault == "timeout":
                    raise core.ProofDeadline("fixture proof deadline exhausted")
            return API.get(self.api, path)

        with patch.object(
            subject, "graph_proof", return_value=(HISTORICAL, "handoff", C, frozenset())
        ):
            previous = self.prepared()
            prepared = deepcopy(self.reservations)
            with (
                patch.object(self.api, "request", side_effect=drift),
                patch.object(self.api, "get", side_effect=get),
            ):
                if fault == "timeout":
                    with self.assertRaisesRegex(
                        subject.RecoveryProofDeferred, "fixture proof deadline exhausted"
                    ):
                        self.recover(previous)
                    self.assertEqual(self.reservations, prepared)
                else:
                    self.recover(previous)
            self.recover(previous)
        self.assertIn(OLD_MERGE, self.reports)
        self.assertEqual(self.effects(), [])
        if fault == "timeout":
            # The next visit still has to reprove ownership and sees the draft.
            self.assertEqual(self.reservations, prepared)
            return
        (reservation,) = self.reservations.values()
        self.assertEqual(reservation["phase"], "suspended")
        expected_reason = {
            "target": "not an ancestor",
            "transport": "fixture PR unavailable",
            "missing-draft": "ownership metadata",
        }.get(fault, "tested graph changed")
        self.assertIn(expected_reason, reservation["reason"])

    def test_live_rebase_requires_target_after_final_owner_response(self) -> None:
        for fault in ("stable", "excluded", "moved", "excluded-moved", "unavailable"):
            with self.subTest(fault=fault):
                self.setUp()
                self.assert_final_rebase_read(fault)

    def assert_final_rebase_read(self, fault: str) -> None:
        self.live_handoff()
        target = "git/ref/heads/main"
        reads = []
        owner_returned = False

        def get(path: str) -> dict[str, Any]:
            nonlocal owner_returned
            reads.append(path)
            if owner_returned and path == target and fault == "unavailable":
                raise core.ServiceUnavailable("fixture final protected target unavailable")
            response = API.get(self.api, path)
            # The live resolver reads the PR twice, then the owner guard reads it again.
            if path == "pulls/17" and reads.count(path) == 3:
                owner_returned = True
                if fault.endswith("moved"):
                    self.api.responses[target]["object"]["sha"] = "9" * 40
                if fault.startswith("excluded"):
                    response["draft"] = True
            return response

        with patch.object(self.api, "get", side_effect=get):
            if fault == "stable":
                subject.require_live_rebase(self.api, CANDIDATE, "main")
            elif fault == "excluded":
                with self.assertRaises(subject.RebaseOwnerRefused):
                    subject.require_live_rebase(self.api, CANDIDATE, "main")
            elif fault == "unavailable":
                with self.assertRaisesRegex(core.ServiceUnavailable, "final protected target"):
                    subject.require_live_rebase(self.api, CANDIDATE, "main")
            else:
                with self.assertRaisesRegex(subject.RecoveryRefused, "protected target changed"):
                    subject.require_live_rebase(self.api, CANDIDATE, "main")
        self.assertEqual(reads[-2:], ["pulls/17", target])
        self.assertEqual(reads.count(target), 3)

    def test_hinted_refuses_target_movement_during_owner_read(self) -> None:
        for blocked_phase in ("status", "preparation", "label"):
            with self.subTest(blocked_phase=blocked_phase):
                self.setUp()
                self.assert_hinted_blocks_ordered_movement(blocked_phase)

    def assert_hinted_blocks_ordered_movement(self, blocked_phase: str) -> None:
        self.live_handoff()
        target = "git/ref/heads/main"
        with patch.object(
            subject, "graph_proof", return_value=(HISTORICAL, "handoff", C, frozenset())
        ):
            previous = self.prepared() if blocked_phase == "label" else None
            checks = 0
            move_after = {"status": 1, "preparation": 2, "label": 3}[blocked_phase]
            owner_read = False
            reproof = subject.require_live_rebase
            verify_owner = subject.require_rebase_owner

            def check(
                api: core.GitHub,
                candidate: core.Candidate,
                branch: str,
                *,
                source_ref: str | None = None,
            ) -> None:
                nonlocal checks
                checks += 1
                reproof(api, candidate, branch, source_ref=source_ref)

            def owner(
                api: core.GitHub,
                candidate: core.Candidate,
                branch: str,
                *,
                source_ref: str | None = None,
                observed_author: tuple[str, str] | None = None,
            ) -> str:
                nonlocal owner_read
                owner_read = checks == move_after
                return verify_owner(
                    api,
                    candidate,
                    branch,
                    source_ref=source_ref,
                    observed_author=observed_author,
                )

            def get(path: str) -> dict[str, Any]:
                response = API.get(self.api, path)
                if owner_read and path == "pulls/17":
                    self.api.responses[target]["object"]["sha"] = "9" * 40
                return response

            with (
                patch.object(subject, "require_live_rebase", side_effect=check),
                patch.object(subject, "require_rebase_owner", side_effect=owner),
                patch.object(self.api, "get", side_effect=get),
            ):
                if blocked_phase == "label":
                    self.recover(previous)
                else:
                    with self.assertRaisesRegex(
                        subject.RecoveryRefused, "protected target changed"
                    ):
                        self.recover(previous)
            self.assertEqual(checks, move_after)
        self.assertEqual(self.effects(), [])
        if blocked_phase == "label":
            (reservation,) = self.reservations.values()
            self.assertEqual(reservation["phase"], "suspended")
            self.assertIn("protected target changed", reservation["reason"])
        else:
            self.assertEqual(self.reservations, {})
        self.assertEqual(OLD_MERGE in self.reports, blocked_phase != "status")
        self.assertEqual(
            len(self.api.posts), {"status": 0, "preparation": 1, "label": 1}[blocked_phase]
        )

    def test_handoff_ambiguous_label_and_reconciliation_failure_keep_one_use_state(self) -> None:
        for error in (
            core.EligibilityError("transport timeout after request acceptance"),
            core.ClippedSocketTimeout("clipped socket after label invocation"),
        ):
            with self.subTest(error=type(error).__name__):
                self.setUp()
                self.live_handoff()
                with patch.object(
                    subject, "graph_proof", return_value=(HISTORICAL, "handoff", C, frozenset())
                ):
                    previous = self.prepared()

                    def post(
                        path: str, data: dict[str, Any], failure: core.EligibilityError = error
                    ) -> object:
                        result = API.post(self.api, path, data)
                        if path == "issues/17/labels":
                            raise failure
                        return result

                    def items(path: str) -> list[dict[str, Any]]:
                        if path == "issues/17/labels?per_page=100" and self.effects():
                            raise core.EligibilityError("label reconciliation unavailable")
                        return API.items(self.api, path)

                    with (
                        patch.object(self.api, "post", side_effect=post),
                        patch.object(self.api, "items", side_effect=items),
                    ):
                        self.recover(previous)
                    self.recover(previous)
                self.assertEqual(self.effects(), [("issues/17/labels", {"labels": ["rebase"]})])
                (reservation,) = self.reservations.values()
                self.assertEqual(reservation["phase"], "uncertain")
                self.assertNotIn("observed_labels", reservation)
                self.assertIn(OLD_MERGE, self.reports)
                self.assertEqual(
                    [path for path, _ in self.api.posts][-2:],
                    [
                        f"statuses/{OLD_MERGE}",
                        "issues/17/labels",
                    ],
                )

    def handoff_callback(self) -> None:
        self.api.responses[""] = {"default_branch": "main"}
        self.api.responses[f"compare/{B}...main"] = {"status": "identical"}
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={H}&per_page=20"] = {
            "workflow_runs": [self.original],
        }
        self.api.responses["actions/runs/100"] = {
            **self.original,
            "id": 100,
            "run_number": 100,
            "event": "workflow_run",
            "path": core.WORKFLOW_PATH,
            "head_branch": "main",
            "head_sha": B,
            "status": "in_progress",
            "conclusion": None,
            "created_at": NOW.isoformat(),
            "referenced_workflows": [{"path": f"{core.SHARED_WORKFLOW_PATH}@{C}", "sha": C}],
        }
        # A real older-base policy transition under the same reader can publish a
        # historical status, so this fixture can detect both unwanted writes.
        manifest = core.file_bytes(self.api, ".github/automation.json", P)
        assert manifest is not None
        self.api.files(
            B,
            {
                ".github/workflows/ci.yml": CALLER,
                ".github/automation.json": manifest,
                "scripts/validation-policy.json": b'{"schema": 1, "changed": true}',
            },
        )

    def test_human_callback_falls_back_to_live_receipt_without_handoff(self) -> None:
        pull = self.live_handoff()
        pull["user"] = {"login": "Maintainer", "type": "User"}
        pull["head"]["ref"] = "update/dependency"
        self.handoff_callback()
        self.assertIsNone(subject.probe_retained(self.api, 17, "main", run=self.original))
        candidate = core.pr_candidate(self.api, 17)
        self.assertEqual(candidate.actor_type, "User")
        self.assertEqual(subject.graph_proof(self.api, self.original, candidate, C)[1], "handoff")

        def evaluate(
            api: core.GitHub, tested: core.Candidate, state: dict[str, Any], now: datetime
        ) -> dict[str, Any]:
            return {**passing(tested), "state": state}

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(core, "evaluate", side_effect=evaluate),
            patch.object(
                subject,
                "service_context",
                return_value=subject.ServiceContext(
                    None,
                    {
                        "protocol": 1,
                        "authority": True,
                        "fence": None,
                        "floor": (NOW - timedelta(days=4)).isoformat(),
                        "service_created_at": NOW.isoformat(),
                    },
                    NOW,
                    100,
                    1,
                    True,
                    False,
                ),
            ),
        ):
            payload = core.service(
                self.api,
                event_name="workflow_run",
                event={"workflow_run": {"id": 50}},
                implementation=C,
                run_id=100,
                output=Path(temporary) / "state.json",
                now=NOW,
            )
        self.assertEqual(payload["recoveries"], {})
        self.assertEqual(payload["infrastructure_errors"], [])
        self.assertEqual(payload["reports"], {N: passing(candidate)})
        self.assertEqual([path for path, _ in self.api.posts], [f"statuses/{N}"])
        self.assertEqual(self.effects(), [])
        complete_receipt(self.api, payload["reports"])
        self.assertEqual(
            core.candidate_receipt(self.api, N, C, "main", NOW, expected_base_sha=B),
            passing(candidate),
        )
        self.assertIsNone(core.candidate_receipt(self.api, N, C, "main", NOW, expected_base_sha=P))

    def test_service_retains_historical_observations_and_unrecorded_refusal(self) -> None:
        self.live_handoff()
        self.handoff_callback()
        original_seen = "1" * 64
        live_seen = "2" * 64
        old_seen = "3" * 64
        prior = install_continuing_checkpoint(self.api)
        prior["dependency_state"]["first_seen"] = {
            original_seen: (NOW - timedelta(hours=3)).isoformat(),
        }
        published_history = False

        def evaluate(
            api: core.GitHub,
            tested: core.Candidate,
            state: dict[str, Any],
            now: datetime,
            *,
            historical: bool = False,
        ) -> dict[str, Any]:
            new_state = deepcopy(state)
            self.assertEqual(historical, tested.head == OLD_MERGE)
            new_state["first_seen"][old_seen if tested.head == OLD_MERGE else live_seen] = (
                now.isoformat()
            )
            return {**passing(tested), "state": new_state}

        def post(path: str, data: dict[str, Any]) -> object:
            nonlocal published_history
            created = API.post(self.api, path, data)
            if path == f"statuses/{OLD_MERGE}":
                published_history = True
            return created

        def get(path: str) -> dict[str, Any]:
            if published_history and path == "pulls/17":
                raise core.ServiceUnavailable("final live PR proof unavailable")
            return API.get(self.api, path)

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(core, "evaluate", side_effect=evaluate),
            patch.object(core, "previous_state", return_value=prior),
            patch.object(
                subject,
                "service_context",
                return_value=subject.ServiceContext(
                    prior, prior["recovery_frontier"], NOW, 100, 1, True, False
                ),
            ),
            patch.object(self.api, "post", side_effect=post),
            patch.object(self.api, "get", side_effect=get),
        ):
            output = Path(temporary) / "state.json"
            payload = core.service(
                self.api,
                event_name="workflow_run",
                event={"workflow_run": {"id": 50}},
                implementation=C,
                run_id=100,
                output=output,
                now=NOW,
            )
            self.assertEqual(json.loads(output.read_text()), payload)
        self.assertEqual(set(payload["reports"]), {N, OLD_MERGE})
        self.assertEqual(
            set(payload["dependency_state"]["first_seen"]),
            {
                original_seen,
                live_seen,
                old_seen,
            },
        )
        self.assertEqual(set(prior["dependency_state"]["first_seen"]), {original_seen})
        self.assertEqual(payload["recoveries"], {})
        self.assertEqual(
            payload["infrastructure_errors"],
            [
                "PR 17: older-base recovery refused: final live PR proof unavailable",
            ],
        )
        self.assertEqual(
            [path for path, _ in self.api.posts], [f"statuses/{N}", f"statuses/{OLD_MERGE}"]
        )
        self.assertEqual(self.effects(), [])

    def test_fixed_reader_closure_includes_recovery_and_refuses_missing_or_changed_code(
        self,
    ) -> None:
        canonical = API()
        root = Path(subject.__file__).resolve().parents[3]
        files = {path: (root / path).read_bytes() for path in subject.READER_CLOSURE}
        self.assertIn("automation/src/boxferry_ci/recovery.py", files)
        canonical.files(C, files)
        with patch.object(core, "GitHub", return_value=canonical):
            subject.reader_closure(self.api, C)
            files["automation/src/boxferry_ci/eligibility.py"] = b"ADMISSION_READER_CONTRACT = 1\n"
            canonical.files(C, files)
            with self.assertRaises(ValueError):
                subject.reader_closure(self.api, C)

    def test_snapshot_reader_closure_refuses_untrusted_source(self) -> None:
        root = Path(subject.__file__).resolve().parents[3]
        files = {path: (root / path).read_bytes() for path in subject.READER_CLOSURE}
        owned = "automation/src/boxferry_ci/dependency_snapshots.py"
        self.assertIn(owned, files)
        for variant in ("missing", "tampered", "symlink", "wrong-source"):
            canonical = API()
            snapshot = dict(files)
            if variant == "missing":
                snapshot.pop(owned)
            if variant == "tampered":
                snapshot[owned] += b"\n# different reader\n"
            canonical.files(C, snapshot)
            if variant == "symlink":
                tree = canonical.responses[f"git/trees/{C}?recursive=1"]["tree"]
                next(entry for entry in tree if entry["path"] == owned)["mode"] = "120000"
            if variant == "wrong-source":
                value = canonical.responses.pop(f"contents/{owned}?ref={C}")
                canonical.responses[f"contents/{owned}?ref={B}"] = value
            with (
                self.subTest(variant=variant),
                patch.object(core, "GitHub", return_value=canonical),
            ):
                with self.assertRaises(ValueError):
                    subject.reader_closure(self.api, C)

    def test_pure_module_reader_closure_refuses_untrusted_source(self) -> None:
        root = Path(subject.__file__).resolve().parents[3]
        files = {path: (root / path).read_bytes() for path in subject.READER_CLOSURE}
        for module in ("caller_transition", "git_source", "eligibility_state", "private_api_delta"):
            owned = f"automation/src/boxferry_ci/{module}.py"
            self.assertIn(owned, files)
            canonical = API()
            canonical.files(C, files)
            with patch.object(core, "GitHub", return_value=canonical):
                subject.reader_closure(self.api, C)
            for variant in ("missing", "tampered", "symlink", "wrong-source"):
                canonical = API()
                snapshot = dict(files)
                if variant == "missing":
                    snapshot.pop(owned)
                if variant == "tampered":
                    snapshot[owned] += b"\n# different reader\n"
                canonical.files(C, snapshot)
                if variant == "symlink":
                    tree = canonical.responses[f"git/trees/{C}?recursive=1"]["tree"]
                    next(entry for entry in tree if entry["path"] == owned)["mode"] = "120000"
                if variant == "wrong-source":
                    value = canonical.responses.pop(f"contents/{owned}?ref={C}")
                    canonical.responses[f"contents/{owned}?ref={B}"] = value
                with (
                    self.subTest(module=module, variant=variant),
                    patch.object(core, "GitHub", return_value=canonical),
                ):
                    with self.assertRaises(ValueError):
                        subject.reader_closure(self.api, C)

    def test_reader_closure_authenticates_lazy_and_transitive_local_imports(self) -> None:
        from boxferry_ci.fresh_binding import EXTRA_CLOSURE

        root = Path(subject.__file__).resolve().parents[3]
        closure = set(subject.READER_CLOSURE)
        scoped = set(subject.SCOPED_READER_CLOSURE)
        self.assertEqual((len(closure), len(scoped)), (28, 11))
        self.assertTrue(closure.isdisjoint(scoped))
        self.assertTrue(
            {
                "automation/src/boxferry_ci/dependencies.py",
                "automation/src/boxferry_ci/dependency_snapshots.py",
                "automation/src/boxferry_ci/git_source.py",
                "automation/src/boxferry_ci/operational.py",
                "automation/src/boxferry_ci/cargo_tools.py",
            }
            <= closure
        )
        prefix = "automation/src/boxferry_ci/"
        fresh_binding = prefix + "fresh_binding.py"
        fresh_retry = prefix + "fresh_retry.py"
        self.assertIn(fresh_binding, closure)
        self.assertIn(fresh_retry, EXTRA_CLOSURE)
        self.assertNotIn(fresh_retry, closure)
        wait_test = ast.parse('options.command == "wait"', mode="eval").body
        hold_import = ast.parse("from .fresh_retry import hold_marker").body[0]
        native = {
            prefix + "retry_native_retained.py",
            prefix + "retry_prefix.py",
            prefix + "retry_prepare.py",
        }
        self.assertEqual(
            set(subject._RETRY_PREFIX_READER_CLOSURE),
            native - {prefix + "retry_native_retained.py"},
        )
        self.assertTrue(native.isdisjoint(closure | scoped))
        retained_adapter = prefix + "retry_native_retained.py"
        retained_policy = prefix + "retry_native_retained_policy.py"
        shared_policy = prefix + "retry_native_policy.py"
        lineage_reader = prefix + "retry_native_lineage.py"
        policy = {retained_policy, shared_policy, lineage_reader}
        policy_subject = prefix + "retry_subject.py"
        self.assertIn(policy_subject, scoped)
        self.assertTrue(policy.isdisjoint(closure | scoped | native))
        ordinary_adapter = prefix + "retry_native_ordinary.py"
        native_service = prefix + "retry_native_service.py"
        self.assertTrue(
            {ordinary_adapter, native_service}.isdisjoint(closure | scoped | native | policy)
        )
        # Walk imports inside function bodies too: dependency and Cargo-tool
        # parsing is lazy, but its imported reader bytes still require custody.
        for path in sorted(closure | scoped | native | policy | {ordinary_adapter, native_service}):
            if not path.endswith(".py"):
                continue
            tree = ast.parse((root / path).read_text())
            separate_import = None
            scoped_imports: list[ast.stmt] = []
            native_imports: set[ast.stmt] = set()
            retained_policy_imports: set[ast.stmt] = set()
            listener_import = None
            if path == shared_policy:
                # The registered native loader already authenticates the P closure.
                # Shared history reaches its parser only while proving the approved epoch.
                epoch_gate = next(
                    node
                    for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "require_epoch"
                )
                epoch_import = ast.parse("from . import fresh_binding, retry_prepare").body[0]
                self.assertEqual(ast.dump(epoch_gate.body[1]), ast.dump(epoch_import))
                native_imports.add(epoch_gate.body[1])
                guarded = next(
                    node
                    for node in tree.body
                    if isinstance(node, ast.If)
                    and isinstance(node.test, ast.Name)
                    and node.test.id == "TYPE_CHECKING"
                )
                epoch_type = ast.dump(ast.parse("from .retry_prefix import Epoch").body[0])
                epochs = [node for node in guarded.body if ast.dump(node) == epoch_type]
                self.assertEqual(len(epochs), 1)
                native_imports.add(epochs[0])
            if path == retained_adapter:
                loader = next(
                    node
                    for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "_load_retained_policy"
                )
                roles = next(
                    node
                    for node in tree.body
                    if isinstance(node, ast.Assign)
                    and any(
                        isinstance(target, ast.Name) and target.id == "_POLICY_MODULES"
                        for target in node.targets
                    )
                )
                self.assertEqual(ast.literal_eval(roles.value), (retained_policy, shared_policy))
                lineage_path = next(
                    node
                    for node in tree.body
                    if isinstance(node, ast.Assign)
                    and any(
                        isinstance(target, ast.Name) and target.id == "_LINEAGE_MODULE"
                        for target in node.targets
                    )
                )
                self.assertEqual(ast.literal_eval(lineage_path.value), lineage_reader)
                path_gate = next(
                    node
                    for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "_policy_paths"
                )
                gate = ast.parse("""
source = Path(__file__).resolve().parents[3] / _LINEAGE_MODULE
registered = tree is not None and _LINEAGE_MODULE in tree
if registered or source.exists() or source.is_symlink():
    return (*_POLICY_MODULES, _LINEAGE_MODULE)
return _POLICY_MODULES
""").body
                self.assertEqual(list(map(ast.dump, path_gate.body)), list(map(ast.dump, gate)))
                expected = ast.parse("""
if type(source_proof) is not recovery.NativeSourceProof or caller is None:
    raise recovery.RecoveryRefused("native retained startup policy source was not proved")
tree, _ = source_proof.inventory(api, implementation, caller)
paths = (*_policy_paths(tree), *recovery._RETRY_PREFIX_READER_CLOSURE)
if not source_proof.covers(api, implementation, caller, paths):
    raise recovery.RecoveryRefused("native retained startup policy source was not proved")
api.check_deadline()
from .retry_native_retained_policy import acquire
return acquire
""").body
                self.assertEqual(list(map(ast.dump, loader.body)), list(map(ast.dump, expected)))
                retained_policy_imports.add(loader.body[-2])
                prepared_visit = next(
                    node
                    for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "prepared_retained_visit"
                )
                reprove = next(
                    node
                    for node in prepared_visit.body
                    if isinstance(node, ast.FunctionDef) and node.name == "reprove"
                )
                guarded_final = reprove.body[-1]
                self.assertIsInstance(guarded_final, ast.With)
                assert isinstance(guarded_final, ast.With)
                final_checks = ast.parse("""
evidence._inputs.require_current(api, context, deadline)
reader_tree = final_source.prove(api, implementation, caller)
from .retry_native_retained_policy import acquire as fresh_acquire
""").body
                self.assertEqual(
                    list(map(ast.dump, guarded_final.body[:3])), list(map(ast.dump, final_checks))
                )
                retained_policy_imports.add(guarded_final.body[2])
            if path == prefix + "eligibility.py":
                service = next(
                    node
                    for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "service"
                )
                condition = ast.parse("scoped_retry is not None", mode="eval").body
                gates = [
                    node
                    for node in service.body
                    if isinstance(node, ast.If) and ast.dump(node.test) == ast.dump(condition)
                ]
                self.assertEqual(len(gates), 1)
                self.assertEqual(
                    [ast.dump(stmt) for stmt in gates[0].body[:5]],
                    [
                        ast.dump(stmt)
                        for stmt in ast.parse(
                            "from .recovery import scoped_reader_closure\n"
                            "from .retry_selection import ProducerPolicy, source_policy\n"
                            "if source_policy(api.repository) "
                            "is not ProducerPolicy.SINGLE_ORIGINAL:\n"
                            '    raise EligibilityError("scoped selection requires '
                            'the protected source policy")\n'
                            "scoped_reader_closure(api, implementation)\n"
                            "from .scoped_retry import ScopedRetry\n"
                        ).body
                    ],
                )
                guarded = next(
                    node
                    for node in tree.body
                    if isinstance(node, ast.If)
                    and isinstance(node.test, ast.Name)
                    and node.test.id == "TYPE_CHECKING"
                )
                type_only = ast.parse(
                    "from .scoped_retry import ScopedRetry\nfrom .retained_quote import ColdProof"
                ).body
                type_only_nodes = {ast.dump(stmt) for stmt in type_only}
                scoped_imports = [
                    stmt for stmt in guarded.body if ast.dump(stmt) in type_only_nodes
                ]
                self.assertEqual({ast.dump(stmt) for stmt in scoped_imports}, type_only_nodes)
                self.assertEqual(len(scoped_imports), 2)
                scoped_imports.append(gates[0].body[4])
            if path == prefix + "recovery.py":
                initial = next(
                    node
                    for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "native_retained_initial"
                )
                gate = next(node for node in initial.body if isinstance(node, ast.With))
                expected = ast.parse("""
if source_proof is None:
    startup_tree = scoped_reader_closure(api, implementation)
    retry_prefix_reader_closure(api, implementation, caller, retained=True)
else:
    paths = (
        *SCOPED_READER_CLOSURE,
        *_RETRY_PREFIX_READER_CLOSURE,
        "automation/src/boxferry_ci/retry_native_retained.py",
    )
    if type(source_proof) is not NativeSourceProof or not source_proof.covers(
        api, implementation, caller, paths
    ):
        raise RecoveryRefused("native retained startup source was not proved")
    startup_tree = source_proof.reader_tree(api, implementation, caller)
    _require_native_source_main(api, caller)

from . import retry_native_retained, retry_prefix, retry_prepare
""").body
                self.assertEqual(
                    list(map(ast.dump, gate.body[:2])),
                    list(map(ast.dump, expected)),
                )
                native_imports.add(gate.body[1])
                loader = next(
                    node
                    for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "native_listener"
                )
                listener_import = loader.body[-2]
                self.assertEqual(
                    ast.dump(listener_import),
                    ast.dump(ast.parse("from . import retry_native_service").body[0]),
                )
                loader_proof = ast.parse("""
with (
    core._ordinary_immutable_scope(api, False),
    core._retained_immutable_scope(api, False),
    scoped_proof_window(api, api.deadline),
):
    observed_tree = core.immutable_tree(api, implementation)
    tree = _inventory_from_tree(observed_tree, modes)
    entries = {}
    for path in paths:
        local = root / path
        if modes.get(path) != "100644" or local.is_symlink() or not local.is_file():
            raise RecoveryRefused("native startup reader lacks a regular tracked source file")
        entries[path] = modes[path], tree[path]
    bodies = core._read_native_immutable_blobs(
        api, implementation, entries, deadline=api.deadline
    )
    for path, body in bodies.items():
        local = root / path
        if local.stat().st_size != len(body) or local.read_bytes() != body:
            raise RecoveryRefused("native startup reader differs from the trusted reader")
    _require_native_source_main(api, caller)
""").body[0]
                self.assertEqual(ast.dump(loader.body[-3]), ast.dump(loader_proof))
                expected_paths = ast.parse(
                    "paths = (*SCOPED_READER_CLOSURE, *_RETRY_PREFIX_READER_CLOSURE, "
                    "*shared, *route)"
                ).body[0]
                self.assertIn(ast.dump(expected_paths), map(ast.dump, loader.body[:-3]))
                verifier = next(
                    node
                    for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "_verify_native_sources"
                )
                verified = ast.unparse(verifier)
                self.assertIn("required_file(api, path, implementation, tree)", verified)
                self.assertIn("local.read_bytes() != remote", verified)
                self.assertIn("_require_native_source_main(api, caller)", verified)
                registrations = {
                    literal.value
                    for node in loader.body[:-3]
                    for literal in ast.walk(node)
                    if isinstance(literal, ast.Constant)
                    and isinstance(literal.value, str)
                    and literal.value.startswith(prefix)
                }
                lineage_path = next(
                    node
                    for node in tree.body
                    if isinstance(node, ast.Assign)
                    and any(
                        isinstance(target, ast.Name) and target.id == "_NATIVE_LINEAGE_SOURCE"
                        for target in node.targets
                    )
                )
                self.assertEqual(ast.literal_eval(lineage_path.value), lineage_reader)
                self.assertEqual(
                    registrations,
                    (policy - {lineage_reader})
                    | {native_service, retained_adapter, ordinary_adapter},
                )
                self.assertIn("_NATIVE_LINEAGE_SOURCE", ast.unparse(loader))
                final = next(
                    node
                    for node in tree.body
                    if isinstance(node, ast.FunctionDef)
                    and node.name == "native_final_reader_closure"
                )
                expected_verification = ast.parse(
                    "if source_proof is None:\n"
                    "    _verify_native_sources(api, implementation, caller, paths)\n"
                    "else:\n"
                    "    _verify_native_sources(api, implementation, caller, paths,"
                    " source_proof=source_proof)"
                ).body[0]
                expected_final_paths = ast.parse(
                    "paths = (*_RETRY_PREFIX_READER_CLOSURE, _NATIVE_LINEAGE_SOURCE)"
                ).body[0]
                self.assertEqual(ast.dump(final.body[-2]), ast.dump(expected_final_paths))
                self.assertEqual(ast.dump(final.body[-1]), ast.dump(expected_verification))
                source_gate = next(
                    node
                    for node in tree.body
                    if isinstance(node, ast.FunctionDef)
                    and node.name == "retry_prefix_reader_closure"
                )
                extra_paths = ast.parse(
                    "if retained:\n"
                    '    paths += ("automation/src/boxferry_ci/retry_native_retained.py",)'
                ).body[0]
                self.assertEqual(
                    sum(ast.dump(node) == ast.dump(extra_paths) for node in source_gate.body), 1
                )
                self.assertEqual(ast.dump(source_gate.body[-1]), ast.dump(expected_verification))
                self.assertIn("source_proof.covers(api, implementation, caller, paths)", verified)
                self.assertIn("source_proof.inventory(api, implementation, caller)", verified)
                self.assertIn("core._git_blob_id(local.read_bytes()) != tree[path]", verified)
                guarded = next(
                    node
                    for node in tree.body
                    if isinstance(node, ast.If)
                    and isinstance(node.test, ast.Name)
                    and node.test.id == "TYPE_CHECKING"
                )
                annotations = {
                    ast.dump(node)
                    for node in ast.parse(
                        "from .retry_native_retained import Acquire, Evidence\n"
                        "from .retry_prefix import Epoch"
                    ).body
                }
                type_imports = {node for node in guarded.body if ast.dump(node) in annotations}
                self.assertEqual({ast.dump(node) for node in type_imports}, annotations)
                native_imports.update(type_imports)
            if path == fresh_binding:
                # The fresh wait entry point alone uses this separately authenticated helper.
                mains = [
                    node
                    for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "main"
                ]
                self.assertEqual(len(mains), 1)
                waits = [
                    stmt
                    for node in mains[0].body
                    if isinstance(node, ast.Try)
                    for stmt in node.body
                    if isinstance(stmt, ast.If) and ast.dump(stmt.test) == ast.dump(wait_test)
                ]
                self.assertEqual(len(waits), 1)
                separate_import = waits[0].body[0]
                self.assertEqual(ast.dump(separate_import), ast.dump(hold_import))
            for node in ast.walk(tree):
                if node is separate_import:
                    continue
                names: list[str] = []
                if isinstance(node, ast.ImportFrom):
                    if node.module == "boxferry_ci":
                        names = [a.name for a in node.names]
                    elif node.level == 1:
                        names = [node.module] if node.module else [a.name for a in node.names]
                    elif node.module and node.module.startswith("boxferry_ci."):
                        names = [node.module.removeprefix("boxferry_ci.")]
                elif isinstance(node, ast.Import):
                    names = [
                        a.name.removeprefix("boxferry_ci.")
                        for a in node.names
                        if a.name.startswith("boxferry_ci.")
                    ]
                for name in names:
                    with self.subTest(reader=path, imported=name):
                        allowed = closure | scoped if path in scoped else closure
                        if node in scoped_imports:
                            allowed = scoped
                        if node in native_imports:
                            allowed = native
                        if path in native:
                            allowed = closure | scoped | native
                        if node is listener_import:
                            allowed = {native_service}
                        elif node in retained_policy_imports:
                            allowed = {retained_policy}
                        elif path == native_service:
                            allowed = (
                                closure
                                | scoped
                                | {ordinary_adapter, retained_adapter, shared_policy, *native}
                            )
                        elif path == retained_policy:
                            allowed = closure | {retained_adapter, shared_policy, policy_subject}
                        elif path == shared_policy:
                            allowed = closure | {policy_subject, lineage_reader}
                            if node in native_imports:
                                allowed |= set(subject._RETRY_PREFIX_READER_CLOSURE)
                        elif path == lineage_reader:
                            allowed = closure | {policy_subject}
                        elif path == ordinary_adapter:
                            allowed = closure | {
                                prefix + name + ".py"
                                for name in (
                                    "scoped_retry",
                                    "retry_accounting",
                                    "retry_native_policy",
                                    "retry_routes",
                                    "retry_subject",
                                    "retry_prefix",
                                )
                            }
                        self.assertIn(prefix + name.replace(".", "/") + ".py", allowed)

    def test_source_aware_inventory_lazy_import_has_authenticated_module_custody(self) -> None:
        root = Path(subject.__file__).resolve().parents[3]
        tree = ast.parse((root / "automation/src/boxferry_ci/tooling.py").read_text())
        lazy = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module == "git_source"
        ]
        self.assertEqual(len(lazy), 1)
        self.assertIn("automation/src/boxferry_ci/git_source.py", subject.READER_CLOSURE)
        # The standalone reader loads its exact sibling by path, independently
        # of module search paths and preloaded module-name authority.
        standalone = [
            node.args[0].value
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "spec_from_file_location"
            and len(node.args) == 2
            and isinstance(node.args[0], ast.Constant)
        ]
        self.assertEqual(standalone, ["_boxferry_tooling_git_source"])
        self.assertFalse(
            any(
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in {"import_module", "find_spec"}
                for node in ast.walk(tree)
            )
        )

    def test_all_seven_production_caller_shapes_and_changed_aggregate_refuse(self) -> None:
        path = Path(__file__).parent / "fixtures/recovery-callers.json"
        fixture = json.loads(path.read_text())
        self.assertEqual(len(fixture["repositories"]), 7)
        for repository, item in fixture["repositories"].items():
            caller = item["caller"].encode()
            with self.subTest(repository=repository):
                subject.reader_shape(caller, C)
                for changed in (
                    caller.replace(b"--tested-sha", b"--unbound-sha"),
                    caller.replace(b"    name: Required CI", b"    name: Unrequired CI"),
                    caller + b"  duplicate:\n    name: Required CI\n",
                    caller.replace(
                        b"      candidate_sha: ${{ github.sha }}",
                        b"      candidate_sha: ${{ github.event.pull_request.head.sha }}",
                    ),
                ):
                    with self.assertRaises(ValueError):
                        subject.reader_shape(changed, C)

    def test_forged_historical_hint_cannot_green_actual_x_or_source_h(self) -> None:
        actual_x = "9" * 40
        previous = self.prepared()
        self.recover(previous)
        self.assertNotIn(actual_x, self.reports)
        self.assertNotIn(H, self.reports)
        self.api.responses[f"commits/{actual_x}/statuses?per_page=100"] = []
        self.assertIsNone(
            core.candidate_receipt(
                self.api,
                actual_x,
                C,
                "main",
                NOW,
                expected_base_sha=P,
            )
        )
        self.assertTrue(
            all(path not in {f"statuses/{actual_x}", f"statuses/{H}"} for path, _ in self.api.posts)
        )

    def test_all_consumer_tokens_read_only_fixed_canonical_boxferry_closure(self) -> None:
        original = core.GitHub
        root = Path(subject.__file__).resolve().parents[3]
        contents = API()
        contents.files(C, {path: (root / path).read_bytes() for path in subject.READER_CLOSURE})
        reads: list[str] = []

        class Canonical(original):
            def request(self, method: str, path: str, data: dict[str, Any] | None = None) -> object:
                if method != "GET" or data is not None:
                    raise AssertionError("canonical source request must be read-only")
                prefix = "/repos/Strukturpiloten/boxferry/"
                if not path.startswith(prefix):
                    raise AssertionError("canonical source origin/repository changed")
                reads.append(path)
                return contents.get(path.removeprefix(prefix))

        for repository in sorted(core.REPOSITORIES):
            consumer = API()
            consumer.repository = repository
            consumer.token = "scoped-" + repository.rsplit("/", 1)[1]
            with (
                self.subTest(repository=repository),
                patch.object(
                    core,
                    "GitHub",
                    side_effect=Canonical,
                ) as factory,
            ):
                subject.reader_closure(consumer, C)
                factory.assert_called_once_with("Strukturpiloten/boxferry", consumer.token)
        self.assertEqual(len(reads), 7 * (len(subject.READER_CLOSURE) + 1))

    def test_source_archive_retains_new_recovery_module_without_additional_roots(self) -> None:
        source = Path(subject.__file__)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive_path = root / "source.tar"
            path = "automation/src/boxferry_ci/recovery.py"
            with tarfile.open(archive_path, "w") as output:
                info = tarfile.TarInfo(path)
                info.size = source.stat().st_size
                output.addfile(info, io.BytesIO(source.read_bytes()))
            destination = root / "prepared"
            bootstrap.extract_archive(archive_path, destination)
            self.assertEqual((destination / path).read_bytes(), source.read_bytes())

    def test_no_record_service_keeps_current_receipt_without_recovery_effect(
        self,
    ) -> None:
        self.api.responses[""] = {"default_branch": "main"}
        self.api.responses[f"compare/{B}...main"] = {"status": "ahead"}
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={H}&per_page=20"] = {
            "workflow_runs": [self.original],
        }
        evaluated: list[str] = []

        def evaluate(
            api: core.GitHub, candidate: core.Candidate, state: dict[str, Any], now: datetime
        ) -> dict[str, Any]:
            evaluated.append(candidate.head)
            return {**passing(candidate), "state": state}

        previous = install_continuing_checkpoint(self.api)
        with tempfile.TemporaryDirectory() as temporary:
            for identifier in (100, 101, 102):
                self.api.responses[f"actions/runs/{identifier}"] = {
                    "id": identifier,
                    "run_attempt": 1,
                    "created_at": "2026-11-04T11:00:00Z",
                    "event": "workflow_run",
                    "path": core.WORKFLOW_PATH,
                    "head_branch": "main",
                    "head_sha": B,
                    "status": "in_progress",
                    "conclusion": None,
                    "repository": {"full_name": REPOSITORY},
                    "referenced_workflows": [
                        {"path": f"{core.SHARED_WORKFLOW_PATH}@{C}", "sha": C}
                    ],
                }
                self.api.history = {
                    "total_count": 2,
                    "workflow_runs": [{"id": previous["run_id"]}, {"id": identifier}],
                }
                output = Path(temporary) / f"state-{identifier}.json"
                with (
                    patch.object(core, "previous_state", return_value=previous),
                    patch.object(core, "pr_candidate", return_value=CANDIDATE),
                    patch.object(core, "still_current", return_value=True),
                    patch.object(core, "evaluate", side_effect=evaluate),
                    patch.object(subject, "reader_closure"),
                ):
                    payload = core.service(
                        self.api,
                        event_name="workflow_run",
                        event={"workflow_run": {"id": 50}},
                        implementation=C,
                        run_id=identifier,
                        output=output,
                        now=NOW,
                    )
                self.assertEqual(json.loads(output.read_text()), payload)
                self.assertEqual(
                    payload["infrastructure_errors"],
                    ["Prior dependency observations remain incomplete within the history window"],
                )
                self.assertIn("observation_metadata_since", payload["recovery_frontier"])
                self.assertEqual(set(payload["reports"]), {N})
                self.assertEqual(evaluated, [N] * (identifier - 99))
                self.assertTrue(payload["recovery_frontier"]["observation_only"])
                self.assertEqual(payload["recoveries"], {})
                self.assertEqual(self.effects(), [])
                # The executing actor becomes a completed checkpoint only after return.
                self.api.responses[f"actions/runs/{identifier}"].update(
                    status="completed", conclusion="success", updated_at=NOW.isoformat()
                )
                artifact_id = identifier + 1000
                self.api.archives[artifact_id] = archive(payload, core.STATE_FILE)
                self.api.responses[f"actions/runs/{identifier}/artifacts?per_page=100"] = {
                    "total_count": 1,
                    "artifacts": [
                        {
                            "id": artifact_id,
                            "name": core.ARTIFACT_NAME,
                            "size_in_bytes": len(self.api.archives[artifact_id]),
                            "expired": False,
                            "digest": "sha256:"
                            + hashlib.sha256(self.api.archives[artifact_id]).hexdigest(),
                        }
                    ],
                }
                previous = payload
            self.assertEqual(previous["recoveries"], {})
        self.assertTrue(
            all(
                path != f"statuses/{H}" and data.get("context") != "Required CI"
                for path, data in self.api.posts
            )
        )

    def test_filtered_label_history_ignores_force_push_noise_but_refuses_missing_pages(
        self,
    ) -> None:
        timeline = self.api.timeline["data"]["repository"]["pullRequest"]["timelineItems"]
        # Observed GitHub behavior: totalCount describes unrelated timeline noise.
        timeline["totalCount"] = 10000
        subject.label_unused(self.api, 17, NOW, source_head=H, since=self.original["created_at"])
        timeline["nodes"] = [
            {
                "__typename": "LabeledEvent",
                "label": {"name": "dependencies"},
                "createdAt": "2026-11-04T11:00:00Z",
            }
        ]
        subject.label_unused(self.api, 17, NOW, source_head=H, since=self.original["created_at"])
        for field in ("hasPreviousPage", "hasNextPage"):
            timeline["pageInfo"][field] = True
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "incomplete"):
                subject.label_unused(
                    self.api, 17, NOW, source_head=H, since=self.original["created_at"]
                )
            timeline["pageInfo"][field] = False
        timeline["nodes"][0]["__typename"] = "HeadRefForcePushedEvent"
        with self.assertRaisesRegex(ValueError, "unsupported"):
            subject.label_unused(
                self.api, 17, NOW, source_head=H, since=self.original["created_at"]
            )

    def test_prior_equal_base_retry_consumes_original_run_budget_across_base_churn(self) -> None:
        previous = self.prepared()
        previous["reruns"] = {"8" * 40: 50}
        self.recover(previous)
        self.assertEqual(self.effects(), [])
        self.assertEqual(self.original["run_attempt"], 1)

    def test_oversized_ambiguous_and_capability_claiming_hints_cannot_supply_authority(
        self,
    ) -> None:
        listing = self.api.responses["actions/runs/50/artifacts?per_page=100"]
        original = deepcopy(listing)
        listing["artifacts"][0]["size_in_bytes"] = subject.HINT_LIMIT + 1
        with self.assertRaises(ValueError):
            subject.candidate_hint(self.api, self.original, CANDIDATE)
        listing.clear()
        listing.update(deepcopy(original))
        listing["artifacts"].append(deepcopy(listing["artifacts"][0]))
        listing["total_count"] = 2
        with self.assertRaises(ValueError):
            subject.candidate_hint(self.api, self.original, CANDIDATE)
        listing.clear()
        listing.update(original)
        self.api.archives[1] = archive({**self.hint, "reader_contract": 2})
        with self.assertRaises(ValueError):
            subject.candidate_hint(self.api, self.original, CANDIDATE)

    def test_earlier_created_service_cannot_prepare_a_future_original_run(self) -> None:
        self.original["created_at"] = (NOW + timedelta(hours=1)).isoformat()
        with self.assertRaisesRegex(ValueError, "future original CI"):
            self.recover()
        self.assertEqual(self.effects(), [])
        self.assertEqual(self.reservations, {})

    def test_real_authority_transition_uses_fixed_label_without_old_a_receipt(self) -> None:
        self.live_handoff()
        old_authority = "7" * 40
        self.original["referenced_workflows"] = [
            {
                "path": f"{subject.READER_PATH}@{old_authority}",
                "sha": old_authority,
            }
        ]
        manifest = json.dumps(
            {
                "schema": 1,
                "interface": 1,
                "repository": "Strukturpiloten/boxferry",
                "revision": old_authority,
                "policy": "scripts/validation-policy.json",
            }
        ).encode()
        old_files = {
            ".github/workflows/ci.yml": CALLER.replace(C.encode(), old_authority.encode()),
            ".github/automation.json": manifest,
            "scripts/validation-policy.json": b'{"schema": 1}',
        }
        for sha in (P, H, OLD_MERGE):
            self.api.files(sha, old_files)
        historical, kind, reader, excluded = subject.graph_proof(
            self.api, self.original, CANDIDATE, C
        )
        self.assertEqual(
            (historical, kind, reader, excluded),
            (HISTORICAL, "handoff", old_authority, frozenset()),
        )
        previous = self.prepared()
        self.recover(previous)
        self.assertEqual(self.effects(), [("issues/17/labels", {"labels": ["rebase"]})])
        self.assertFalse(any(path == f"statuses/{OLD_MERGE}" for path, _ in self.api.posts))
        self.assertTrue(
            all(
                path != f"statuses/{H}" and data.get("context") != "Required CI"
                for path, data in self.api.posts
            )
        )

    def test_hinted_recovery_rejects_unproved_skipped_job_without_old_report(self) -> None:
        self.jobs[2]["conclusion"] = "skipped"
        with self.assertRaisesRegex(ValueError, "unsupported job outcomes"):
            self.recover()
        self.assertEqual(set(self.reports), {N})
        self.assertEqual(self.effects(), [])
        self.assertEqual(self.reservations, {})


class CheckpointAPI(API):
    def __init__(self) -> None:
        super().__init__()
        self.runs: dict[int, dict[str, Any]] = {}
        self.queries: list[str] = []
        self.floor = datetime(2026, 11, 1, tzinfo=UTC)
        self.canonical_sha = C
        self.extra_total = 0

    def request(self, method: str, path: str, data: dict[str, Any] | None = None) -> object:
        if method == "GET" and path == f"/repos/Strukturpiloten/boxferry/git/commits/{C}":
            return {"sha": self.canonical_sha, "committer": {"date": self.floor.isoformat()}}
        return super().request(method, path, data)

    def get(self, suffix: str) -> dict[str, Any]:
        if suffix.startswith(
            "actions/workflows/dependency-eligibility.yml/runs?per_page=100&created="
        ):
            from urllib.parse import parse_qs

            self.queries.append(suffix)
            lower = core.utc(parse_qs(suffix.split("?", 1)[1])["created"][0][2:])
            matching = [run for run in self.runs.values() if core.utc(run["created_at"]) >= lower]
            # Deliberately unordered: correctness must not depend on API sorting.
            matching = sorted(matching, key=lambda run: run["id"] % 7)
            return {
                "total_count": len(matching) + self.extra_total,
                "workflow_runs": [dict(run) for run in matching[:100]],
            }
        return super().get(suffix)

    def add(self, run: dict[str, Any], state: dict[str, Any] | None = None) -> None:
        identifier = run["id"]
        self.runs[identifier] = run
        self.responses[f"actions/runs/{identifier}"] = run
        if state is not None:
            run.setdefault("updated_at", state["observed_at"])
            artifact_id = identifier + 10000
            self.archives[artifact_id] = archive(state, core.STATE_FILE)
            self.responses[f"actions/runs/{identifier}/artifacts?per_page=100"] = {
                "total_count": 1,
                "artifacts": [
                    {
                        "id": artifact_id,
                        "name": core.ARTIFACT_NAME,
                        "size_in_bytes": len(self.archives[artifact_id]),
                        "expired": False,
                        "digest": "sha256:"
                        + hashlib.sha256(self.archives[artifact_id]).hexdigest(),
                    }
                ],
            }


class ServiceCheckpointTests(unittest.TestCase):
    """Expected scenarios independently specified in the 25-case reviewed protocol."""

    def setUp(self) -> None:
        self.api = CheckpointAPI()
        self.now = NOW + timedelta(hours=6)
        self.api.responses[f"compare/{B}...main"] = {"status": "ahead"}
        self.current = self.service_run(2000, NOW, status="in_progress", conclusion=None)
        self.checkpoint = self.service_run(1800, NOW - timedelta(hours=1))
        self.previous = self.state(self.checkpoint)
        self.api.add(self.checkpoint, self.previous)
        self.api.add(self.current)

    def service_run(
        self,
        identifier: int,
        created: datetime,
        *,
        status: str = "completed",
        conclusion: str | None = "success",
        attempt: int = 1,
        implementation: str = C,
    ) -> dict[str, Any]:
        return {
            "id": identifier,
            "run_attempt": attempt,
            "created_at": created.isoformat(),
            "event": "schedule",
            "path": core.WORKFLOW_PATH,
            "head_branch": "main",
            "head_sha": B,
            "status": status,
            "conclusion": conclusion,
            "repository": {"full_name": REPOSITORY},
            "referenced_workflows": [
                {"path": f"{core.SHARED_WORKFLOW_PATH}@{implementation}", "sha": implementation}
            ],
        }

    def state(self, run: dict[str, Any], *, fence: str | None = None) -> dict[str, Any]:
        return {
            "schema": 1,
            "repository": REPOSITORY,
            "workflow_path": core.WORKFLOW_PATH,
            "implementation_revision": C,
            "run_id": run["id"],
            "run_attempt": run["run_attempt"],
            "observed_at": self.now.isoformat(),
            "dependency_state": {"schema_version": 1, "first_seen": {}},
            "reports": {},
            "reruns": {},
            "recoveries": {},
            "recovery_frontier": {
                "protocol": 1,
                "floor": self.api.floor.isoformat(),
                "service_created_at": core.utc(run["created_at"]).isoformat(),
                "authority": True,
                "fence": fence,
                "pending": [],
                "predecessor_run_id": None,
            },
        }

    def context(
        self, previous: dict[str, Any] | None = None, *, genesis: bool = False
    ) -> subject.ServiceContext:
        return subject.service_context(
            self.api,
            self.current,
            None if genesis else self.previous if previous is None else previous,
            C,
            "main",
            self.now,
            observe_without_record=False,
        )

    def persist(self, context: subject.ServiceContext) -> dict[str, Any]:
        state = self.state(self.current)
        state["recovery_frontier"] = deepcopy(context.frontier)
        if context.previous is not None:
            state["reruns"] = deepcopy(context.previous["reruns"])
            state["recoveries"] = deepcopy(context.previous.get("recoveries", {}))
        completed = {**self.current, "status": "completed", "conclusion": "success"}
        self.api.add(completed, state)
        return state

    def next_run(self, identifier: int = 2200) -> None:
        self.current = self.service_run(
            identifier, NOW + timedelta(hours=2), status="in_progress", conclusion=None
        )
        self.api.add(self.current)

    def test_72_hour_hold_uses_recent_checkpoint_despite_150_archived_callbacks(self) -> None:
        for identifier in range(1, 151):
            self.api.add(self.service_run(identifier, NOW - timedelta(days=2)))
        context = self.context()
        self.assertTrue(context.can_effect)
        assert context.checkpoint_run is not None
        self.assertEqual(context.checkpoint_run["id"], 1800)
        self.assertEqual(len(self.api.queries), 1)
        from urllib.parse import parse_qs

        lower = parse_qs(self.api.queries[0].split("?", 1)[1])["created"][0]
        self.assertEqual(lower, ">=" + self.checkpoint["created_at"])
        assert context.previous is not None
        self.assertEqual(context.previous["run_id"], 1800)

    def test_missing_predecessor_cannot_seed_a_clean_budget(self) -> None:
        self.api.runs.pop(1800)
        first = self.context(genesis=True)
        self.assertFalse(first.can_prepare)
        self.assertFalse(first.can_effect)
        self.assertIn("no authenticated continuing retry budget", first.frontier["fence"])
        seeded = self.persist(first)
        self.next_run()
        later = self.context(seeded)
        self.assertFalse(later.can_effect)
        self.assertEqual(first.frontier["fence"], later.frontier["fence"])

    def test_pin_change_carries_old_spend_and_uncertainty_through_later_checkpoints(self) -> None:
        old = self.service_run(1800, NOW - timedelta(hours=1), implementation=P)
        self.api.add(old)
        migrated = {
            **self.previous,
            "implementation_revision": P,
            "observations_migrated": True,
            "reruns": {N: 50},
            "recovery_frontier": {"fence": "earlier source lost a terminal checkpoint"},
        }
        first = self.context(migrated)
        self.assertFalse(first.can_prepare)
        self.assertFalse(first.can_effect)
        self.assertEqual(first.frontier["fence"], migrated["recovery_frontier"]["fence"])
        seeded = self.persist(first)
        self.next_run()
        later = self.context(seeded)
        self.assertFalse(later.can_effect)
        self.assertEqual(later.frontier["fence"], first.frontier["fence"])
        assert later.previous is not None
        self.assertEqual(later.previous["reruns"], {N: 50})

    def test_both_creation_and_id_ordering_are_required_without_skipping_newer(self) -> None:
        for checkpoint_id, checkpoint_time in (
            (1800, NOW + timedelta(hours=1)),
            (2001, NOW - timedelta(hours=1)),
        ):
            with self.subTest(identifier=checkpoint_id):
                self.setUp()
                self.api.runs.pop(1800)
                self.checkpoint = self.service_run(checkpoint_id, checkpoint_time)
                self.previous = self.state(self.checkpoint)
                self.api.add(self.checkpoint, self.previous)
                context = self.context()
                self.assertFalse(context.can_effect)
                self.assertFalse(context.can_prepare)
                self.assertFalse(context.frontier["authority"])
                assert context.previous is not None
                self.assertEqual(context.previous["run_id"], checkpoint_id)

    def test_same_second_with_strictly_prior_id_is_supported(self) -> None:
        self.checkpoint["created_at"] = self.current["created_at"]
        self.previous = self.state(self.checkpoint)
        self.api.add(self.checkpoint, self.previous)
        self.assertTrue(self.context().can_effect)

    def test_older_created_queued_actor_cannot_recreate_budget(self) -> None:
        self.current["created_at"] = (NOW - timedelta(hours=2)).isoformat()
        self.current["id"] = 1700
        self.api.runs.pop(2000)
        self.api.add(self.current)
        context = self.context()
        self.assertFalse(context.can_prepare)
        self.assertFalse(context.can_effect)
        self.assertFalse(context.frontier["authority"])

    def test_provably_unstarted_future_queued_actor_is_neither_authority_nor_ambiguity(
        self,
    ) -> None:
        queued = self.service_run(2100, NOW + timedelta(hours=1), status="queued", conclusion=None)
        self.api.add(queued)
        self.api.responses["actions/runs/2100/attempts/1/jobs?per_page=100"] = {
            "total_count": 0,
            "jobs": [],
        }
        context = self.context()
        self.assertTrue(context.can_effect)
        self.assertIsNone(context.frontier["fence"])
        assert context.checkpoint_run is not None
        self.assertEqual(context.checkpoint_run["id"], 1800)

    def test_active_possible_effect_defers_frontier_until_valid_terminal_closure(self) -> None:
        active = self.service_run(
            2100, NOW + timedelta(hours=1), status="in_progress", conclusion=None
        )
        self.api.add(active)
        self.api.responses["actions/runs/2100/attempts/1/jobs?per_page=100"] = {
            "total_count": 1,
            "jobs": [
                {"status": "in_progress", "conclusion": None, "started_at": active["created_at"]}
            ],
        }
        pending = self.context()
        self.assertFalse(pending.can_effect)
        self.assertFalse(pending.frontier["authority"])
        self.assertIsNone(pending.frontier["fence"])
        observed = self.persist(pending)
        active.update(status="completed", conclusion="success")
        self.api.add(active, self.state(active))
        self.next_run()
        closed = self.context(observed)
        self.assertTrue(closed.can_effect)
        assert closed.checkpoint_run is not None
        self.assertEqual(closed.checkpoint_run["id"], 2100)

    def test_newer_created_failed_or_cancelled_actor_is_not_hidden_by_current_time(self) -> None:
        for conclusion in ("failure", "cancelled"):
            with self.subTest(conclusion=conclusion):
                self.setUp()
                failed = self.service_run(2100, NOW + timedelta(hours=1), conclusion=conclusion)
                self.api.add(failed)
                self.api.responses["actions/runs/2100/attempts/1/jobs?per_page=100"] = {
                    "total_count": 1,
                    "jobs": [
                        {
                            "status": "completed",
                            "conclusion": conclusion,
                            "started_at": failed["created_at"],
                        }
                    ],
                }
                context = self.context()
                self.assertFalse(context.can_effect)
                self.assertIsNotNone(context.frontier["fence"])
                durable = self.persist(context)
                self.next_run()
                self.assertFalse(self.context(durable).can_effect)

    def test_successful_artifact_gap_and_all_artifacts_lost_cannot_reseed_cleanly(self) -> None:
        for genesis in (False, True):
            with self.subTest(genesis=genesis):
                self.setUp()
                self.api.responses.pop("actions/runs/1800/artifacts?per_page=100")
                context = self.context(genesis=genesis)
                self.assertFalse(context.can_effect)
                self.assertIsNotNone(context.frontier["fence"])
                durable = self.persist(context)
                self.next_run()
                later = self.context(durable)
                self.assertFalse(later.can_effect)
                self.assertIsNotNone(later.frontier["fence"])

    def test_current_service_attempt_two_and_future_history_of_it_remain_uncertain(self) -> None:
        self.current["run_attempt"] = 2
        context = self.context()
        self.assertFalse(context.can_effect)
        self.assertIn("prior attempts", context.frontier["fence"])
        durable = self.persist(context)
        self.next_run()
        self.assertFalse(self.context(durable).can_effect)

    def test_leftover_checkpoint_attempt_one_cannot_authorize_server_attempt_two(self) -> None:
        self.checkpoint["run_attempt"] = 2
        context = self.context()
        self.assertFalse(context.can_effect)
        self.assertIn("attempt", context.frontier["fence"])

    def test_latest_failed_attempt_cannot_hide_prior_successful_artifact_loss(self) -> None:
        prior = self.service_run(1900, NOW - timedelta(minutes=30), conclusion="failure", attempt=2)
        self.api.add(prior)
        context = self.context(genesis=True)
        self.assertFalse(context.can_effect)
        self.assertIn("attempt", context.frontier["fence"])

    def test_truncated_genesis_and_backdated_floor_are_durably_uncertain(self) -> None:
        self.api.runs.pop(1800)
        self.api.floor = datetime(2000, 1, 1, tzinfo=UTC)
        self.api.extra_total = 101
        context = self.context(genesis=True)
        self.assertFalse(context.can_effect)
        self.assertIn("incomplete", context.frontier["fence"])
        durable = self.persist(context)
        self.next_run()
        self.api.extra_total = 0
        self.assertFalse(self.context(durable).can_effect)

    def test_rollback_does_not_stop_at_another_authority_and_mint_genesis(self) -> None:
        self.api.responses.pop("actions/runs/1800/artifacts?per_page=100")
        other = self.service_run(1900, NOW - timedelta(minutes=30), implementation=P)
        self.api.add(other)
        context = self.context(genesis=True)
        self.assertFalse(context.can_effect)
        self.assertIsNotNone(context.frontier["fence"])

    def test_floor_mismatch_future_floor_and_pre_floor_checkpoint_never_authorize(self) -> None:
        self.api.canonical_sha = P
        self.assertFalse(self.context().can_effect)
        self.setUp()
        self.api.floor = NOW + timedelta(days=1)
        self.assertFalse(self.context(genesis=True).can_effect)
        self.setUp()
        self.checkpoint["created_at"] = (self.api.floor - timedelta(seconds=1)).isoformat()
        self.previous = self.state(self.checkpoint)
        self.api.add(self.checkpoint, self.previous)
        self.assertFalse(self.context().can_effect)

    def test_actor_created_before_floor_cannot_effect_even_when_it_executes_later(self) -> None:
        self.current["created_at"] = (self.api.floor - timedelta(seconds=1)).isoformat()
        context = self.context(genesis=True)
        self.assertFalse(context.can_prepare)
        self.assertFalse(context.can_effect)
        with self.assertRaises(ValueError):
            subject.require_effect(self.api, context, C, "main")

    def test_checkpoint_advances_preserve_normal_and_terminal_recovery_budgets(self) -> None:
        key = "1" * 64
        entry = {
            "phase": "attempted",
            "kind": "retained-graph",
            "original_run_id": 50,
            "original_attempt": 1,
            "source_head_sha": H,
            "authority": C,
            "prepared_at": self.checkpoint["created_at"],
            "prepared_service_run": 1800,
            "hinted_candidate_sha": OLD_MERGE,
            "hinted_base_sha": P,
        }
        self.previous["reruns"] = {"8" * 40: 50}
        self.previous["recoveries"] = {key: entry}
        self.api.add(self.checkpoint, self.previous)
        context = self.context()
        self.assertTrue(context.can_effect)
        durable = self.persist(context)
        self.next_run()
        advanced = self.context(durable)
        assert advanced.previous is not None
        self.assertEqual(advanced.previous["reruns"], {"8" * 40: 50})
        assert advanced.previous is not None
        self.assertEqual(advanced.previous["recoveries"][key]["phase"], "attempted")

    def test_effect_time_actor_requires_explicit_running_phase_and_null_conclusion(self) -> None:
        variants = (
            ("status", "completed", "conclusion", "cancelled"),
            ("status", "completed", "conclusion", "failure"),
            ("status", "completed", "conclusion", "success"),
            ("status", "completed", "conclusion", None),
            ("status", "queued", "conclusion", None),
            ("status", "waiting", "conclusion", None),
            ("status", "unknown", "conclusion", None),
            ("status", None, "conclusion", None),
            ("missing", None, "conclusion", None),
            ("status", "in_progress", "missing", None),
            ("status", "in_progress", "conclusion", "cancelled"),
            ("status", "in_progress", "conclusion", "failure"),
            ("status", "in_progress", "conclusion", False),
        )
        for status_key, status, conclusion_key, conclusion in variants:
            with self.subTest(
                status=status, conclusion=conclusion, keys=(status_key, conclusion_key)
            ):
                self.setUp()
                context = self.context()
                self.assertTrue(context.can_effect)
                self.current.pop("status")
                self.current.pop("conclusion")
                if status_key != "missing":
                    self.current[status_key] = status
                if conclusion_key != "missing":
                    self.current[conclusion_key] = conclusion
                with self.assertRaisesRegex(ValueError, "effect-time actor/checkpoint"):
                    subject.require_effect(self.api, context, C, "main")
                self.assertFalse(context.can_effect)
                self.assertFalse(context.can_prepare)
                self.assertIsNotNone(context.frontier["fence"])
                self.assertEqual(self.api.posts, [])
        self.setUp()
        context = self.context()
        subject.require_effect(self.api, context, C, "main")
        self.assertTrue(context.can_effect)
        self.assertEqual(self.api.posts, [])

    def test_effect_time_attempt_change_suspends_instead_of_using_earlier_artifact(self) -> None:
        context = self.context()
        self.assertTrue(context.can_effect)
        self.checkpoint["run_attempt"] = 2
        with self.assertRaises(ValueError):
            subject.require_effect(self.api, context, C, "main")
        self.assertFalse(context.can_effect)
        self.assertIsNotNone(context.frontier["fence"])

    def test_normal_equal_base_path_cannot_bypass_floor_or_newer_checkpoint(self) -> None:
        for before_floor in (True, False):
            with self.subTest(before_floor=before_floor):
                self.setUp()
                self.current["created_at"] = (
                    self.api.floor - timedelta(seconds=1)
                    if before_floor
                    else core.utc(self.checkpoint["created_at"]) - timedelta(seconds=1)
                ).isoformat()
                self.previous["reports"] = {N: passing(CANDIDATE)}
                self.api.add(self.checkpoint, self.previous)
                self.api.responses[""] = {"default_branch": "main"}
                self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
                    {"number": 17}
                ]
                self.api.responses[
                    "actions/workflows/ci.yml/runs?event=merge_group&per_page=20"
                ] = {
                    "workflow_runs": [],
                }
                self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={H}&per_page=20"] = {
                    "workflow_runs": [],
                }
                with (
                    tempfile.TemporaryDirectory() as temporary,
                    patch.object(core, "previous_state", return_value=self.previous),
                    patch.object(core, "pr_candidate", return_value=CANDIDATE),
                    patch.object(core, "still_current", return_value=True),
                    patch.object(
                        core,
                        "evaluate",
                        side_effect=lambda api, candidate, state, now: {
                            **passing(candidate),
                            "state": state,
                        },
                    ),
                    patch.object(core, "rerun_ready") as normal,
                ):
                    payload = core.service(
                        self.api,
                        event_name="schedule",
                        event={},
                        implementation=C,
                        run_id=2000,
                        run_attempt=1,
                        output=Path(temporary) / "state.json",
                        now=self.now,
                    )
                normal.assert_not_called()
                self.assertFalse(payload["recovery_frontier"]["authority"])
                self.assertTrue(all(path.startswith("statuses/") for path, _ in self.api.posts))

    def test_normal_retry_transport_ambiguity_consumes_its_original_budget_before_post(
        self,
    ) -> None:
        fixture = RecoveryTests()
        fixture.setUp()
        api = fixture.api
        original = deepcopy(fixture.original)
        original["pull_requests"][0]["base"]["sha"] = B
        api.archives[1] = archive({**fixture.hint, "candidate_sha": N, "base_sha": B})
        api.responses[f"actions/workflows/ci.yml/runs?head_sha={H}&per_page=20"] = {
            "workflow_runs": [original],
        }
        api.responses["actions/runs/50"] = original
        api.responses["actions/runs/50/attempts/1/jobs?per_page=100"] = {
            "total_count": len(fixture.jobs),
            "jobs": fixture.jobs,
        }
        from test_eligibility import install_ordinary_provider

        original.update(workflow_id=34, check_suite_id=550)
        install_ordinary_provider(api, original, CANDIDATE)
        for revision in ("main", N):
            api.files(revision, {".github/workflows/ci.yml": CALLER})
        ledger: dict[str, int] = {}
        api.fail_post = True
        with patch.object(core, "pr_candidate", return_value=CANDIDATE):
            with self.assertRaises(ValueError):
                core.rerun_ready(api, CANDIDATE, ledger, "main", implementation=C)
            self.assertEqual(ledger, {N: 50})
            core.rerun_ready(api, CANDIDATE, ledger, "main", implementation=C)
        self.assertEqual(api.posts, [("actions/runs/50/rerun-failed-jobs", {})])


SKIPPED_FIXTURES = Path(__file__).parent / "fixtures/recovery/podman-skipped-20261106"


def skipped_fixture(name: str) -> dict[str, Any]:
    return json.loads((SKIPPED_FIXTURES / (name + ".json.txt")).read_text())


class RecordedHistoryAPI(CheckpointAPI):
    def __init__(self) -> None:
        super().__init__()
        self.repository = "Strukturpiloten/podman-lens"
        self.history_mutation = ""
        self.canonical_sha = "41d7f8b868351621c4e60fbeedd9fce5955f7897"
        self.floor = datetime(2026, 11, 6, 21, 40, 3, tzinfo=UTC)
        for run in skipped_fixture("history-cutoff")["workflow_runs"]:
            self.add(run)
        self.prior = self.runs[42305732516]
        self.current = self.runs[42306033057]
        for prefix, identifier in (("prior", 42305732516), ("later-skipped", 42306504865)):
            self.responses[f"actions/runs/{identifier}/attempts/1/jobs?per_page=100"] = (
                skipped_fixture(prefix + "-attempt1-jobs")
            )
            self.responses[f"actions/runs/{identifier}/artifacts?per_page=100"] = skipped_fixture(
                prefix + "-artifacts"
            )
        self.responses["actions/workflows/dependency-eligibility.yml"] = skipped_fixture(
            "workflow-metadata"
        )
        head = self.current["head_sha"]
        self.responses[f"compare/{head}...main"] = {"status": "identical"}
        self.responses[f"contents/{core.WORKFLOW_PATH}?ref={head}"] = skipped_fixture(
            "caller-contents"
        )

    def request(self, method: str, path: str, data: dict[str, Any] | None = None) -> object:
        if (
            method == "GET"
            and path == f"/repos/Strukturpiloten/boxferry/git/commits/{self.canonical_sha}"
        ):
            return {"sha": self.canonical_sha, "committer": {"date": self.floor.isoformat()}}
        return super().request(method, path, data)

    def get(self, suffix: str) -> dict[str, Any]:
        if suffix.startswith("actions/workflows/dependency-eligibility.yml/runs?"):
            from urllib.parse import parse_qs

            self.queries.append(suffix)
            lower = core.utc(parse_qs(suffix.split("?", 1)[1])["created"][0][2:])
            matching = []
            for run in self.runs.values():
                try:
                    include = core.utc(run.get("created_at")) >= lower
                except ValueError:
                    include = True  # Return malformed server data to the real collector.
                if include:
                    matching.append(deepcopy(run))
            listing = {"total_count": len(matching), "workflow_runs": list(reversed(matching))}
            if self.history_mutation == "float-count":
                listing["total_count"] = float(len(matching))
            elif self.history_mutation == "bool-count":
                listing["total_count"] = True
            elif self.history_mutation == "truncated":
                listing["total_count"] += 1
            elif self.history_mutation == "duplicate":
                listing["workflow_runs"][-1] = deepcopy(listing["workflow_runs"][0])
            elif self.history_mutation == "omitted-current":
                listing["workflow_runs"] = [
                    run for run in matching if run["id"] != self.current["id"]
                ]
                listing["total_count"] -= 1
            return listing
        return super().get(suffix)


class RecordedSkippedServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.api = RecordedHistoryAPI()
        self.source = self.api.canonical_sha
        self.now = datetime(2026, 11, 6, 23, tzinfo=UTC)

    def context(self, previous: dict[str, Any] | None = None) -> subject.ServiceContext:
        return subject.service_context(
            self.api, self.api.current, previous, self.source, "main", self.now
        )

    def persist(self, context: subject.ServiceContext) -> dict[str, Any]:
        run = self.api.current
        state = {
            "schema": 1,
            "repository": self.api.repository,
            "workflow_path": core.WORKFLOW_PATH,
            "implementation_revision": self.source,
            "run_id": run["id"],
            "run_attempt": 1,
            "observed_at": self.now.isoformat(),
            "dependency_state": {"schema_version": 1, "first_seen": {}},
            "reports": {},
            "reruns": {"8" * 40: 50},
            "recoveries": {},
            "recovery_frontier": deepcopy(context.frontier),
        }
        self.api.add({**run, "status": "completed", "conclusion": "success"}, state)
        return state

    def test_full_raw_fixture_integrity_and_pagination_provenance(self) -> None:
        import hashlib

        index = json.loads((SKIPPED_FIXTURES / "index.json").read_text())
        for name, record in index["files"].items():
            data = (SKIPPED_FIXTURES / name).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), record["sha256"])
            self.assertFalse(record["projection"])
            if "acquisition" in record:
                self.assertTrue(record["acquisition"]["all_pages"])
                self.assertEqual(record["acquisition"]["headers"]["link"], [])
        history = skipped_fixture("history-cutoff")
        self.assertEqual(history["total_count"], 10)
        self.assertEqual(len(history["workflow_runs"]), 10)
        self.assertEqual(
            skipped_fixture("prior-attempt1-jobs")["jobs"][0]["runner_group_name"], None
        )

    def test_recorded_guarded_skip_does_not_create_new_budget_authority(self) -> None:
        self.assertTrue(subject.skipped_service(self.api, self.api.prior, self.source, "main"))
        context = self.context()
        self.assertFalse(context.can_prepare)
        self.assertFalse(context.can_effect)
        self.assertIsNone(context.checkpoint_run)
        self.assertIn("retry budget needs reconciliation", context.frontier["fence"])
        self.assertEqual(context.frontier["pending"], [])
        self.assertEqual(len(self.api.queries), 1)  # Real unordered history_runs collector.
        state = self.persist(context)
        # Synthetic next server actor; the actual completed first actor's state/artifact
        # follows the real checkpoint_payload and validate_state paths, never a mocked proof.
        later = deepcopy(self.api.current)
        later.update(
            id=42306033058, created_at="2026-11-06T22:39:00Z", status="in_progress", conclusion=None
        )
        self.api.current = later
        self.api.add(later)
        advanced = self.context(state)
        self.assertFalse(advanced.can_effect)
        assert advanced.previous is not None
        self.assertEqual(advanced.previous["reruns"], {"8" * 40: 50})
        self.assertEqual(advanced.frontier["fence"], context.frontier["fence"])
        self.assertEqual(self.api.posts, [])

    def test_actual_nonmonotonic_placeholder_timestamps_are_not_dispatch_proof(self) -> None:
        run = skipped_fixture("later-skipped-run")
        job = skipped_fixture("later-skipped-attempt1-jobs")["jobs"][0]
        self.assertGreater(core.utc(job["started_at"]), core.utc(job["completed_at"]))
        self.assertTrue(subject.skipped_service(self.api, run, self.source, "main"))
        self.assertEqual(self.api.posts, [])

    def test_each_observed_missing_or_wrong_typed_field_retains_uncertainty(self) -> None:
        run_fields = (
            "id",
            "run_attempt",
            "status",
            "conclusion",
            "repository",
            "event",
            "path",
            "head_sha",
            "head_branch",
            "name",
            "workflow_id",
            "referenced_workflows",
            "created_at",
            "updated_at",
            "run_started_at",
        )
        job_fields = (
            "id",
            "run_id",
            "run_attempt",
            "name",
            "workflow_name",
            "head_sha",
            "head_branch",
            "status",
            "conclusion",
            "steps",
            "labels",
            "runner_id",
            "runner_name",
            "runner_group_id",
            "runner_group_name",
            "started_at",
            "completed_at",
        )
        for target, fields in (("run", run_fields), ("job", job_fields)):
            for field in fields:
                for value in ("MISSING", False, True, 1.0, {}, ["unexpected"]):
                    with self.subTest(target=target, field=field, value=value):
                        self.setUp()
                        mapping = (
                            self.api.prior
                            if target == "run"
                            else self.api.responses[
                                "actions/runs/42305732516/attempts/1/jobs?per_page=100"
                            ]["jobs"][0]
                        )
                        if value == "MISSING":
                            mapping.pop(field)
                        else:
                            mapping[field] = value
                        context = self.context()
                        self.assertFalse(context.can_prepare)
                        self.assertFalse(context.can_effect)
                        self.assertTrue(context.frontier["fence"] or context.frontier["pending"])
                        self.assertEqual(self.api.posts, [])

    def test_lists_artifacts_caller_and_exact_source_ancestry_fail_closed(self) -> None:
        for mutation in (
            "count-bool",
            "count-float",
            "extra-job",
            "no-jobs",
            "artifact",
            "artifact-count-bool",
            "artifact-lookup-missing",
            "duplicate-ref",
            "foreign-ref",
            "wrong-source",
            "caller",
            "workflow-id",
            "ancestry",
            "unknown-runner",
            "run-attempt2",
            "source-sha-mismatch",
        ):
            with self.subTest(mutation=mutation):
                self.setUp()
                listing = self.api.responses[
                    "actions/runs/42305732516/attempts/1/jobs?per_page=100"
                ]
                artifacts = self.api.responses["actions/runs/42305732516/artifacts?per_page=100"]
                if mutation == "count-bool":
                    listing["total_count"] = True
                elif mutation == "count-float":
                    listing["total_count"] = 1.0
                elif mutation == "extra-job":
                    listing["jobs"].append(deepcopy(listing["jobs"][0]))
                    listing["total_count"] = 2
                elif mutation == "no-jobs":
                    listing.update(total_count=0, jobs=[])
                elif mutation == "artifact":
                    artifacts.update(total_count=1, artifacts=[{"id": 1}])
                elif mutation == "artifact-count-bool":
                    artifacts["total_count"] = False
                elif mutation == "artifact-lookup-missing":
                    del self.api.responses["actions/runs/42305732516/artifacts?per_page=100"]
                elif mutation == "duplicate-ref":
                    self.api.prior["referenced_workflows"] *= 2
                elif mutation == "foreign-ref":
                    self.api.prior["referenced_workflows"].append({"path": "foreign", "sha": C})
                elif mutation == "wrong-source":
                    # Keep same-C classification while contradicting its exact reference.
                    self.api.prior["referenced_workflows"][0]["extra"] = True
                elif mutation == "caller":
                    self.api.files(
                        self.api.prior["head_sha"], {core.WORKFLOW_PATH: b"---\njobs: {}\n"}
                    )
                elif mutation == "workflow-id":
                    self.api.prior["workflow_id"] += 1
                elif mutation == "ancestry":
                    self.api.responses[f"compare/{self.api.prior['head_sha']}...main"] = {
                        "status": "diverged"
                    }
                elif mutation == "unknown-runner":
                    listing["jobs"][0]["runner_new_identity"] = "runner"
                elif mutation == "run-attempt2":
                    self.api.prior["run_attempt"] = 2
                elif mutation == "source-sha-mismatch":
                    self.api.prior["referenced_workflows"][0]["sha"] = C
                context = self.context()
                self.assertFalse(context.can_prepare)
                self.assertIsNotNone(context.frontier["fence"])
                self.assertEqual(self.api.posts, [])

    def test_real_history_collector_refuses_incomplete_duplicate_and_aliased_counts(self) -> None:
        for mutation in ("float-count", "bool-count", "truncated", "duplicate", "omitted-current"):
            with self.subTest(mutation=mutation):
                self.setUp()
                self.api.history_mutation = mutation
                context = self.context()
                self.assertFalse(context.can_prepare)
                self.assertFalse(context.can_effect)
                self.assertIsNotNone(context.frontier["fence"])
                self.assertEqual(self.api.posts, [])

    def test_separate_genuinely_queued_job_schema_and_numeric_aliases(self) -> None:
        self.api.prior.update(status="queued", conclusion=None)
        listing = self.api.responses["actions/runs/42305732516/attempts/1/jobs?per_page=100"]
        job = listing["jobs"][0]
        job.update(status="queued", conclusion=None, started_at=None)
        self.assertTrue(subject.unstarted_service(self.api, self.api.prior))
        for field in ("id", "run_id", "run_attempt"):
            original = job[field]
            job[field] = float(original)
            self.assertFalse(subject.unstarted_service(self.api, self.api.prior))
            job[field] = original
        listing["total_count"] = True
        self.assertFalse(subject.unstarted_service(self.api, self.api.prior))
        self.assertEqual(self.api.posts, [])

    def test_disjoint_no_start_branch_cannot_accept_terminal_or_active_empty_jobs(self) -> None:
        for status, conclusion in (
            ("completed", "failure"),
            ("completed", "cancelled"),
            ("completed", "skipped"),
            ("completed", "success"),
            ("in_progress", None),
            ("queued", "failure"),
        ):
            self.setUp()
            self.api.prior.update(status=status, conclusion=conclusion)
            self.api.responses["actions/runs/42305732516/attempts/1/jobs?per_page=100"] = {
                "total_count": 0,
                "jobs": [],
            }
            self.assertFalse(subject.unstarted_service(self.api, self.api.prior))
            context = self.context()
            self.assertFalse(context.can_prepare)
            self.assertTrue(context.frontier["fence"] or context.frontier["pending"])
            self.assertEqual(self.api.posts, [])

    def test_inherited_fence_is_not_cleared_by_no_dispatch_evidence(self) -> None:
        state = self.persist(self.context())
        state["recovery_frontier"]["fence"] = "prior uncertainty"
        self.api.add(self.api.current, state)
        self.api.current = {
            **self.api.current,
            "id": 42306033058,
            "created_at": "2026-11-06T22:39:00Z",
        }
        self.api.add(self.api.current)
        context = self.context(state)
        self.assertEqual(context.frontier["fence"], "prior uncertainty")
        self.assertFalse(context.can_prepare)
        self.assertFalse(context.can_effect)
        self.assertEqual(self.api.posts, [])
