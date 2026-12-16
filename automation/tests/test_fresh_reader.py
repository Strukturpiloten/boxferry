"""Actual plan-to-reader inline inputs, retained jobs and persisted refusal paths."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from collections.abc import Callable
from copy import deepcopy
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path
from unittest.mock import patch

import test_fresh_integration as integration
from test_fresh_binding import CALLER, NOW, TREE, B, C, Fixture, H, N, P, X
from test_recovery import archive

from boxferry_ci import eligibility as core
from boxferry_ci import fresh_binding as subject
from boxferry_ci import recovery


def recorded_fixture(repository: str) -> tuple[Fixture, str, str, str, str]:
    # Recorded identities over authored inert source, as in test_fresh_binding.
    records = {
        "Strukturpiloten/compose-lens": (
            "22140c8dbf536fd606c3b7009ef85909ca078b1e",
            "474839de418619aa15679e83d33cee3a7979acc9",
            "9c4a9f59f897a7ee3c818e1c9aaa85649a84967d",
            "3c950b4c52fb422cf719e5eb88fedc43f9545e18",
            "6b377f22171889f8a0e199f4d68cc8d077fbbd6d",
            "96ba1c485c06eafbcc02be67d7eb43833863d376",
            239,
            47808563162,
        ),
        "Strukturpiloten/quadlet-lens": (
            "55376ddc09dfa01b067c404d029ac4a42fc35a60",
            "28627cf20af5adc47fd8773e32afccfd6adcf852",
            "09f9f80fc0e43a0e29437b06d752c3835824e18f",
            "8a995da428eee4f99f1bd6dbd42ab2a5f2b21fe1",
            "b7f960877975b86ec814f1436bdd58d604e9f053",
            "f8391fc86048babe7abb27aca89402bea6773944",
            197,
            47808598009,
        ),
    }
    old, base, head, tested, live, tree, number, run_id = records[repository]
    implementation = "79833af33f6bd48c8989ab36c3353b26c7005995"
    api = Fixture()
    data = json.dumps(api.responses)
    for before, after in {
        P: old,
        B: base,
        H: head,
        X: tested,
        N: live,
        TREE: tree,
        C: implementation,
    }.items():
        data = data.replace(before, after)
    data = (
        data.replace("actions/runs/50", f"actions/runs/{run_id}")
        .replace('"id": 50', f'"id": {run_id}')
        .replace('"run_id": 50', f'"run_id": {run_id}')
        .replace('"number": 17', f'"number": {number}')
        .replace("pulls/17", f"pulls/{number}")
    )
    api.responses = json.loads(data)
    api.repository = repository
    for job in api.responses[f"actions/runs/{run_id}/attempts/1/jobs?per_page=100"]["jobs"]:
        job["check_run_url"] = job["check_run_url"].replace(
            "Strukturpiloten/compose-lens", repository
        )
        api.responses[f"check-runs/{job['id']}"]["details_url"] = (
            f"https://github.com/{repository}/actions/runs/{run_id}/job/{job['id']}"
        )
    repo_id, workflow_id = subject.IDENTITIES[repository]
    api.responses[""] = dict(api.responses[""], id=repo_id, full_name=repository)
    for path in (f"actions/runs/{run_id}", f"actions/runs/{run_id}/attempts/1"):
        run = api.responses[path]
        run["workflow_id"] = workflow_id
        for field in ("repository", "head_repository"):
            run[field] = {"id": repo_id, "full_name": repository}
        # REST association base is B; it is not the immutable event's P.
        run["pull_requests"][0]["base"]["sha"] = base
    api.pr = api.responses[f"pulls/{number}"]
    api.run = api.responses[f"actions/runs/{run_id}"]
    for field in ("base", "head"):
        api.pr[field]["repo"] = {"id": repo_id, "full_name": repository}
    api.responses[f"actions/workflows/{workflow_id}"] = {
        "id": workflow_id,
        "path": ".github/workflows/ci.yml",
    }
    manifest = json.loads(api.manifest)
    manifest["revision"] = implementation
    api.manifest = json.dumps(manifest).encode()
    api.base_files.update(
        {
            ".github/automation.json": api.manifest,
            ".github/workflows/ci.yml": CALLER.replace(C.encode(), implementation.encode()),
        }
    )
    api.files(base, api.base_files)
    api.files(tested, dict(api.base_files, **{"Cargo.lock": b"after"}))
    return api, old, base, tested, implementation


class FreshReader(unittest.TestCase):
    def driver(self, api: Fixture) -> integration.FreshIntegration:
        driver = integration.FreshIntegration(
            "test_caller_refuses_bad_refs_scopes_and_pre_action_guard"
        )
        driver.api = api
        return driver

    def test_recorded_plan_p_then_real_reader_b_without_hint_and_exact_receipt(self) -> None:
        self.recorded_reader(NOW, expected_code=0)

    def test_recorded_reader_accepts_proof_at_twenty_four_hour_boundary(self) -> None:
        self.recorded_reader(NOW + timedelta(hours=24), expected_code=0)

    def test_recorded_reader_refuses_proof_older_than_twenty_four_hours(self) -> None:
        # Bound only the wait duration; keep the actual reader, acquisition and
        # production expiry predicate in the refusal path.
        with patch.object(core, "wait_for_candidate", partial(core.wait_for_candidate, timeout=1)):
            for age in (timedelta(hours=24, microseconds=1), timedelta(hours=25)):
                with self.subTest(age=age):
                    self.recorded_reader(NOW + age, expected_code=1)

    def recorded_reader(self, reader_now: datetime, *, expected_code: int) -> None:
        for repository in ("Strukturpiloten/compose-lens", "Strukturpiloten/quadlet-lens"):
            with self.subTest(repository=repository):
                api, old, base, tested, implementation = recorded_fixture(repository)
                driver = self.driver(api)
                plan, locator = driver.bootstrap(
                    event_base=old, candidate_sha=tested, implementation=implementation
                )
                assert locator is not None
                self.assertEqual((locator["event_base_sha"], plan["policy_sha"]), (old, base))
                reader, reader_hint = driver.bootstrap(
                    event_base=old,
                    policy_input=plan["policy_sha"],
                    mode=plan["binding_mode"],
                    produce_hint=False,
                    candidate_sha=tested,
                    implementation=implementation,
                )
                self.assertEqual(reader["policy_sha"], base)
                self.assertEqual(reader["automation_sha"], implementation)
                self.assertIsNone(reader_hint)
                binding = subject.resolve(
                    api,
                    candidate_sha=tested,
                    implementation=implementation,
                    number=api.pr["number"],
                    run_id=api.run["id"],
                    run_attempt=1,
                    event_base=old,
                    now=NOW,
                ).descriptor
                report = {
                    "status": "pass",
                    "candidate_sha": tested,
                    "base_sha": base,
                    "source_head_sha": api.pr["head"]["sha"],
                    "pull_request": api.pr["number"],
                    "scope": "pull_request",
                    "fresh_binding": binding,
                }
                api.responses["actions/runs/1000"] = {
                    "id": 1000,
                    "run_attempt": 1,
                    "repository": {"full_name": repository},
                    "event": "workflow_run",
                    "path": core.WORKFLOW_PATH,
                    "head_branch": "main",
                    "head_sha": base,
                    "status": "completed",
                    "conclusion": "success",
                    "referenced_workflows": [
                        {
                            "path": f"{core.SHARED_WORKFLOW_PATH}@{implementation}",
                            "sha": implementation,
                        }
                    ],
                }
                api.responses[f"compare/{base}...main"] = {"status": "identical"}
                api.responses[f"commits/{tested}/statuses?per_page=100"] = [
                    {
                        "context": subject.status_context(binding),
                        "target_url": f"https://github.com/{repository}/actions/runs/1000",
                        "creator": {"login": "github-actions[bot]"},
                        "state": "success",
                    }
                ]
                payload = {
                    "schema": 1,
                    "repository": repository,
                    "workflow_path": core.WORKFLOW_PATH,
                    "run_id": 1000,
                    "run_attempt": 1,
                    "implementation_revision": implementation,
                    "observed_at": NOW.isoformat(),
                    "dependency_state": {"schema_version": 1, "first_seen": {}},
                    "reruns": {},
                    "reports": {tested: report},
                }
                raw = archive(payload, core.STATE_FILE)
                api.archives[9] = raw
                api.responses["actions/runs/1000/artifacts?per_page=100"] = {
                    "total_count": 1,
                    "artifacts": [
                        {
                            "id": 9,
                            "name": core.ARTIFACT_NAME,
                            "expired": False,
                            "size_in_bytes": len(raw),
                        }
                    ],
                }
                with tempfile.TemporaryDirectory() as temporary:
                    event = Path(temporary) / "event"
                    event.write_text(json.dumps({"pull_request": api.pr}))
                    environment = {
                        "GITHUB_EVENT_NAME": "pull_request",
                        "GITHUB_EVENT_PATH": str(event),
                        "GITHUB_SHA": tested,
                        "GITHUB_REPOSITORY": repository,
                        "GITHUB_RUN_ID": str(api.run["id"]),
                        "GITHUB_RUN_ATTEMPT": "1",
                        "GH_TOKEN": "test",
                    }
                    with (
                        patch.dict(os.environ, environment, clear=True),
                        patch.object(core, "GitHub", return_value=api),
                        patch.object(core, "datetime", wraps=datetime) as receipt_clock,
                        patch.object(subject, "datetime", wraps=datetime) as binding_clock,
                        contextlib.redirect_stdout(io.StringIO()),
                    ):
                        # The fixture/report was authored at NOW; actual reader
                        # and source observations must use an explicit clock too.
                        receipt_clock.now.return_value = reader_now
                        binding_clock.now.return_value = reader_now
                        self.assertEqual(
                            subject.main(
                                [
                                    "wait",
                                    "--candidate-sha",
                                    tested,
                                    "--automation-sha",
                                    implementation,
                                    "--policy-sha",
                                    reader["policy_sha"],
                                ]
                            ),
                            expected_code,
                        )
                self.assertIn("actions/runs/1000/artifacts?per_page=100", api.reads)

    def test_direct_reader_refuses_wrong_input_base_event_parents_source_and_authority(
        self,
    ) -> None:
        for wrong in (P, N):
            with (
                self.subTest(policy_input=wrong),
                self.assertRaisesRegex(SystemExit, "admitted policy"),
            ):
                self.driver(Fixture()).bootstrap(
                    event_base=P, policy_input=wrong, mode=subject.CAPABILITY, produce_hint=False
                )
        with self.assertRaisesRegex(SystemExit, "positively stale"):
            self.driver(Fixture()).bootstrap(
                event_base=B, policy_input=B, mode=subject.CAPABILITY, produce_hint=False
            )
        with self.assertRaisesRegex(SystemExit, "original PR/base/source"):
            self.driver(Fixture()).bootstrap(
                event_base=P,
                policy_input=B,
                mode=subject.CAPABILITY,
                produce_hint=False,
                event_payload={},
            )
        for change in ("parents", "source", "authority", "target"):
            api = Fixture()
            if change == "parents":
                api.responses[f"git/commits/{X}"]["parents"].reverse()
            elif change == "source":
                api.pr["head"]["sha"] = N
            elif change == "authority":
                api.base_files[".github/automation.json"] = api.manifest.replace(
                    C.encode(), P.encode()
                )
                api.files(B, api.base_files)
            else:
                api.responses["git/ref/heads/main"]["object"]["sha"] = N
            with self.subTest(change=change), self.assertRaises(SystemExit):
                event_pr = deepcopy(Fixture().pr)
                self.driver(api).bootstrap(
                    event_base=P,
                    policy_input=B,
                    mode=subject.CAPABILITY,
                    produce_hint=False,
                    event_payload={"pull_request": event_pr},
                )

    def test_default_and_explicit_event_plan_publish_ordinary_selection(self) -> None:
        # The default input is the same literal event mode; both enter the real
        # plan bootstrap and upload contract, rather than relying on registration.
        from test_fresh_binding import ROOT

        workflow = (ROOT / ".github/workflows/shared-validation-plan.yml").read_text()
        self.assertIn("default: event", workflow)
        upload = workflow.split("      - name: Retain the early run-scoped selection", 1)[1].split(
            "      - name:", 1
        )[0]
        self.assertIn("if: github.event_name == 'pull_request'", upload)
        for mode in ("event", "auto-pr-base-v1"):
            outputs, locator = self.driver(Fixture()).bootstrap(event_base=B, mode=mode)
            assert locator is not None
            self.assertEqual(outputs["binding_mode"], "event")
            self.assertEqual(locator["binding_mode"], "event")
        with self.assertRaisesRegex(SystemExit, "exact original"):
            self.driver(Fixture()).bootstrap(event_base=P, mode="event")

    def ordinary_reuse(self) -> tuple[Fixture, dict]:
        api = Fixture()
        api.pr["merge_commit_sha"] = X
        for ancestor in (B, H):
            api.responses[f"compare/{ancestor}...{X}"] = {
                "status": "ahead",
                "merge_base_commit": {"sha": ancestor},
            }
        api.locator.update(binding_mode="event", event_base_sha=B)
        api.set_hint(api.locator)
        original = deepcopy(api.run)
        original.update(status="completed", conclusion="failure")
        api.responses["actions/runs/50/attempts/1"] = original
        for job in api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]["jobs"]:
            if job["name"] == "Validation plan / Source plan":
                job.update(status="completed", conclusion="success")
        api.responses["check-runs/800"].update(status="completed", conclusion="success")
        api.run.update(run_attempt=2, status="in_progress")
        # Failed-jobs-only attempt 2 has no source-plan job or selection upload.
        api.responses["actions/runs/50/attempts/2/jobs?per_page=100"] = {
            "total_count": 2,
            "jobs": [
                {
                    "name": name,
                    "run_id": 50,
                    "run_attempt": 2,
                    "status": "in_progress",
                    "head_sha": H,
                }
                for name in ("Dependency eligibility / Dependency eligibility", "Required CI")
            ],
        }
        return api, original

    def test_failed_jobs_only_reuses_successful_ordinary_plan_without_attempt_two_artifact(
        self,
    ) -> None:
        api, _ = self.ordinary_reuse()
        self.assertEqual(subject.locate_run(api, api.run, C, 17), (False, None))
        self.assertNotIn("actions/runs/50/attempts/2/jobs?per_page=100", api.reads)
        self.assertIn("actions/runs/50/attempts/1/jobs?per_page=100", api.reads)
        self.assertEqual(api.posts, [])
        self.assertEqual(api.responses["actions/runs/50/artifacts?per_page=100"]["total_count"], 1)

    def test_full_rerun_uses_its_own_plan_and_current_selection(self) -> None:
        api, _ = self.ordinary_reuse()
        api.responses["actions/runs/50/attempts/2"] = deepcopy(api.run)
        jobs = deepcopy(api.responses["actions/runs/50/attempts/1/jobs?per_page=100"])
        for job in jobs["jobs"]:
            job["run_attempt"] = 2
            job["id"] += 2
            job["check_run_url"] = (
                f"https://api.github.com/repos/{api.repository}/check-runs/{job['id']}"
            )
            api.responses[f"check-runs/{job['id']}"] = dict(
                api.responses[f"check-runs/{job['id'] - 2}"],
                id=job["id"],
                details_url=f"https://github.com/{api.repository}/actions/runs/50/job/{job['id']}",
            )
        api.responses["actions/runs/50/attempts/2/jobs?per_page=100"] = jobs
        value = dict(api.locator, run_attempt=2)
        raw = archive(value, subject.HINT_FILE)
        api.archives[8] = raw
        listing = api.responses["actions/runs/50/artifacts?per_page=100"]
        listing["artifacts"].append(
            {
                "id": 8,
                "name": subject.HINT_PREFIX + "50-2",
                "expired": False,
                "size_in_bytes": len(raw),
            }
        )
        listing["total_count"] = 2
        self.assertEqual(subject.locate_run(api, api.run, C, 17), (False, None))
        self.assertIn("actions/runs/50/attempts/2/jobs?per_page=100", api.reads)
        self.assertNotIn("actions/runs/50/attempts/1/jobs?per_page=100", api.reads)

    def test_reused_plan_requires_success_provider_exact_attempt_source_target_and_live_x(
        self,
    ) -> None:
        for change in (
            "job-failure",
            "job-running",
            "provider",
            "attempt",
            "source",
            "target",
            "candidate",
            "implementation",
            "fresh",
        ):
            api, original = self.ordinary_reuse()
            if change == "job-failure":
                api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]["jobs"][0][
                    "conclusion"
                ] = "failure"
            elif change == "job-running":
                api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]["jobs"][0][
                    "status"
                ] = "in_progress"
            elif change == "provider":
                api.responses["check-runs/800"]["app"]["id"] = 1
            elif change == "attempt":
                original["run_attempt"] = 2
            elif change == "source":
                api.pr["head"]["sha"] = N
            elif change == "target":
                api.responses["git/ref/heads/main"]["object"]["sha"] = N
            elif change == "candidate":
                api.pr["merge_commit_sha"] = N
            elif change == "implementation":
                original["referenced_workflows"][0]["sha"] = P
            else:
                api.locator["binding_mode"] = subject.CAPABILITY
                api.locator["event_base_sha"] = P
                api.set_hint(api.locator)
            with (
                self.subTest(change=change),
                self.assertRaises((core.EligibilityError, recovery.RecoveryRefused)),
            ):
                subject.locate_run(api, api.run, C, 17)
            self.assertEqual(api.posts, [])

    def test_reused_source_or_target_movement_during_provider_read_refuses(self) -> None:
        for change in ("source", "target"):
            api, _ = self.ordinary_reuse()
            get = api.get

            def moving(
                suffix: str,
                get: Callable[[str], dict] = get,
                change: str = change,
                api: Fixture = api,
            ) -> dict:
                result = get(suffix)
                if suffix == "check-runs/800":
                    if change == "source":
                        api.pr["head"]["sha"] = N
                    else:
                        api.responses["git/ref/heads/main"]["object"]["sha"] = N
                return result

            with (
                self.subTest(change=change),
                patch.object(api, "get", side_effect=moving),
                self.assertRaises((core.EligibilityError, recovery.RecoveryRefused)),
            ):
                subject.locate_run(api, api.run, C, 17)

    def test_scheduled_domain_refusal_persists_queue_prior_observations_and_cursor(self) -> None:
        for budget in (False, True):
            api = Fixture()
            driver = self.driver(api)
            api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [api.pr]
            api.responses[f"actions/workflows/ci.yml/runs?head_sha={H}&per_page=20"] = {
                "workflow_runs": [api.run]
            }
            api.responses[f"git/commits/{X}"]["parents"].reverse()
            queue_sha = "9" * 40
            queue = core.Candidate(B, queue_sha, 17, H, "renovate[bot]", "Bot", "merge_group")
            api.responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
                "workflow_runs": [dict(api.run, event="merge_group", head_sha=queue_sha)]
            }
            prior = {
                "run_id": 99,
                "dependency_state": {
                    "schema_version": 1,
                    "first_seen": {"1" * 64: NOW.isoformat()},
                },
                "reruns": {},
                "recoveries": {},
                "scan_cursor": 5,
                "reports": {},
            }

            def evaluation(
                api: core.GitHub,
                candidate: core.Candidate,
                state: dict,
                now: object,
                queue: core.Candidate = queue,
            ) -> dict:
                self.assertEqual(candidate, queue)
                return {
                    "status": "waiting",
                    "state": {
                        "schema_version": 1,
                        "first_seen": {**state["first_seen"], "2" * 64: NOW.isoformat()},
                    },
                    "candidate_sha": queue.head,
                    "base_sha": B,
                    "source_head_sha": H,
                    "pull_request": 17,
                    "scope": "merge_group",
                }

            context = driver.context(prior)
            get = api.get

            def scoped_get(
                suffix: str,
                budget: bool = budget,
                api: Fixture = api,
                get: Callable[[str], dict] = get,
            ) -> dict:
                if budget and suffix.startswith("actions/workflows/ci.yml/runs?head_sha="):
                    api.requests = api.request_limit
                    raise core.EligibilityError("metadata budget reserved for persistence")
                return get(suffix)

            with (
                patch.object(
                    core, "_queue_entries", return_value=[{"headCommit": {"oid": queue_sha}}]
                ),
                patch.object(core, "queue_candidate", return_value=queue),
                patch.object(core, "still_current", return_value=True),
                patch.object(core, "evaluate", side_effect=evaluation),
                patch.object(recovery, "recover", side_effect=lambda *args, **kwargs: args[3]),
                patch.object(api, "get", side_effect=scoped_get),
            ):
                result = driver.service(event_name="schedule", context=context)
            self.assertEqual(set(result["reports"]), {queue_sha})
            self.assertEqual(len(result["dependency_state"]["first_seen"]), 2)
            self.assertEqual(result["scan_cursor"], 5 if budget else 17)
            self.assertEqual(result["reruns"], {})
            self.assertEqual(result["recoveries"], {})
            self.assertIn(
                "scheduled proof deferred" if budget else "merge candidate unavailable",
                result["infrastructure_errors"][0],
            )
            self.assertEqual([path for path, _ in api.posts], [f"statuses/{queue_sha}"])
