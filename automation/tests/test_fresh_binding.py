"""Independent fresh-PR split-proof, normal entry-point and refusal regressions."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch
from urllib.request import Request

from test_recovery import API, archive

from boxferry_ci import eligibility as core
from boxferry_ci import fresh_binding as subject
from boxferry_ci import recovery
from boxferry_ci.admission import AdmissionContext, AdmissionError, validate_context
from boxferry_ci.contracts import ContractError
from boxferry_ci.eligibility_state import validate_state
from boxferry_ci.gate import verify_devcontainer_gate
from boxferry_ci.planner import Comparison, make_plan
from boxferry_ci.policy import load_policy

ROOT = Path(__file__).resolve().parents[2]
P, B, H, X, N, C, M, TREE = (letter * 40 for letter in "abcdef01")
NOW = datetime(2026, 12, 7, 12, tzinfo=UTC)
REPO = "Strukturpiloten/compose-lens"
OLD_AUTHORITY = "0aece357141870375bb872d5fd258a4e12961850"
CALLER = (ROOT / "automation/tests/fixtures/fresh-pr-caller.yml.txt").read_bytes()
POLICY_PATH = "scripts/validation-policy.json"


class Fixture(API):
    def __init__(self) -> None:
        super().__init__()
        self.reads: list[str] = []
        repo_id, workflow_id = subject.IDENTITIES[REPO]
        self.responses[""] = {
            "id": repo_id,
            "full_name": REPO,
            "default_branch": "main",
            "owner": {"id": subject.OWNER_ID},
        }
        self.responses["branches/main"] = {"name": "main", "protected": True}
        self.responses["git/ref/heads/main"] = {
            "ref": "refs/heads/main",
            "object": {"type": "commit", "sha": B},
        }
        self.pr: dict[str, Any] = {
            "number": 17,
            "state": "open",
            "draft": False,
            "mergeable": True,
            "merge_commit_sha": N,
            "user": {"login": "renovate[bot]", "type": "Bot"},
            "base": {"ref": "main", "sha": P, "repo": {"id": repo_id, "full_name": REPO}},
            "head": {
                "sha": H,
                "ref": "renovate/lock-file-maintenance",
                "repo": {"id": repo_id, "full_name": REPO},
            },
        }
        self.responses["pulls/17"] = self.pr
        self.responses[f"compare/{P}...{B}"] = {"status": "ahead", "merge_base_commit": {"sha": P}}
        for sha in (X, N):
            self.responses[f"git/commits/{sha}"] = {
                "sha": sha,
                "parents": [{"sha": B}, {"sha": H}],
                "tree": {"sha": TREE},
            }
        self.manifest = json.dumps(
            {
                "schema": 1,
                "interface": 1,
                "repository": "Strukturpiloten/boxferry",
                "revision": C,
                "policy": POLICY_PATH,
            }
        ).encode()
        self.base_files = {
            ".github/automation.json": self.manifest,
            ".github/workflows/ci.yml": CALLER,
            POLICY_PATH: b'{"schema":2}',
            "Cargo.lock": b"before",
        }
        self.files(B, self.base_files)
        old_manifest = json.loads(self.manifest)
        old_manifest["revision"] = OLD_AUTHORITY
        self.files(
            P,
            dict(
                self.base_files,
                **{
                    ".github/automation.json": json.dumps(old_manifest).encode(),
                },
            ),
        )
        self.files(X, dict(self.base_files, **{"Cargo.lock": b"after"}))
        # The source branch legitimately predates today's protected CI adoption.
        self.files(
            M, {"Cargo.lock": b"before", ".github/workflows/ci.yml": b"old admitted workflow"}
        )
        self.files(
            H, {"Cargo.lock": b"after", ".github/workflows/ci.yml": b"old admitted workflow"}
        )
        owned = {
            "sha": H,
            "author": {"login": "renovate[bot]", "type": "Bot"},
            "committer": {"login": "renovate[bot]", "type": "Bot"},
        }
        self.responses[f"commits/{H}"] = owned
        self.responses[f"compare/{B}...{H}"] = {
            "base_commit": {"sha": B},
            "merge_base_commit": {"sha": M},
            "status": "diverged",
            "ahead_by": 1,
            "total_commits": 1,
            "commits": [owned],
            "files": [{"filename": "Cargo.lock", "status": "modified"}],
        }
        for sha in (B, H):
            self.responses[f"compare/{M}...{sha}"] = {
                "status": "ahead",
                "merge_base_commit": {"sha": M},
            }
        self.run: dict[str, Any] = {
            "id": 50,
            "run_attempt": 1,
            "workflow_id": workflow_id,
            "check_suite_id": 900,
            "name": "CI",
            "path": ".github/workflows/ci.yml",
            "head_sha": H,
            "event": "pull_request",
            "repository": {"id": repo_id, "full_name": REPO},
            "head_repository": {"id": repo_id, "full_name": REPO},
            "status": "in_progress",
            "conclusion": None,
            "pull_requests": [{"number": 17, "head": {"sha": H}, "base": {"sha": P}}],
            "referenced_workflows": [
                {"path": f"{path}@{C}", "sha": C}
                for path in (subject.PLAN_PATH, subject.READER_PATH)
            ],
        }
        self.responses["actions/runs/50"] = self.run
        self.responses["actions/runs/50/attempts/1"] = deepcopy(self.run)
        self.responses[f"actions/workflows/{workflow_id}"] = {
            "id": workflow_id,
            "path": ".github/workflows/ci.yml",
        }
        jobs = []
        for check_id, name in (
            (800, "Validation plan / Source plan"),
            (801, "Dependency eligibility / Dependency eligibility"),
        ):
            jobs.append(
                {
                    "id": check_id,
                    "name": name,
                    "workflow_name": "CI",
                    "run_id": 50,
                    "run_attempt": 1,
                    "head_sha": H,
                    "status": "in_progress",
                    "conclusion": None,
                    "check_run_url": f"https://api.github.com/repos/{REPO}/check-runs/{check_id}",
                    "steps": [
                        {
                            "name": subject.PLAN_EMITTER,
                            "number": 2,
                            "status": "completed",
                            "conclusion": "success",
                        }
                    ],
                }
            )
            self.responses[f"check-runs/{check_id}"] = {
                "id": check_id,
                "name": name,
                "head_sha": H,
                "app": {"id": 15368, "slug": "github-actions"},
                "check_suite": {"id": 900},
                "details_url": f"https://github.com/{REPO}/actions/runs/50/job/{check_id}",
                "status": "in_progress",
                "conclusion": None,
            }
        self.responses["actions/runs/50/attempts/1/jobs?per_page=100"] = {
            "total_count": 2,
            "jobs": jobs,
        }
        self.locator = {
            "schema": 1,
            "capability": subject.CAPABILITY,
            "binding_mode": subject.CAPABILITY,
            "repository": REPO,
            "run_id": 50,
            "run_attempt": 1,
            "pull_request": 17,
            "candidate_sha": X,
            "event_base_sha": P,
            "source_head_sha": H,
        }
        self.set_hint(self.locator)

    def set_hint(self, value: dict) -> None:
        raw = archive(value, subject.HINT_FILE)
        self.archives[7] = raw
        self.responses["actions/runs/50/artifacts?per_page=100"] = {
            "total_count": 1,
            "artifacts": [
                {
                    "id": 7,
                    "name": "dependency-fresh-binding-50-1",
                    "expired": False,
                    "size_in_bytes": len(raw),
                }
            ],
        }

    def get(self, suffix: str) -> dict:
        self.reads.append(suffix)
        if suffix.startswith("actions/jobs/") and suffix not in self.responses:
            identifier = int(suffix.rsplit("/", 1)[1])
            matches = [
                job
                for path, response in self.responses.items()
                if path.endswith("/jobs?per_page=100")
                for job in response.get("jobs", [])
                if job.get("id") == identifier
            ]
            if matches:
                return deepcopy(matches[0])
        return super().get(suffix)

    def step_log(self, job_id: int, step: int) -> bytes:
        value = self.responses.get(f"actions/jobs/{job_id}/steps/{step}/logs")
        if isinstance(value, bytes):
            return value
        encoded = json.dumps(self.locator, sort_keys=True, separators=(",", ":")).encode()
        digest = hashlib.sha256(encoded).hexdigest()
        marker = f"2026-12-07T16:34:35.0Z boxferry-source-plan-v1 sha256={digest}\n"
        return marker.encode()


class FreshBinding(unittest.TestCase):
    def setUp(self) -> None:
        self.api = Fixture()

    def resolve(self, **changes: object) -> subject.Binding:
        values: dict[str, Any] = {
            "candidate_sha": X,
            "implementation": C,
            "number": 17,
            "run_id": 50,
            "run_attempt": 1,
            "event_base": P,
            "now": NOW,
        }
        values.update(changes)
        return subject.resolve(self.api, **values)

    def test_exact_x_b_c_ignores_stale_event_base_and_allows_distinct_equivalent_n(self) -> None:
        self.assertEqual(
            recovery.authority(self.api, P, recovery.inventory(self.api, P))[0], OLD_AUTHORITY
        )
        self.api.reads.clear()
        binding = self.resolve()
        self.assertEqual((binding.candidate.head, binding.candidate.base), (X, B))
        self.assertEqual(binding.descriptor["event_base_sha"], P)
        self.assertEqual(binding.descriptor["proof_kind"], "evaluated-git-object")
        self.assertNotIn(f"git/trees/{P}?recursive=1", self.api.reads)
        self.assertNotEqual(X, N)
        with self.assertRaises(AdmissionError):
            validate_context(AdmissionContext("pull_request", REPO, X, C, B, X, pr_base_sha=P))

    def test_recorded_compose_and_quadlet_tuples(self) -> None:
        records = (
            (
                "Strukturpiloten/compose-lens",
                "22140c8dbf536fd606c3b7009ef85909ca078b1e",
                "474839de418619aa15679e83d33cee3a7979acc9",
                "9c4a9f59f897a7ee3c818e1c9aaa85649a84967d",
                "3c950b4c52fb422cf719e5eb88fedc43f9545e18",
                "6b377f22171889f8a0e199f4d68cc8d077fbbd6d",
                "96ba1c485c06eafbcc02be67d7eb43833863d376",
            ),
            (
                "Strukturpiloten/quadlet-lens",
                "55376ddc09dfa01b067c404d029ac4a42fc35a60",
                "28627cf20af5adc47fd8773e32afccfd6adcf852",
                "09f9f80fc0e43a0e29437b06d752c3835824e18f",
                "8a995da428eee4f99f1bd6dbd42ab2a5f2b21fe1",
                "b7f960877975b86ec814f1436bdd58d604e9f053",
                "f8391fc86048babe7abb27aca89402bea6773944",
            ),
        )
        for repository, old, base, head, tested, live, tree in records:
            with self.subTest(repository=repository):
                number, source_run = {
                    "Strukturpiloten/compose-lens": (239, 47808563162),
                    "Strukturpiloten/quadlet-lens": (197, 47808598009),
                }[repository]
                # Transport fixture remaps recorded identities onto authored inert sources.
                replacements = {
                    P: old,
                    B: base,
                    H: head,
                    X: tested,
                    N: live,
                    TREE: tree,
                    C: "79833af33f6bd48c8989ab36c3353b26c7005995",
                }
                api = Fixture()
                data = json.dumps(api.responses)
                for before, after in replacements.items():
                    data = data.replace(before, after)
                data = (
                    data.replace("actions/runs/50", f"actions/runs/{source_run}")
                    .replace('"id": 50', f'"id": {source_run}')
                    .replace('"run_id": 50', f'"run_id": {source_run}')
                    .replace('"number": 17', f'"number": {number}')
                    .replace("pulls/17", f"pulls/{number}")
                )
                api.responses = json.loads(data)
                api.repository = repository
                # Recompute blob identities after changing fixture pin bytes.
                new_c = replacements[C]
                manifest = json.loads(api.manifest)
                manifest["revision"] = new_c
                files = dict(api.base_files)
                files[".github/automation.json"] = json.dumps(manifest).encode()
                files[".github/workflows/ci.yml"] = CALLER.replace(C.encode(), new_c.encode())
                api.files(base, files)
                api.files(tested, dict(files, **{"Cargo.lock": b"after"}))
                repo_id, workflow_id = subject.IDENTITIES[repository]
                api.responses[""] = dict(api.responses[""], id=repo_id, full_name=repository)
                for run_path in (
                    f"actions/runs/{source_run}",
                    f"actions/runs/{source_run}/attempts/1",
                ):
                    run = api.responses[run_path]
                    run["workflow_id"] = workflow_id
                    for field in ("repository", "head_repository"):
                        run[field] = {"id": repo_id, "full_name": repository}
                pr = api.responses[f"pulls/{number}"]
                for field in ("base", "head"):
                    pr[field]["repo"] = {"id": repo_id, "full_name": repository}
                api.responses[f"actions/workflows/{workflow_id}"] = {
                    "id": workflow_id,
                    "path": ".github/workflows/ci.yml",
                }
                for job in api.responses[f"actions/runs/{source_run}/attempts/1/jobs?per_page=100"][
                    "jobs"
                ]:
                    job["check_run_url"] = job["check_run_url"].replace(REPO, repository)
                    api.responses[f"check-runs/{job['id']}"]["details_url"] = (
                        f"https://github.com/{repository}/actions/runs/{source_run}/job/{job['id']}"
                    )
                binding = subject.resolve(
                    api,
                    candidate_sha=tested,
                    implementation=new_c,
                    number=number,
                    run_id=source_run,
                    run_attempt=1,
                    event_base=old,
                    now=NOW,
                )
                self.assertEqual(binding.descriptor["base_sha"], base)
                self.assertEqual(binding.descriptor["candidate_sha"], tested)
                self.assertEqual(binding.descriptor["source_run_id"], source_run)

    def test_bad_parents_objects_tree_and_target_refuse(self) -> None:
        for parents in ([H, B], [B], [B, H, P], [P, H], [B, P]):
            with self.subTest(parents=parents):
                self.api = Fixture()
                self.api.responses[f"git/commits/{X}"]["parents"] = [
                    {"sha": sha} for sha in parents
                ]
                with self.assertRaises(ValueError):
                    self.resolve()
        for suffix, key, value in (
            (f"git/commits/{N}", "tree", {"sha": P}),
            ("branches/main", "protected", False),
            ("", "id", 999),
            ("", "default_branch", "release"),
        ):
            with self.subTest(suffix=suffix, key=key):
                self.api = Fixture()
                self.api.responses[suffix][key] = value
                with self.assertRaises(ValueError):
                    self.resolve()
        self.api = Fixture()
        del self.api.responses[f"git/commits/{X}"]
        with self.assertRaises(ValueError):
            self.resolve()

    def test_foreign_draft_closed_pending_source_or_authority_refuse(self) -> None:
        for key, value in (
            ("draft", True),
            ("state", "closed"),
            ("mergeable", None),
            ("mergeable", False),
        ):
            self.api = Fixture()
            self.api.pr[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.resolve()
        self.api = Fixture()
        self.api.pr["head"]["repo"]["id"] = 1
        with self.assertRaises(ValueError):
            self.resolve()
        self.api = Fixture()
        with self.assertRaises(ValueError):
            self.resolve(implementation=P)

    def test_source_can_predate_catalog_adoption_but_tested_closure_cannot_change(self) -> None:
        self.resolve()
        self.api.files(
            X, dict(self.api.base_files, **{".github/workflows/new.yml": b"arbitrary code"})
        )
        with self.assertRaisesRegex(ValueError, "closure"):
            self.resolve()

    def test_provider_run_attempt_workflow_and_registration_refuse_spoofing(self) -> None:
        for key, value in (("id", 51), ("run_attempt", 2), ("workflow_id", 9), ("head_sha", X)):
            self.api = Fixture()
            self.api.run[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.resolve()
        for reference in ([], [{"path": subject.PLAN_PATH + "@main", "sha": C}]):
            self.api = Fixture()
            self.api.run["referenced_workflows"] = reference
            with self.assertRaises(ValueError):
                self.resolve()
        self.api = Fixture()
        self.api.responses["check-runs/800"]["app"]["id"] = 999
        with self.assertRaisesRegex(ValueError, "provider"):
            self.resolve()
        self.api = Fixture()
        jobs = self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]
        jobs["jobs"].append(deepcopy(jobs["jobs"][0]))
        jobs["total_count"] += 1
        with self.assertRaisesRegex(ValueError, "unique"):
            self.resolve()

    def test_source_or_target_drift_refuses_but_equivalent_n_churn_does_not(self) -> None:
        original = self.api.get
        reads = 0

        def moving(path: str) -> dict:
            nonlocal reads
            value = original(path)
            if path == "pulls/17":
                reads += 1
                if reads > 1:
                    value["head"]["sha"] = P
            return value

        with patch.object(self.api, "get", side_effect=moving), self.assertRaises(ValueError):
            self.resolve()
        self.api = Fixture()
        self.api.pr["merge_commit_sha"] = X
        original = self.api.get

        def recomputed(path: str) -> dict:
            value = original(path)
            if path == "pulls/17":
                self.api.pr["merge_commit_sha"] = N
            return value

        with patch.object(self.api, "get", side_effect=recomputed):
            self.assertEqual(self.resolve().candidate.head, X)

    def test_all_adoption_slots_must_use_proven_b(self) -> None:
        subject.caller_shape(CALLER, C)
        successor = "9" * 40
        self.assertEqual(
            core.expected_ci_upgrade(CALLER, C, successor),
            CALLER.replace(C.encode(), successor.encode()),
        )
        for identifier, block in recovery.job_blocks(CALLER).items():
            if identifier == "validation-plan":
                continue
            changed = block.replace(
                subject.BASE_OUTPUT, "${{ github.event.pull_request.base.sha }}", 1
            )
            self.assertNotEqual(changed, block)
            with self.subTest(job=identifier), self.assertRaises(ValueError):
                subject.caller_shape(CALLER.replace(block.encode(), changed.encode()), C)

    def test_bounded_hint_arrival_wrong_identity_and_expiry(self) -> None:
        self.assertEqual(subject.hint(self.api, self.api.run), self.api.locator)
        for key, value in (
            ("schema", 2),
            ("run_id", 51),
            ("run_attempt", 2),
            ("capability", "unknown"),
            ("repository", "other/repo"),
        ):
            self.api.set_hint(dict(self.api.locator, **{key: value}))
            with self.subTest(key=key), self.assertRaises(ValueError):
                subject.hint(self.api, self.api.run)
        self.api = Fixture()
        listing = self.api.responses["actions/runs/50/artifacts?per_page=100"]
        listing["artifacts"][0]["expired"] = True
        with self.assertRaises(ValueError):
            subject.hint(self.api, self.api.run)
        self.api = Fixture()
        original = self.api.get
        count = 0

        def delayed(path: str) -> dict:
            nonlocal count
            if path.endswith("/artifacts?per_page=100"):
                count += 1
                if count == 1:
                    return {"total_count": 0, "artifacts": []}
            return original(path)

        with (
            patch.object(self.api, "get", side_effect=delayed),
            patch.object(subject.time, "sleep"),
        ):
            self.assertEqual(subject.hint(self.api, self.api.run, timeout=1), self.api.locator)

    def test_descriptor_refuses_old_n_other_run_attempt_service_and_expiry(self) -> None:
        descriptor = self.resolve().descriptor
        self.assertTrue(subject.same_descriptor(descriptor, descriptor, NOW))
        for key, value in (
            ("candidate_sha", N),
            ("base_sha", P),
            ("source_run_id", 51),
            ("source_run_attempt", 2),
            ("service_implementation_sha", P),
            ("observed_at", (NOW - timedelta(days=2)).isoformat()),
            ("capability", "unknown"),
        ):
            with self.subTest(key=key):
                try:
                    accepted = subject.same_descriptor(
                        dict(descriptor, **{key: value}), descriptor, NOW
                    )
                except ValueError:
                    accepted = False
                self.assertFalse(accepted)
        with self.assertRaises(ValueError):
            subject.same_descriptor(None, descriptor, NOW)

    def test_normal_source_cli_rejects_forged_o_before_any_api_or_code_setup(self) -> None:
        with (
            patch.dict(os.environ, {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_SHA": N}),
            patch.object(core, "GitHub") as api,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(
                subject.main(["source", "--candidate-sha", X, "--automation-sha", C]), 2
            )
            api.assert_not_called()

    def test_normal_source_and_wait_cli_use_the_same_proven_b_and_actual_x(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            event = root / "event.json"
            event.write_text(json.dumps({"pull_request": {"number": 17, "base": {"sha": P}}}))
            hint, output = root / "hint.json", root / "output"
            environment = {
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_SHA": X,
                "GITHUB_REPOSITORY": REPO,
                "GITHUB_RUN_ID": "50",
                "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_EVENT_PATH": str(event),
                "GH_TOKEN": "test",
            }
            arguments = [
                "--candidate-sha",
                X,
                "--automation-sha",
                C,
                "--policy-sha",
                B,
                "--config-path",
                POLICY_PATH,
            ]
            with (
                patch.dict(os.environ, environment),
                patch.object(core, "GitHub", return_value=self.api),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(
                    subject.main(
                        [
                            "source",
                            *arguments,
                            "--hint-output",
                            str(hint),
                            "--github-output",
                            str(output),
                        ]
                    ),
                    0,
                )
                self.assertEqual(json.loads(hint.read_text()), self.api.locator)
                self.assertIn(f"policy_sha={B}\n", output.read_text())
                with patch.object(
                    core, "wait_for_candidate", return_value={"status": "pass", "candidate_sha": X}
                ) as wait:
                    self.assertEqual(subject.main(["wait", *arguments]), 0)
                    expected = wait.call_args.kwargs["expected_binding"]
                    self.assertEqual(
                        (
                            expected["candidate_sha"],
                            expected["base_sha"],
                            expected["source_run_id"],
                        ),
                        (X, B, 50),
                    )
                with patch.object(
                    core,
                    "wait_for_candidate",
                    return_value={"status": "waiting", "candidate_sha": X},
                ):
                    self.assertEqual(subject.main(["wait", *arguments]), 1)
                for bad in (["--policy-sha", P], ["--config-path", "other.json"]):
                    self.assertEqual(subject.main(["source", *arguments, *bad]), 2)
                self.assertFalse(any(path.startswith("check-runs/") for path in self.api.reads))
        self.assertEqual(self.api.posts, [])

    def test_forged_same_tree_locator_never_approves_the_actual_x_reader(self) -> None:
        actual = self.resolve().descriptor
        self.api.files(N, dict(self.api.base_files, **{"Cargo.lock": b"after"}))
        self.api.set_hint(dict(self.api.locator, candidate_sha=N))
        with patch.object(subject, "canonical_closure"):
            located = subject.from_run(self.api, self.api.run, C, now=NOW)
        self.assertIsNotNone(located)
        assert located is not None
        self.assertEqual(located.candidate.head, N)
        self.assertFalse(subject.same_descriptor(located.descriptor, actual, NOW))

    def test_schedule_resolves_original_object_and_missing_hint_stays_refused(self) -> None:
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={H}&per_page=20"] = {
            "workflow_runs": [self.api.run]
        }
        with patch.object(subject, "canonical_closure"):
            result = subject.scheduled(self.api, self.api.pr, C, now=NOW)
        assert result is not None
        self.assertEqual(result.candidate.head, X)
        self.api.responses["actions/runs/50/artifacts?per_page=100"] = {
            "total_count": 0,
            "artifacts": [],
        }
        with self.assertRaisesRegex(ValueError, "hint has not arrived"):
            subject.scheduled(self.api, self.api.pr, C, now=NOW)

    def test_registered_source_workflow_preserves_general_and_adoption_event_mode(self) -> None:
        self.assertTrue(subject.selects_fresh(self.api, self.api.run, 17))
        self.api.locator["binding_mode"] = "event"
        self.api.locator["event_base_sha"] = B
        self.api.set_hint(self.api.locator)
        self.assertFalse(subject.selects_fresh(self.api, self.api.run, 17))

    def test_receipt_timeout_explicitly_authorizes_no_rerun(self) -> None:
        descriptor = self.resolve().descriptor
        with patch.object(core, "candidate_receipt", return_value=None):
            result = core.wait_for_candidate(
                self.api, X, C, timeout=0, expected_base_sha=B, expected_binding=descriptor
            )
        self.assertEqual(result["status"], "waiting")
        self.assertFalse(result["retry_eligible"])
        self.assertIn("does not authorize an automatic rerun", core.summary(result))
        self.assertEqual(self.api.posts, [])

    def test_exact_fresh_candidate_cannot_enter_ordinary_retry(self) -> None:
        candidate = self.resolve().candidate
        self.api.run.update(status="completed", conclusion="failure")
        # REST reports B now while the attempt's locator still identifies stale P.
        self.api.run["pull_requests"][0]["base"]["sha"] = B
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={H}&per_page=20"] = {
            "workflow_runs": [self.api.run]
        }
        from test_eligibility import install_ordinary_provider

        self.api.responses.pop("actions/runs/50/attempts/1/jobs?per_page=100")
        install_ordinary_provider(self.api, self.api.run, candidate)
        ledger: dict[str, int] = {}
        with patch.object(core, "file_bytes", return_value=CALLER):
            core.rerun_ready(self.api, candidate, ledger, "main", implementation=C)
        self.assertIn("actions/runs/50/artifacts?per_page=100", self.api.reads)
        self.assertEqual(ledger, {})
        self.assertEqual(self.api.posts, [])

    def test_ordinary_first_attempt_requires_the_exact_immutable_plan_emission(self) -> None:
        self.api.pr["merge_commit_sha"] = X
        self.api.run["pull_requests"][0]["base"]["sha"] = B
        self.api.responses["actions/runs/50/attempts/1"] = deepcopy(self.api.run)
        for parent in (B, H):
            self.api.responses[f"compare/{parent}...{X}"] = {
                "status": "ahead",
                "merge_base_commit": {"sha": parent},
            }
        job = self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]["jobs"][0]
        job.update(status="completed", conclusion="success")
        check = self.api.responses["check-runs/800"]
        check.update(status="completed", conclusion="success")
        ordinary = dict(self.api.locator, binding_mode="event", event_base_sha=B)
        self.api.set_hint(ordinary)
        locator = subject.hint(self.api, self.api.run)
        assert locator is not None
        candidate = core.pr_candidate(self.api, 17)
        with patch.object(subject, "canonical_closure"):
            # REST reports B. The genuine plan nevertheless logged the fresh X/P route.
            with self.assertRaisesRegex(core.EligibilityError, "did not emit this exact selection"):
                subject.ordinary_attempt_selection(self.api, self.api.run, 17, locator)
            self.api.locator = ordinary
            subject.ordinary_attempt_selection(self.api, self.api.run, 17, locator)
            # An authenticated original remains bound to its old candidate after the target moves.
            self.api.responses["git/ref/heads/main"]["object"]["sha"] = N
            subject.historical_event_selection(self.api, self.api.run, candidate)
            for value, error in (
                (b"", "did not emit"),
                (b"partial or unavailable", "did not emit"),
            ):
                self.api.responses["actions/jobs/800/steps/2/logs"] = value
                with self.assertRaisesRegex(core.EligibilityError, error):
                    subject.historical_event_selection(self.api, self.api.run, candidate)
            check["check_suite"]["id"] = 901
            with self.assertRaisesRegex(core.EligibilityError, "provider provenance"):
                subject.historical_event_selection(self.api, self.api.run, candidate)
        self.assertEqual(self.api.posts, [])

    def test_in_flight_provider_step_progress_keeps_immutable_plan_identity(self) -> None:
        jobs = self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"]["jobs"]
        progressed = deepcopy(jobs[0])
        progressed.update(status="completed", conclusion="success")
        progressed["steps"].append(
            {
                "number": 3,
                "name": "Upload locator",
                "status": "completed",
                "conclusion": "success",
            }
        )
        self.api.responses["actions/jobs/800"] = progressed
        self.api.responses["check-runs/800"].update(status="completed", conclusion="success")
        self.assertEqual(self.resolve().candidate.head, X)
        with self.assertRaises(core.EligibilityError):
            subject.job_provider(self.api, self.api.run, completed=True)

    def test_cached_source_closure_cannot_return_expired_proof(self) -> None:
        self.api._fresh_closure = C
        self.api.deadline = 0
        with self.assertRaises(core.ProofDeadline):
            subject.canonical_closure(self.api, C)
        self.assertEqual(self.api.reads, [])

    def test_historical_plan_contract_admits_distinct_authority_with_reviewed_emitter(self) -> None:
        path = ".github/workflows/shared-validation-plan.yml"
        workflow = (ROOT / path).read_bytes()
        runner = b"    runs-on: ubuntu-26.04\n"
        self.assertEqual(workflow.count(runner), 1)
        predecessor = workflow.replace(runner, b"    runs-on: ubuntu-24.04\n", 1)
        self.assertEqual(
            hashlib.sha256(predecessor).hexdigest(),
            "8f23dc80e9fcfbd22e38e8a77a9572e663e2d014b4b18c84996dba71909dc32d",
        )
        self.assertEqual(
            hashlib.sha256(workflow).hexdigest(),
            "23306e28f1a33606dcf6cfe8066dcfdc01cd6ed8e04a9b02b3858600d508a9e5",
        )
        canonical = API()
        canonical.files(OLD_AUTHORITY, {path: predecessor})
        canonical.files(C, {path: workflow})
        with patch.object(core, "GitHub", return_value=canonical):
            subject.historical_plan_contract(self.api, OLD_AUTHORITY)
            subject.historical_plan_contract(self.api, C)
            for label, changed in (
                ("one-byte difference", workflow + b"\n"),
                ("unreviewed runner", workflow.replace(runner, b"    runs-on: ubuntu-22.04\n")),
                (
                    "different emitter",
                    workflow.replace(subject.PLAN_EMITTER.encode(), b"Unreviewed source plan"),
                ),
            ):
                with self.subTest(label=label):
                    self.assertNotEqual(changed, workflow)
                    canonical.files(B, {path: changed})
                    with self.assertRaisesRegex(
                        core.EligibilityError, "emitter contract is unsupported"
                    ):
                        subject.historical_plan_contract(self.api, B)

    def test_service_evaluates_x_and_persists_exact_new_descriptor_without_retry(self) -> None:
        self.api.pr["merge_commit_sha"] = X
        self.api.responses["actions/runs/100"] = {
            "id": 100,
            "run_attempt": 1,
            "event": "workflow_run",
            "path": core.WORKFLOW_PATH,
            "head_branch": "main",
            "head_sha": B,
            "repository": {"full_name": REPO},
            "referenced_workflows": [{"path": f"{core.SHARED_WORKFLOW_PATH}@{C}", "sha": C}],
        }
        self.api.responses[f"compare/{B}...main"] = {"status": "identical"}
        self.api.files("main", {".github/workflows/ci.yml": CALLER})
        first = dict(self.api.run, referenced_workflows=[])
        original_get = self.api.get
        observed_source = []

        def late_get(path: str) -> dict:
            if path == "actions/runs/50":
                observed_source.append(path)
                if len(observed_source) == 1:
                    return first
            return original_get(path)

        context = SimpleNamespace(
            previous=None,
            retry_accounting=None,
            claim_observer=None,
            frontier={
                "protocol": 1,
                "authority": False,
                "fence": None,
                "service_created_at": NOW.isoformat(),
                "pending": [],
            },
            can_effect=False,
        )

        def evaluation(
            api: core.GitHub, candidate: core.Candidate, state: dict, now: datetime
        ) -> dict:
            self.assertEqual((candidate.head, candidate.base), (X, B))
            # Recompute N during evaluation; the independently evaluated object stays X.
            self.api.pr["merge_commit_sha"] = N
            return {
                "status": "waiting",
                "state": {"schema_version": 1, "first_seen": {"2" * 64: now.isoformat()}},
                "candidate_sha": X,
                "base_sha": B,
                "source_head_sha": H,
                "pull_request": 17,
                "scope": "pull_request",
            }

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(core, "previous_state", return_value=None),
            patch.object(recovery, "service_context", return_value=context),
            patch.object(self.api, "get", side_effect=late_get),
            patch.object(subject, "canonical_closure"),
            patch.object(core, "evaluate", side_effect=evaluation) as evaluate,
            patch.object(
                core,
                "still_current",
                side_effect=AssertionError("fresh path must not reinterpret live N"),
            ),
            patch.object(core, "rerun_ready", side_effect=AssertionError("no retry capability")),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            payload = core.service(
                self.api,
                event_name="workflow_run",
                event={"action": "requested", "workflow_run": {"id": 50}},
                implementation=C,
                run_id=100,
                run_attempt=1,
                output=Path(temporary) / "state.json",
                now=NOW,
            )
        evaluate.assert_called_once()
        self.assertGreaterEqual(len(observed_source), 2)
        self.assertEqual(set(payload["reports"]), {X})
        self.assertEqual(payload["reports"][X]["fresh_binding"]["source_run_id"], 50)
        self.assertEqual(payload["reports"][X]["status"], "waiting")
        self.assertEqual(payload["reruns"], {})
        self.assertEqual(payload["recoveries"], {})
        self.assertEqual(len(payload["dependency_state"]["first_seen"]), 1)
        self.assertEqual([path for path, _ in self.api.posts], [f"statuses/{X}"])
        self.assertNotIn("Required CI", str(self.api.posts))
        wrong = deepcopy(payload)
        wrong["reports"][X]["fresh_binding"]["candidate_sha"] = N
        with self.assertRaises(ValueError):
            validate_state(wrong, repository=REPO, run_id=100, implementation=C, now=NOW)

    def test_unavailable_fresh_callback_preserves_existing_fence_without_effects(self) -> None:
        self.api.responses["actions/runs/100"] = {
            "id": 100,
            "run_attempt": 1,
            "event": "workflow_run",
            "path": core.WORKFLOW_PATH,
            "head_branch": "main",
            "head_sha": B,
            "repository": {"full_name": REPO},
            "referenced_workflows": [{"path": f"{core.SHARED_WORKFLOW_PATH}@{C}", "sha": C}],
        }
        self.api.responses[f"compare/{B}...main"] = {"status": "identical"}
        context = SimpleNamespace(
            previous=None,
            retry_accounting=None,
            claim_observer=None,
            frontier={
                "protocol": 1,
                "authority": False,
                "fence": "earlier effect outcome is unknown",
                "service_created_at": NOW.isoformat(),
                "pending": [],
            },
            can_effect=False,
        )
        cases = (
            (None, True, "locator arrival window elapsed"),
            (self.api.locator, None, "binding refused"),
            (dict(self.api.locator, binding_mode=[]), True, "binding refused"),
            (dict(self.api.locator, binding_mode={}), True, "binding refused"),
        )
        for locator, mergeable, reason in cases:
            if locator is None:
                self.api.responses["actions/runs/50/artifacts?per_page=100"] = {
                    "artifacts": [],
                    "total_count": 0,
                }
            else:
                self.api.set_hint(locator)
            self.api.pr["mergeable"] = mergeable
            with (
                self.subTest(reason=reason),
                tempfile.TemporaryDirectory() as temporary,
                patch.object(core, "previous_state", return_value=None),
                patch.object(recovery, "service_context", return_value=context),
                patch.object(core, "evaluate", side_effect=AssertionError("no located candidate")),
                patch.object(recovery, "probe_retained") as retained,
                contextlib.redirect_stderr(io.StringIO()),
            ):
                payload = core.service(
                    self.api,
                    event_name="workflow_run",
                    event={"action": "completed", "workflow_run": {"id": 50}},
                    implementation=C,
                    run_id=100,
                    run_attempt=1,
                    output=Path(temporary) / "state.json",
                    now=NOW,
                )
                retained.assert_not_called()
                self.assertEqual(
                    json.loads((Path(temporary) / "state.json").read_text())["recovery_frontier"],
                    context.frontier,
                )
                self.assertEqual(payload["reports"], {})
                self.assertEqual(len(payload["deferred_candidates"]), 1)
                self.assertIn(reason, payload["deferred_candidates"][0]["reason"])
                self.assertEqual(payload["recovery_frontier"], context.frontier)
                self.assertEqual(payload["reruns"], {})
                self.assertEqual(payload["recoveries"], {})
                self.assertEqual(self.api.posts, [])

    def test_normal_receipt_reader_requires_new_descriptor_and_exact_run(self) -> None:
        binding = self.resolve()
        report = {
            "status": "pass",
            "candidate_sha": X,
            "base_sha": B,
            "fresh_binding": binding.descriptor,
        }
        self.api.responses[f"commits/{X}/statuses?per_page=100"] = [
            {
                "context": subject.status_context(binding.descriptor),
                "target_url": f"https://github.com/{REPO}/actions/runs/100",
                "creator": {"login": "github-actions[bot]"},
                "state": "success",
            }
        ]
        self.api.responses["actions/runs/100"] = {
            "id": 100,
            "run_attempt": 1,
            "repository": {"full_name": REPO},
            "status": "completed",
            "conclusion": "success",
        }
        with (
            patch.object(core, "trusted_run", return_value=True),
            patch.object(core, "run_artifact", return_value={}) as acquire,
            patch.object(
                core,
                "validate_state",
                return_value={
                    "run_attempt": 1,
                    "reports": {X: report},
                    "observed_at": NOW.isoformat(),
                },
            ),
        ):

            def read() -> dict | None:
                return core.candidate_receipt(
                    self.api,
                    X,
                    C,
                    "main",
                    NOW,
                    expected_base_sha=B,
                    expected_binding=binding.descriptor,
                    require_explicit_live_artifact=True,
                )

            self.assertEqual(read(), report)
            self.assertTrue(acquire.call_args.kwargs["require_explicit_live_artifact"])
            status = self.api.responses[f"commits/{X}/statuses?per_page=100"][0]
            status["context"] = core.STATUS_CONTEXT
            self.assertIsNone(read())
            status["context"] = subject.status_context(binding.descriptor)
            report["fresh_binding"] = dict(binding.descriptor, source_run_id=51)
            self.assertIsNone(read())
            del report["fresh_binding"]
            with self.assertRaises(ValueError):
                read()

    def test_authenticated_completed_service_and_artifact_are_mandatory(self) -> None:
        binding = self.resolve()
        report = {
            "status": "pass",
            "candidate_sha": X,
            "base_sha": B,
            "source_head_sha": H,
            "pull_request": 17,
            "scope": "pull_request",
            "fresh_binding": binding.descriptor,
        }
        service = {
            "id": 100,
            "run_attempt": 1,
            "repository": {"full_name": REPO},
            "event": "workflow_run",
            "path": core.WORKFLOW_PATH,
            "head_branch": "main",
            "head_sha": B,
            "status": "completed",
            "conclusion": "success",
            "referenced_workflows": [{"path": f"{core.SHARED_WORKFLOW_PATH}@{C}", "sha": C}],
        }
        self.api.responses["actions/runs/100"] = service
        self.api.responses[f"compare/{B}...main"] = {"status": "identical"}
        self.api.responses[f"commits/{X}/statuses?per_page=100"] = [
            {
                "context": subject.status_context(binding.descriptor),
                "target_url": f"https://github.com/{REPO}/actions/runs/100",
                "creator": {"login": "github-actions[bot]"},
                "state": "success",
            }
        ]
        payload = {
            "schema": 1,
            "repository": REPO,
            "workflow_path": core.WORKFLOW_PATH,
            "run_id": 100,
            "run_attempt": 1,
            "implementation_revision": C,
            "observed_at": NOW.isoformat(),
            "dependency_state": {"schema_version": 1, "first_seen": {}},
            "reruns": {},
            "reports": {X: report},
        }
        raw = archive(payload, core.STATE_FILE)
        self.api.archives[8] = raw
        listing = {
            "total_count": 1,
            "artifacts": [
                {"id": 8, "name": core.ARTIFACT_NAME, "expired": False, "size_in_bytes": len(raw)}
            ],
        }
        self.api.responses["actions/runs/100/artifacts?per_page=100"] = listing

        def read() -> dict | None:
            return core.candidate_receipt(
                self.api,
                X,
                C,
                "main",
                NOW,
                expected_base_sha=B,
                expected_binding=binding.descriptor,
                require_explicit_live_artifact=True,
            )

        self.assertEqual(read(), report)
        for key, value in (
            ("status", "in_progress"),
            ("conclusion", "failure"),
            ("conclusion", "cancelled"),
            ("id", 101),
            ("run_attempt", 2),
        ):
            with self.subTest(key=key, value=value):
                self.api.responses["actions/runs/100"] = dict(service, **{key: value})
                self.assertIsNone(read())
        self.api.responses["actions/runs/100"] = service
        listing["artifacts"][0]["expired"] = True
        with self.assertRaises(ValueError):
            read()
        listing["artifacts"][0]["expired"] = False
        report["fresh_binding"] = dict(binding.descriptor, source_run_id=51)
        self.api.archives[8] = archive(payload, core.STATE_FILE)
        self.assertIsNone(read())

    def test_plan_and_genuine_gate_independently_bind_b_x_and_image_outcome(self) -> None:
        jobs = ["rust", "dependencies", "api", "devcontainer-validation", "lockfile-release-age"]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / "policy.json"
            config.write_text(
                json.dumps(
                    {
                        "schema": 2,
                        "repository": REPO,
                        "jobs": jobs,
                        "profile_jobs": {"prose": jobs, "executable-docs": jobs},
                        "public_documentation_root": "docs/public/",
                        "full_documentation_roots": [],
                        "executable_documentation_roots": [],
                        "executable_documentation_paths": [],
                        "documentation_examples_manifest": None,
                        "local_commands": {
                            name: [["true"]] for name in ("prose", "executable-docs", "full")
                        },
                    }
                )
            )
            policy = load_policy(config)
            with (
                patch("boxferry_ci.planner.git_text", return_value=str(root)),
                patch("boxferry_ci.planner.regular_contents", return_value=config.read_bytes()),
            ):
                plan = make_plan(
                    root,
                    policy,
                    event="pull_request",
                    base_sha=B,
                    head_sha=H,
                    tested_sha=X,
                    policy_sha=B,
                    force_full=True,
                )
                with self.assertRaises(ContractError):
                    make_plan(
                        root,
                        policy,
                        event="pull_request",
                        base_sha=B,
                        head_sha=H,
                        tested_sha=X,
                        policy_sha=P,
                        force_full=True,
                    )
            comparison = Comparison("pull_request", B, H, X)
            needs = {job: {"result": "success", "outputs": {"candidate_sha": X}} for job in jobs}
            needs["validation-plan"] = {"result": "success"}
            verify_devcontainer_gate(plan, needs, policy, comparison, expected_plan=plan)
            with self.assertRaises(ContractError):
                verify_devcontainer_gate(
                    dict(plan, base_sha=P), needs, policy, comparison, expected_plan=plan
                )
            for job in jobs:
                changed = dict(needs, **{job: {"result": "failure"}})
                with self.subTest(job=job), self.assertRaises(ContractError):
                    verify_devcontainer_gate(plan, changed, policy, comparison, expected_plan=plan)
            changed = dict(
                needs,
                **{
                    "devcontainer-validation": {
                        "result": "success",
                        "outputs": {"candidate_sha": N},
                    }
                },
            )
            with self.assertRaises(ContractError):
                verify_devcontainer_gate(plan, changed, policy, comparison, expected_plan=plan)

    def test_canonical_source_closure_rejects_modified_helpers_without_importing_them(self) -> None:
        canonical = API()
        paths = set(recovery.READER_CLOSURE) | set(subject.EXTRA_CLOSURE)
        files = {path: (ROOT / path).read_bytes() for path in paths}
        canonical.files(C, files)
        with patch.object(core, "GitHub", return_value=canonical) as constructor:
            subject.canonical_closure(self.api, C)
            constructor.assert_called_with("Strukturpiloten/boxferry", self.api.token)
            path = "automation/src/boxferry_ci/fresh_binding.py"
            files[path] = b"raise AssertionError('candidate-selected helper executed')\n"
            canonical.files(C, files)
            self.api._fresh_closure = None
            with self.assertRaisesRegex(ValueError, "closure"):
                subject.canonical_closure(self.api, C)

    def test_canonical_source_closure_requires_locked_baseline_admission_helper(self) -> None:
        helper = "automation/src/boxferry_ci/private_api_delta.py"
        self.assertIn(helper, recovery.READER_CLOSURE)
        paths = set(recovery.READER_CLOSURE) | set(subject.EXTRA_CLOSURE)
        original = {path: (ROOT / path).read_bytes() for path in paths}
        for change in ("matching", "missing", "mismatched"):
            with self.subTest(change=change):
                files = original.copy()
                if change == "missing":
                    del files[helper]
                elif change == "mismatched":
                    files[helper] += b"\n# different immutable helper\n"
                canonical = API()
                canonical.files(C, files)
                self.api._fresh_closure = None
                with patch.object(core, "GitHub", return_value=canonical):
                    if change == "matching":
                        subject.canonical_closure(self.api, C)
                        self.assertEqual(self.api._fresh_closure, C)
                    else:
                        with self.assertRaises(ValueError):
                            subject.canonical_closure(self.api, C)
                        self.assertIsNone(self.api._fresh_closure)

    def test_inline_bootstrap_precedes_all_selected_code_and_is_identical_in_reader(self) -> None:
        plan = (ROOT / ".github/workflows/shared-validation-plan.yml").read_text()
        reader = (ROOT / ".github/workflows/shared-dependency-wait.yml").read_text()

        def script(data: str) -> str:
            return "\n".join(
                line[10:]
                for line in data.split("          python3 -I - <<'PY_BOOTSTRAP'\n", 1)[1]
                .split("          PY_BOOTSTRAP\n", 1)[0]
                .splitlines()
            )

        self.assertEqual(script(plan), script(reader))
        self.assertEqual(
            script(plan) + "\n", (ROOT / "automation/bootstrap/fresh-source.py.txt").read_text()
        )
        for workflow in (plan, reader):
            self.assertLess(
                workflow.index("PY_BOOTSTRAP"), workflow.index("uses: actions/checkout@")
            )
            self.assertNotIn(": write", workflow)
        source = script(plan)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output"
            event_path = Path(temporary) / "event.json"
            event_path.write_text(json.dumps({"pull_request": self.api.pr}))
            environment = {
                "GITHUB_REPOSITORY": REPO,
                "GITHUB_SHA": X,
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_RUN_ID": "50",
                "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_OUTPUT": str(output),
                "GITHUB_EVENT_PATH": str(event_path),
                "CANDIDATE_SHA": X,
                "AUTOMATION_SHA": C,
                "POLICY_SHA": B,
                "BINDING_MODE": subject.CAPABILITY,
                "GH_TOKEN": "test",
            }

            def remote(request: Request, timeout: int) -> io.BytesIO:
                path = request.full_url.removeprefix(
                    f"https://api.github.com/repos/{REPO}"
                ).removeprefix("/")
                self.assertNotEqual(request.full_url, f"https://api.github.com/repos/{REPO}/")
                if path.startswith("git/blobs/"):
                    object_id = path.rsplit("/", 1)[1]
                    for content in self.api.base_files.values():
                        from test_recovery import blob

                        if blob(content) == object_id:
                            return io.BytesIO(
                                json.dumps(
                                    {
                                        "size": len(content),
                                        "encoding": "base64",
                                        "content": base64.b64encode(content).decode(),
                                    }
                                ).encode()
                            )
                    raise AssertionError("unknown blob")
                return io.BytesIO(json.dumps(self.api.get(path)).encode())

            with (
                patch.dict(os.environ, environment),
                patch("urllib.request.OpenerDirector.open", side_effect=remote),
            ):
                exec(compile(source, "<immutable-inline-bootstrap>", "exec"), {})
                self.assertEqual(
                    output.read_text(),
                    f"policy_sha={B}\nautomation_sha={C}\nbinding_mode={subject.CAPABILITY}\n",
                )
                output.unlink()
                self.api.run["referenced_workflows"][0]["path"] = subject.PLAN_PATH + "@main"
                with self.assertRaises(SystemExit):
                    exec(compile(source, "<immutable-inline-bootstrap>", "exec"), {})
                self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
