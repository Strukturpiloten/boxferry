"""Model exact provider reads for prospective no-action caller migrations."""

import base64
import contextlib
import hashlib
import io
import json
import tempfile
import time
import unittest
from copy import deepcopy
from datetime import datetime
from email.message import Message
from functools import partial
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request

from test_eligibility_merged_queue import FIXTURE, NOW, B, C, MergedAPI, N

from boxferry_ci import caller_transition as transition
from boxferry_ci import eligibility as core
from boxferry_ci import fresh_binding, recovery

FIXTURES = Path(__file__).parent / "fixtures"
EVIDENCE = json.loads((FIXTURES / "eligibility-queue-race/caller-transition.json").read_bytes())
QUADLET = EVIDENCE["quadlet_233"]
BEFORE_PIN = EVIDENCE["peer_template"]["before_implementation"].encode()
PIN = EVIDENCE["peer_template"]["implementation"].encode()
CALLER = ".github/workflows/ci.yml"
COMPANION = "scripts/test-automation-contract.py"
MANIFEST = ".github/automation.json"
POLICY = "scripts/validation-policy.json"
BEFORE = (FIXTURES / "fresh-pr-consumers/quadlet-lens.yml.txt").read_bytes()
AFTER = (FIXTURES / "eligibility-queue-race/quadlet-reviewed-successor.yml.txt").read_bytes()
WAITER = "Dependency eligibility / Dependency eligibility"
RECEIPT_STEP = "Read the exact candidate receipt under A's policy"
TREE_PATHS = {B: f"git/trees/{'a' * 40}?recursive=1", N: f"git/trees/{'b' * 40}?recursive=1"}


def contents(raw: bytes) -> dict[str, Any]:
    return {
        "type": "file",
        "size": len(raw),
        "encoding": "base64",
        "content": base64.b64encode(raw).decode(),
    }


def second(clock: str) -> str:
    return f"2026-11-23T{clock}Z"


class TransitionAPI(MergedAPI):
    def __init__(self) -> None:
        super().__init__()
        self.reads: list[str] = []
        self.readbacks: dict[tuple[str, int], dict[str, Any]] = {}
        self.redirect_failure: str | None = None
        self.redirects = 0
        repository_id, workflow_id = fresh_binding.IDENTITIES[self.repository]
        reviewed = transition.TRANSITIONS[self.repository]
        identity = {"id": repository_id, "full_name": self.repository}
        self.responses[""] |= identity | {"owner": {"id": fresh_binding.OWNER_ID}}
        self.responses["branches/main"] = {"name": "main", "protected": True}
        for run in (self.source, self.current, self.responses[f"actions/runs/{self.publisher}"]):
            run.update(repository=identity, head_repository=identity)
        for side in ("base", "head"):
            self.responses["pulls/209"][side]["repo"] = identity
        self.source.update(workflow_id=workflow_id, check_suite_id=501)
        self.source["referenced_workflows"].append(
            {"path": f"{fresh_binding.PLAN_PATH}@{C}", "sha": C}
        )
        self.registration = "actions/workflows/dependency-eligibility.yml"
        self.responses[self.registration] = {
            "id": reviewed.listener_id,
            "name": self.current["name"],
            "path": core.WORKFLOW_PATH,
            "state": "active",
        }
        self.current["workflow_id"] = reviewed.listener_id
        run = self.responses[f"actions/runs/{self.publisher}"]
        run.update(workflow_id=reviewed.listener_id, run_started_at=run["created_at"])
        self.listing = f"actions/runs/{self.publisher}/artifacts?per_page=100"
        artifact = self.responses[self.listing]["artifacts"][0]
        artifact.update(
            created_at=second("07:51:38"),
            updated_at=second("07:51:38"),
            expires_at="2026-12-23T07:51:38Z",
            workflow_run={
                "id": self.publisher,
                "repository_id": repository_id,
                "head_repository_id": repository_id,
                "head_branch": "main",
                "head_sha": B,
            },
        )
        self.exact_archive = f"actions/artifacts/{artifact['id']}"
        self.responses[self.exact_archive] = deepcopy(artifact)
        listener = b"name: Dependency eligibility service\n"
        self.responses[f"contents/{core.WORKFLOW_PATH}?ref={B}"] = contents(listener)
        stable = {
            core.WORKFLOW_PATH: listener,
            **{
                path: base64.b64decode(self.responses[f"contents/{path}?ref={B}"]["content"])
                for path in (MANIFEST, POLICY)
            },
        }
        self.responses[f"git/commits/{N}"]["verification"] = {"verified": True, "reason": "valid"}
        self.responses[f"git/commits/{B}"] = {"sha": B}
        for revision, caller, pin, companion in (
            (B, BEFORE, BEFORE_PIN, QUADLET["companion_blob"]),
            (N, AFTER, PIN, EVIDENCE["peer_template"]["successor_companion_blob"]),
        ):
            caller = caller.replace(pin, C.encode())
            self.responses[f"contents/{CALLER}?ref={revision}"] = contents(caller)
            files = {
                path: transition.blob(raw) for path, raw in (stable | {CALLER: caller}).items()
            }
            files[COMPANION] = ("100755", companion)
            path = TREE_PATHS[revision]
            sha = path.split("/")[2].split("?")[0]
            self.responses[f"git/commits/{revision}"]["tree"] = {"sha": sha}
            self.responses[path] = {
                "sha": sha,
                "truncated": False,
                "tree": [
                    {"path": path, "mode": mode, "type": "blob", "sha": oid}
                    for path, (mode, oid) in files.items()
                ],
            }

        self.attempt = f"actions/runs/{self.source['id']}/attempts/1/jobs?per_page=100"
        self.responses[self.attempt] = {"total_count": 2, "jobs": []}
        self.add_job(
            601,
            WAITER,
            second("07:51:20"),
            second("07:51:47"),
            [
                {
                    "name": RECEIPT_STEP,
                    "number": 16,
                    "status": "completed",
                    "conclusion": "success",
                    "started_at": second("07:51:25"),
                    "completed_at": second("07:51:44"),
                }
            ],
        )
        self.add_job(602, "Required CI", second("08:03:10"), second("08:03:15"), [])

        self.previous.update(
            scan_cursor=37,
            reruns={"c" * 40: 101},
            ordinary_subjects={"d" * 64: 101},
            recoveries={
                "e" * 64: {
                    "phase": "uncertain",
                    "kind": "retained-graph",
                    "original_run_id": 102,
                    "original_attempt": 1,
                    "prepared_service_run": 103,
                    "source_head_sha": "1" * 40,
                    "authority": C,
                    "hinted_candidate_sha": "2" * 40,
                    "hinted_base_sha": B,
                    "prepared_at": second("07:51:25"),
                },
            },
        )
        self.previous["recovery_frontier"].update(
            authority=False,
            observation_only=True,
            fence="Prior writers have unresolved spends",
            pending=[{"run_id": 104, "run_attempt": 1}],
            observation_gaps=[105, 106],
        )

    @property
    def publisher(self) -> int:
        return FIXTURE["receipt_run"]["id"]

    def add_job(
        self, identifier: int, name: str, started: str, completed: str, steps: list[dict[str, Any]]
    ) -> None:
        common = {
            "id": identifier,
            "head_sha": self.source["head_sha"],
            "name": name,
            "started_at": started,
            "completed_at": completed,
            "status": "completed",
            "conclusion": "success",
        }
        job = common | {
            "run_id": self.source["id"],
            "run_attempt": 1,
            "workflow_name": self.source["name"],
            "check_run_url": (
                f"https://api.github.com/repos/{self.repository}/check-runs/{identifier}"
            ),
            "steps": steps,
        }
        self.responses[self.attempt]["jobs"].append(job)
        self.responses[f"actions/jobs/{identifier}"] = deepcopy(job)
        self.responses[f"check-runs/{identifier}"] = common | {
            "app": {"id": 15368, "slug": "github-actions"},
            "check_suite": {"id": self.source["check_suite_id"]},
            "details_url": (
                f"https://github.com/{self.repository}/actions/runs/{self.source['id']}"
                f"/job/{identifier}"
            ),
        }

    def get(self, suffix: str) -> dict[str, Any]:
        self._charge_request()
        self.reads.append(suffix)
        key = suffix, self.reads.count(suffix)
        return deepcopy(self.readbacks[key]) if key in self.readbacks else super().get(suffix)

    def items(self, suffix: str) -> list[dict[str, Any]]:
        self._charge_request()
        self.reads.append(suffix)
        rows = super().items(suffix)
        if suffix.startswith("rules/branches/main?"):
            (queue,) = rows
            return [
                queue | {"parameters": queue["parameters"] | {"grouping_strategy": "ALLGREEN"}},
                {
                    "type": "required_status_checks",
                    "parameters": {"required_status_checks": [{"context": "Required CI"}]},
                },
            ]
        return rows

    def request(self, method: str, path: str, data: dict[str, Any] | None = None) -> object:
        assert method == "POST" and path == "/graphql" and data and "mergeQueue" in data["query"]
        self._charge_request()
        self.reads.append(path)
        key = path, self.reads.count(path)
        return (
            deepcopy(self.readbacks[key])
            if key in self.readbacks
            else super().request(method, path, data)
        )

    def artifact(self, artifact_id: int) -> bytes:
        return core.GitHub.artifact(self, artifact_id)

    def open(self, request: Request, *, timeout: float) -> io.BytesIO:
        url = request.full_url
        self.reads.append(url)
        if url.startswith(f"https://api.github.com/repos/{self.repository}/actions/artifacts/"):
            self.redirects += 1
            if self.redirects == 2:
                if self.redirect_failure == "requests":
                    self.request_limit = self.requests
                elif self.redirect_failure == "deadline":
                    self.deadline = time.monotonic() - 1
            assert request.has_header("Authorization") and timeout > 0
            headers = Message()
            headers["Location"] = f"https://artifacts.invalid/{url.split('/')[-2]}"
            raise HTTPError(url, 302, "fixture redirect", headers, None)
        assert url.startswith("https://artifacts.invalid/") and not request.has_header(
            "Authorization"
        )
        return io.BytesIO(self.archives[int(url.rsplit("/", 1)[1])])

    def post(self, suffix: str, data: dict[str, Any]) -> None:
        raise AssertionError(f"unexpected effect: {suffix}")


class CallerTransitionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.api = TransitionAPI()

    def service(
        self,
        output: Path,
        *,
        exact_event: bool = True,
        can_prepare: bool = False,
        can_effect: bool = False,
    ) -> dict[str, Any]:
        api = self.api
        run, previous = api.current, api.previous
        context = recovery.ServiceContext(
            previous,
            previous["recovery_frontier"],
            core.utc(run["created_at"]),
            run["id"],
            1,
            can_prepare,
            can_effect,
        )
        event = {"id": api.source["id"]}
        if exact_event:
            event |= {"run_attempt": 1, "head_sha": api.source["head_sha"]}
        blocked = AssertionError("unexpected candidate evaluation, report, or effect")
        with (
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
            patch.object(core, "build_opener", return_value=api),
            patch.object(core, "previous_state", return_value=previous),
            patch.object(recovery, "service_context", return_value=context),
            patch.object(core, "evaluate", side_effect=blocked),
            patch.object(core, "report_status", side_effect=blocked),
            patch.object(core, "rerun_ready", side_effect=blocked),
            patch.object(recovery, "recover", side_effect=blocked),
            patch.object(recovery, "recover_retained", side_effect=blocked),
        ):
            return core.service(
                api,
                event_name="workflow_run",
                event={"action": "completed", "workflow_run": event},
                implementation=C,
                run_id=run["id"],
                output=output,
                now=NOW,
            )

    def accepted(self, *, exact_event: bool = True) -> bytes:
        expected = deepcopy(self.api.previous)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / core.STATE_FILE
            payload = self.service(output, exact_event=exact_event)
            self.assertEqual(len(payload["no_action_candidates"]), 1)
            self.assertEqual(payload["reports"], {})
            self.assertEqual(payload["deferred_candidates"], [])
            for key in (
                "dependency_state",
                "scan_cursor",
                "reruns",
                "ordinary_subjects",
                "recoveries",
                "recovery_frontier",
            ):
                self.assertEqual(payload[key], expected[key], key)
            return output.read_bytes()

    def refused(self, message: str, *, can_prepare: bool = False, can_effect: bool = False) -> None:
        expected = deepcopy(self.api.previous)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / core.STATE_FILE
            with self.assertRaisesRegex(core.EligibilityError, message):
                self.service(output, can_prepare=can_prepare, can_effect=can_effect)
            self.assertFalse(output.exists())
        self.assertEqual(self.api.previous, expected)

    def test_exact_peer_transition_preserves_uncertainty(self) -> None:
        self.assertEqual(
            hashlib.sha256(AFTER).hexdigest(), EVIDENCE["peer_template"]["successor_sha256"]
        )
        self.accepted()
        self.assertEqual(self.api.requests, 50)
        self.assertIn(self.api.exact_archive, self.api.reads)
        self.assertIn("actions/jobs/601", self.api.reads)
        self.assertIn("check-runs/601", self.api.reads)

    def test_ordinary_completion_has_identical_bytes_and_ordered_reads(self) -> None:
        results = []
        for exact_event in (False, True):
            self.setUp()
            self.api.responses[f"contents/{CALLER}?ref={N}"] = self.api.responses[
                f"contents/{CALLER}?ref={B}"
            ]
            payload = self.accepted(exact_event=exact_event)
            self.assertEqual(self.api.requests, 27)
            self.assertNotIn(self.api.attempt, self.api.reads)
            results.append((payload, self.api.reads))
        self.assertEqual(results[0], results[1])

    def test_publisher_must_finish_before_receipt_step_at_provider_precision(self) -> None:
        for updated in ("07:51:44", "07:51:45", "07:51:43.999999"):
            with self.subTest(publisher_updated=updated):
                self.setUp()
                self.api.responses[f"actions/runs/{self.api.publisher}"]["updated_at"] = second(
                    updated
                )
                self.refused("receipt step deadline|whole-second provider")
        self.setUp()
        row = self.api.responses[self.api.listing]["artifacts"][0]
        row.update(created_at=second("07:51:45"), updated_at=second("07:51:45"))
        self.api.responses[self.api.exact_archive] = deepcopy(row)
        self.api.responses[f"actions/runs/{self.api.publisher}"]["updated_at"] = second("07:51:46")
        self.refused("receipt step deadline")

    def test_step_is_unique_successful_and_within_the_original_waiter(self) -> None:
        for fault, message in (
            ("empty inventory", "authenticated job steps are incomplete"),
            ("missing", "no unique fixed step"),
            ("duplicate name", "no unique fixed step"),
            ("duplicate number", "ambiguous number"),
            ("skipped", "unsuccessful execution"),
            ("start outside waiter", "step chronology"),
            ("equal start and end", "step chronology"),
            ("missing time", "persisted time"),
        ):
            with self.subTest(fault=fault):
                self.setUp()
                rows = self.api.responses[self.api.attempt]["jobs"][0]["steps"]
                step = rows[0]
                if fault == "empty inventory":
                    rows.clear()
                elif fault == "missing":
                    step["name"] = "Cleanup"
                elif fault == "duplicate name":
                    rows.append(step | {"number": 17})
                elif fault == "duplicate number":
                    rows.append(step | {"name": "Cleanup"})
                elif fault == "skipped":
                    step["conclusion"] = "skipped"
                elif fault == "start outside waiter":
                    step["started_at"] = second("07:51:19")
                elif fault == "equal start and end":
                    step["started_at"] = step["completed_at"]
                else:
                    step.pop("completed_at")
                self.api.responses["actions/jobs/601"]["steps"] = deepcopy(rows)
                self.refused(message)

    def test_job_and_check_must_corroborate_original_attempt(self) -> None:
        for path, field, wrong, message in (
            ("attempt", "total_count", 3, "attempt inventory is incomplete"),
            ("waiter", "id", None, "trusted job belongs"),
            ("waiter", "conclusion", "failure", "trusted job belongs"),
            ("waiter", "check_run_url", "https://example.invalid/", "no fixed repository origin"),
            ("waiter", "started_at", second("07:51:20.0000009"), "whole-second provider"),
            ("actions/jobs/601", "run_id", 9, "exact job disagrees"),
            ("actions/jobs/601", "run_attempt", 2, "exact job disagrees"),
            ("actions/jobs/601", "completed_at", second("07:51:48"), "timing disagree"),
            (
                "actions/jobs/601",
                "completed_at",
                second("07:51:47.0000009"),
                "whole-second provider",
            ),
            ("actions/jobs/601", "steps", [], "exact job disagrees"),
            ("check-runs/601", "app", {"id": 15367, "slug": "wrong-app"}, "provider provenance"),
            ("check-runs/601", "check_suite", {"id": 123}, "provider provenance"),
            ("check-runs/601", "completed_at", second("07:51:48"), "timing disagree"),
            ("check-runs/601", "completed_at", second("07:51:47.0000009"), "whole-second provider"),
            ("check-runs/601", "conclusion", "skipped", "provider provenance"),
        ):
            with self.subTest(path=path, field=field):
                self.setUp()
                attempt = self.api.responses[self.api.attempt]
                target = (
                    attempt
                    if path == "attempt"
                    else attempt["jobs"][0]
                    if path == "waiter"
                    else self.api.responses[path]
                )
                target[field] = wrong
                self.refused(message)

    def test_archive_has_one_live_digest_bound_owner_and_coherent_times(self) -> None:
        for endpoint, field, wrong, message in (
            ("list", "id", None, "artifact listing has ambiguous identities"),
            ("list", "size_in_bytes", 0, "authenticated archive metadata requires a positive size"),
            ("list", "digest", None, "authenticated digest"),
            ("list", "expired", None, "explicit current expiry"),
            ("exact", "id", 1, "artifact identity"),
            ("exact", "digest", "sha256:" + "0" * 64, "artifact identity"),
            ("exact", "expired", True, "artifact identity"),
            ("exact", "workflow_run", None, "artifact identity"),
            ("both", "created_at", None, "persisted time"),
            ("both", "created_at", second("07:51:38.0000009"), "whole-second provider"),
            ("both", "updated_at", second("07:51:37"), "receipt step deadline"),
            ("both", "expires_at", second("08:02:00"), "retention expired"),
        ):
            with self.subTest(endpoint=endpoint, field=field):
                self.setUp()
                if endpoint != "exact":
                    self.api.responses[self.api.listing]["artifacts"][0][field] = wrong
                if endpoint != "list":
                    self.api.responses[self.api.exact_archive][field] = wrong
                self.refused(message)
        for field in ("id", "repository_id", "head_repository_id", "head_branch", "head_sha"):
            with self.subTest(owner=field):
                self.setUp()
                for row in (
                    self.api.responses[self.api.listing]["artifacts"][0],
                    self.api.responses[self.api.exact_archive],
                ):
                    row["workflow_run"][field] = None
                self.refused("artifact identity or owner disagrees")
        for field in ("id", "run_attempt"):
            with self.subTest(publisher_changed=field):
                self.setUp()
                path = f"actions/runs/{self.api.publisher}"
                self.api.readbacks[path, 3] = self.api.responses[path] | {field: 2}
                self.refused("publisher moved")

    def test_archive_proof_downloads_live_bytes_even_with_a_warm_payload_cache(self) -> None:
        api = self.api
        path = f"commits/{N}/statuses?per_page=100"
        api.responses[path][0].update(id=100, created_at=second("07:51:37"))
        page = core.receipt_status_page(api.items(path))
        read = partial(
            core.verified_candidate_receipt,
            api,
            N,
            C,
            "main",
            NOW,
            expected_base_sha=B,
            expected_status_page=page,
            require_explicit_live_artifact=True,
            require_exact_attempt=True,
            strict_discovery=True,
            allow_retained=False,
        )
        artifact = api.responses[api.listing]["artifacts"][0]
        archive_id = artifact["id"]
        observation = core.ReceiptObservation()
        proofs = []

        def authenticate(
            publisher: dict[str, Any], row: dict[str, Any], observed: datetime
        ) -> None:
            self.assertEqual(publisher["id"], api.publisher)
            self.assertEqual(row, artifact)
            transition.archive_times(api, publisher, row, NOW)
            proofs.append(observed)

        with patch.object(core, "build_opener", return_value=api):
            cached = read()
            assert cached is not None
            self.assertEqual(api.redirects, 1)
            unchanged = api._candidate_archive
            self.assertIsNotNone(unchanged)

            verified = read(verify_archive=authenticate, observation=observation)
            self.assertEqual(verified, cached)
            self.assertEqual(proofs, [cached.observed_at])
            self.assertEqual(observation.outcome, "exact")
            self.assertEqual(api.redirects, 2)
            self.assertEqual(api.reads.count(api.exact_archive), 1)
            self.assertIs(api._candidate_archive, unchanged)

            with patch.dict(api.archives, {archive_id: b"replaced archive"}):
                with self.assertRaisesRegex(core.EligibilityError, "authenticated digest"):
                    read(verify_archive=authenticate, observation=observation)
            self.assertEqual(proofs, [cached.observed_at])
            self.assertNotEqual(observation.outcome, "exact")
            self.assertEqual(api.redirects, 3)
            self.assertEqual(api.reads.count(api.listing), 3)
            self.assertEqual(api.reads.count(api.exact_archive), 1)

    def test_companion_mode_and_blob_are_bound_on_both_sides(self) -> None:
        for path in TREE_PATHS.values():
            for field, wrong in (("mode", "100644"), ("sha", "0" * 40)):
                with self.subTest(tree=path, field=field):
                    self.setUp()
                    row = next(
                        row for row in self.api.responses[path]["tree"] if row["path"] == COMPANION
                    )
                    row[field] = wrong
                    kind = "mode" if field == "mode" else "blob"
                    self.refused(f"companion {kind} disagrees")

    def test_reviewed_signature_order_scope_and_registration(self) -> None:
        for fault, message in (
            ("truncated", "complete tree inventory"),
            ("unsigned", "valid signature"),
            ("wrong parent", "exact-source queue receipt"),
            ("wrong registration", "unbound workflow registration"),
            ("unknown caller", "no exact reviewed transition"),
            ("reversed callers", "no exact reviewed transition"),
            ("new path", "outside the reviewed scope"),
            ("listener drift", "outside the reviewed scope"),
            ("manifest drift", "admission authority changed"),
            ("policy drift", "policy lacks unchanged exact authority"),
        ):
            with self.subTest(fault=fault):
                self.setUp()
                responses = self.api.responses
                landed = responses[TREE_PATHS[N]]
                if fault == "truncated":
                    landed["truncated"] = True
                elif fault == "unsigned":
                    responses[f"git/commits/{N}"]["verification"]["verified"] = False
                elif fault == "wrong parent":
                    responses[f"git/commits/{N}"]["parents"] = [{"sha": "0" * 40}]
                elif fault == "wrong registration":
                    responses[self.api.registration]["id"] += 1
                elif fault == "unknown caller":
                    responses[f"contents/{CALLER}?ref={N}"] = contents(b"# unknown")
                elif fault == "reversed callers":
                    (
                        responses[f"contents/{CALLER}?ref={B}"],
                        responses[f"contents/{CALLER}?ref={N}"],
                    ) = (
                        responses[f"contents/{CALLER}?ref={N}"],
                        responses[f"contents/{CALLER}?ref={B}"],
                    )
                elif fault == "new path":
                    landed["tree"].append(
                        {
                            "path": "unexpected.txt",
                            "mode": "100644",
                            "type": "blob",
                            "sha": "a" * 40,
                        }
                    )
                elif fault == "listener drift":
                    next(row for row in landed["tree"] if row["path"] == core.WORKFLOW_PATH)[
                        "sha"
                    ] = "a" * 40
                else:
                    path = MANIFEST if fault == "manifest drift" else POLICY
                    responses[f"contents/{path}?ref={N}"] = contents(b"{}")
                self.refused(message)

    def test_final_queue_and_target_movement_refuse_without_checkpoint(self) -> None:
        self.api.readbacks["git/ref/heads/main", 2] = {
            "ref": "refs/heads/main",
            "object": {"type": "commit", "sha": B},
        }
        self.refused("lifecycle changed")
        self.setUp()
        self.api.readbacks["/graphql", 2] = {
            "data": {"repository": {"mergeQueue": {"entries": {"totalCount": 1, "nodes": [{}]}}}}
        }
        self.refused("lifecycle changed")

    def test_budgets_are_charged_at_entrance_and_zip_redirect(self) -> None:
        self.api.request_limit = 51
        self.refused("lacks remaining request budget")
        self.setUp()
        self.api.deadline = time.monotonic() + 10
        self.refused("metadata request/time budget exhausted")
        for failure in ("requests", "deadline"):
            with self.subTest(failure=failure):
                self.setUp()
                self.api.redirect_failure = failure
                self.refused("metadata request/time budget exhausted")
                self.assertEqual(self.api.redirects, 2)
                self.assertEqual(
                    sum(read.startswith("https://artifacts.invalid/") for read in self.api.reads), 1
                )

    def test_historical_failed_callback_remains_unresolved(self) -> None:
        failed = EVIDENCE["failed_podman_callback"]
        self.api.previous["recovery_frontier"]["observation_gaps"].append(failed)
        self.api.current.update(id=failed, status="completed", conclusion="failure")
        self.api.responses[f"actions/runs/{failed}"] = self.api.current
        self.refused("unbound workflow registration")
        self.assertIn(failed, self.api.previous["recovery_frontier"]["observation_gaps"])

    def test_change_requires_explicit_observation_only_with_both_effect_gates_closed(self) -> None:
        for active in ("can_prepare", "can_effect", "authority", "cutover", "not observation_only"):
            with self.subTest(active=active):
                self.setUp()
                frontier = self.api.previous["recovery_frontier"]
                if active == "authority":
                    frontier["authority"] = True
                elif active == "cutover":
                    frontier["cutover"] = "a" * 64
                elif active == "not observation_only":
                    frontier["observation_only"] = False
                self.refused(
                    "caller or policy lacks unchanged exact authority",
                    can_prepare=active == "can_prepare",
                    can_effect=active == "can_effect",
                )
                self.assertNotIn(self.api.attempt, self.api.reads)

    def test_quadlet_233_pin_changes_and_successor_are_separate_from_rebound_scope(self) -> None:
        rebound = BEFORE.replace(BEFORE_PIN, QUADLET["implementation"].encode())
        self.assertEqual(transition.blob(rebound), ("100644", QUADLET["caller_blob"]))
        template = transition.TRANSITIONS[self.api.repository]
        self.assertEqual(
            template.companions[COMPANION][0],
            (QUADLET["companion_mode"], QUADLET["companion_blob"]),
        )
        for index, raw in enumerate(
            (rebound, AFTER.replace(PIN, QUADLET["implementation"].encode()))
        ):
            normalized = raw.replace(QUADLET["implementation"].encode(), b"<automation-sha>")
            self.assertEqual(hashlib.sha256(normalized).hexdigest(), template.callers[index])
        self.api.responses[f"contents/{MANIFEST}?ref={N}"] = contents(b'{"changed": true}')
        self.refused("admission authority changed")
        self.setUp()
        self.api.previous["recovery_frontier"]["observation_gaps"].append(
            QUADLET["failed_callback"]
        )
        self.api.current.update(
            id=QUADLET["failed_callback"], status="completed", conclusion="failure"
        )
        self.api.responses[f"actions/runs/{QUADLET['failed_callback']}"] = self.api.current
        landed = QUADLET["head"]
        self.api.target = landed
        self.api.source["head_sha"] = landed
        self.api.responses[f"compare/{landed}...{landed}"] = {
            "status": "identical",
            "merge_base_commit": {"sha": landed},
        }
        successor = QUADLET["successor"]
        self.api.nodes = [
            {
                "baseCommit": {"oid": landed},
                "headCommit": {"oid": successor["tested"]},
                "pullRequest": {"number": successor["number"], "headRefOid": successor["head"]},
            }
        ]
        pr = self.api.responses["pulls/209"]
        self.api.responses[f"pulls/{successor['number']}"] = pr | {
            "number": successor["number"],
            "state": "open",
            "merged": False,
            "mergeable": None,
            "merge_commit_sha": successor["ordinary_merge"],
            "head": pr["head"] | {"sha": successor["head"]},
        }
        self.refused("unready queue PR does not match the exact source binding")
        self.assertIn(
            QUADLET["failed_callback"], self.api.previous["recovery_frontier"]["observation_gaps"]
        )
