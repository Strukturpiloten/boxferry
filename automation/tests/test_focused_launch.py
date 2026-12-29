"""Inert provider fixtures for the deferred, immutable focused CI assembly."""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import nullcontext, redirect_stdout
from copy import deepcopy
from email.message import Message
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError
from urllib.request import Request

import yaml
from focused_fixtures import IMPLEMENTATION, POLICY_INPUT, ROOT, assembled_caller, assembly

from boxferry_ci import focused_launch as launch
from boxferry_ci.distribution import DistributionError, _jobs
from boxferry_ci.focused_observation import observe, verified_path
from boxferry_ci.planner import Comparison
from boxferry_ci.policy import load_policy

BASE, TESTED, SOURCE = "b" * 40, "c" * 40, "d" * 40
REPO = {"full_name": launch.REPO, "id": launch.REPO_ID}


def git_blob(data: bytes) -> str:
    return hashlib.sha1(
        b"blob " + str(len(data)).encode() + b"\0" + data, usedforsecurity=False
    ).hexdigest()


class ProviderFixture:
    def __init__(self, event: str = "merge_group", operation: str = "plan") -> None:
        self.operation = operation
        slot = launch.SLOTS[operation]
        self.pr: dict[str, Any] = {
            "number": 17,
            "state": "open",
            "head": {"ref": "work", "sha": SOURCE, "repo": REPO},
            "base": {"ref": "main", "sha": BASE, "repo": REPO},
        }
        if event == "merge_group":
            branch, provider_head = f"gh-readonly-queue/main/pr-17-{BASE}", TESTED
            ref, parents = "refs/heads/" + branch, [BASE]
            self.event = {
                "repository": REPO,
                "action": "checks_requested",
                "merge_group": {
                    "head_ref": ref,
                    "head_sha": TESTED,
                    "base_ref": "refs/heads/main",
                    "base_sha": BASE,
                },
            }
        else:
            branch, provider_head = "work", SOURCE
            ref, parents = "refs/pull/17/merge", [BASE, SOURCE]
            self.event = {
                "repository": REPO,
                "action": "opened",
                "number": 17,
                "pull_request": self.pr,
            }
        self.env = {
            "GITHUB_SHA": TESTED,
            "GITHUB_EVENT_NAME": event,
            "GITHUB_REF": ref,
            "GITHUB_RUN_ID": "450",
            "GITHUB_RUN_ATTEMPT": "2",
            "GITHUB_REPOSITORY": launch.REPO,
            "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_JOB": "observe",
            "GITHUB_WORKFLOW_REF": f"{launch.REPO}/{launch.CALLER}@{ref}",
            "GITHUB_WORKFLOW_SHA": TESTED,
            "BOXFERRY_CI_API_PURPOSE": "development",
        }
        callee = f"{launch.REPO}/{launch.CALLEE}@{IMPLEMENTATION}"
        self.responses: dict[str, dict[str, Any]] = {
            "actions/workflows/324427239": {
                "id": 324427239,
                "path": launch.CALLER,
                "state": "active",
            },
            "actions/runs/450/attempts/2": {
                "id": 450,
                "run_attempt": 2,
                "workflow_id": 324427239,
                "path": launch.CALLER,
                "event": event,
                "head_sha": provider_head,
                "head_branch": branch,
                "status": "in_progress",
                "repository": REPO,
                "head_repository": REPO,
                "check_suite_id": 57,
                "pull_requests": [],
                "referenced_workflows": [{"path": callee, "sha": IMPLEMENTATION}],
            },
            "actions/runs/450/attempts/2/jobs?per_page=100": {
                "total_count": 1,
                "jobs": [
                    {
                        "name": f"{slot} / {launch.JOB_NAME}",
                        "id": 123,
                        "run_id": 450,
                        "run_attempt": 2,
                        "head_sha": provider_head,
                        "status": "in_progress",
                    }
                ],
            },
            "branches/main": {"name": "main", "protected": True, "commit": {"sha": BASE}},
            "pulls/17": self.pr,
        }
        files = assembly()
        caller = assembled_caller()
        manifest = {
            "repository": launch.REPO,
            "revision": IMPLEMENTATION,
            "schema": 1,
            "interface": 1,
            "policy": launch.POLICY,
        }
        self.entries = {}
        self.install(launch.CALLER, caller.encode())
        self.install(launch.MANIFEST, json.dumps(manifest).encode())
        self.install(launch.POLICY, POLICY_INPUT.read_bytes())
        self.install(launch.CALLEE, files["workflow"]().encode())
        self.install(".gitignore", b"/tmp/\n")
        self.set_tree(BASE, "1" * 40, self.entries, [])
        self.set_tree(IMPLEMENTATION, "3" * 40, self.entries, [])
        changed = {**self.entries, ".gitignore": git_blob(b"/tmp/\n# adjustment\n")}
        self.set_tree(TESTED, "2" * 40, changed, parents)

    def install(self, path: str, data: bytes) -> None:
        import base64

        oid = git_blob(data)
        self.entries[path] = oid
        self.responses[f"git/blobs/{oid}"] = {
            "sha": oid,
            "encoding": "base64",
            "size": len(data),
            "content": base64.b64encode(data).decode(),
        }

    def set_tree(self, commit: str, tree: str, entries: dict, parents: list[str]) -> None:
        self.responses[f"git/commits/{commit}"] = {
            "sha": commit,
            "tree": {"sha": tree},
            "parents": [{"sha": parent} for parent in parents],
        }
        self.responses[f"git/trees/{tree}?recursive=1"] = {
            "sha": tree,
            "truncated": False,
            "tree": [
                {"path": path, "type": "blob", "mode": "100644", "sha": oid}
                for path, oid in entries.items()
            ],
        }

    def admit(self) -> dict:
        return launch.admission(
            self.responses.__getitem__, self.env, self.event, self.operation, IMPLEMENTATION
        )

    def provider(self) -> Mock:
        provider = Mock(repository=launch.REPO)
        provider.proof_window.return_value = nullcontext()
        rules = {
            "type": "merge_queue",
            "parameters": {"max_entries_to_build": 1, "max_entries_to_merge": 1},
        }
        provider.items.return_value = [rules]
        ref = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": BASE}}
        provider.get.side_effect = [ref, deepcopy(self.pr), deepcopy(self.pr), ref]
        row = {
            "baseCommit": {"oid": BASE},
            "headCommit": {"oid": TESTED},
            "pullRequest": {"number": 17, "headRefOid": SOURCE},
        }
        provider.request.return_value = {
            "data": {
                "repository": {
                    "mergeQueue": {
                        "entries": {
                            "totalCount": 1,
                            "nodes": [row],
                        }
                    }
                }
            }
        }
        return provider


class FocusedLaunch(unittest.TestCase):
    def run_bootstrap(
        self,
        fixture: ProviderFixture,
        routes: list[str],
        *,
        response: bytes | Exception | None = None,
        local_fault: str = "",
    ) -> tuple[str, str, dict | None]:
        reader = Mock()
        replies = iter(routes)

        def open_request(request: Request, *, timeout: float) -> io.BytesIO:
            route = next(replies, None)
            assert route is not None, "unexpected request or retry"
            self.assertEqual(
                request.full_url, f"https://api.github.com/repos/{launch.REPO}/{route}"
            )
            self.assertEqual(request.get_method(), "GET")
            self.assertEqual(
                dict(request.header_items()),
                {
                    "Accept": "application/vnd.github+json",
                    "X-github-api-version": "2022-11-28",
                },
            )
            self.assertIsNone(request.data)
            self.assertTrue(0 < timeout <= 5)
            if route == routes[-1] and response is not None:
                if isinstance(response, Exception):
                    raise response
                return io.BytesIO(response)
            return io.BytesIO(json.dumps(fixture.responses[route]).encode())

        reader.open.side_effect = open_request
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            event = root / "event"
            output = root / "output"
            authority = root / "boxferry-focused-authority.json"
            if local_fault != "missing-event":
                event.write_text(json.dumps(fixture.event))
            if local_fault == "authority":
                authority.write_text("existing")
            if local_fault == "output":
                output.mkdir()
            env = {
                **fixture.env,
                "GITHUB_EVENT_PATH": str(event),
                "GITHUB_OUTPUT": str(output),
                "RUNNER_TEMP": str(root),
                "FOCUSED_OPERATION": fixture.operation,
                "FOCUSED_IMPLEMENTATION": IMPLEMENTATION,
            }
            log = io.StringIO()
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(launch, "build_opener", return_value=reader) as opener,
                redirect_stdout(log),
            ):
                self.assertIsNone(launch.bootstrap())
            self.assertEqual(reader.open.call_count, len(routes))
            for call in opener.call_args_list:
                proxy, redirect = call.args
                self.assertEqual(proxy.proxies, {})
                self.assertIs(redirect, launch.NoRedirect)
            published = output.read_text() if output.is_file() else ""
            proof = (
                json.loads(authority.read_text())
                if authority.is_file() and local_fault != "authority"
                else None
            )
            return log.getvalue(), published, proof

    def bootstrap_routes(self, fixture: ProviderFixture) -> list[str]:
        attempt = "actions/runs/450/attempts/2"
        routes = ["actions/workflows/324427239", attempt]
        if fixture.env["GITHUB_EVENT_NAME"] == "pull_request":
            routes.append("pulls/17")
        return [
            *routes,
            "branches/main",
            f"git/commits/{BASE}",
            f"git/trees/{'1' * 40}?recursive=1",
            f"git/commits/{TESTED}",
            f"git/trees/{'2' * 40}?recursive=1",
            f"git/blobs/{fixture.entries[launch.CALLER]}",
            f"git/blobs/{fixture.entries[launch.MANIFEST]}",
            f"git/commits/{IMPLEMENTATION}",
            f"git/trees/{'3' * 40}?recursive=1",
            attempt + "/jobs?per_page=100",
        ]

    def test_bootstrap_success_and_distinct_refusal_stages_on_both_events(self) -> None:
        for event in ("pull_request", "merge_group"):
            for operation in launch.SLOTS:
                with self.subTest(event=event, operation=operation):
                    fixture = ProviderFixture(event, operation)
                    routes = self.bootstrap_routes(fixture)
                    self.assertEqual(len(routes), 13 if event == "pull_request" else 12)
                    self.assertEqual(
                        self.run_bootstrap(fixture, routes),
                        ("", "admitted=true\n", fixture.admit()),
                    )
            for fault, stage, result in (
                ("missing-event", "event-file", "local-io"),
                ("unsupported", "event-identity", "identity-refused"),
                ("stale", "attempt-registration", "identity-refused"),
                ("unavailable", "protected-base", "request-unavailable"),
                ("malformed", "base-commit", "invalid-data"),
                ("oversized", "base-commit", "invalid-data"),
                ("missing-field", "tested-tree", "unknown"),
                ("wrong-job", "operation-job", "identity-refused"),
                ("authority", "authority-write", "local-io"),
                ("output", "output-write", "local-io"),
            ):
                with self.subTest(event=event, fault=fault):
                    fixture = ProviderFixture(event, "check")
                    routes = self.bootstrap_routes(fixture)
                    response = None
                    if fault == "unsupported":
                        fixture.event["action"] = "unsafe\nfixture-text"
                    elif fault == "stale":
                        fixture.responses[routes[1]]["status"] = "completed"
                        routes = routes[:2]
                    elif fault == "unavailable":
                        routes = routes[: routes.index("branches/main") + 1]
                        response = URLError("unsafe\nfixture-text")
                    elif fault in ("malformed", "oversized"):
                        routes = routes[: routes.index(f"git/commits/{BASE}") + 1]
                        response = b"unsafe\nfixture-text"
                        if fault == "oversized":
                            response = b" " * launch.MAX_BYTES + response
                    elif fault == "missing-field":
                        routes = routes[: routes.index(f"git/trees/{'2' * 40}?recursive=1") + 1]
                        del fixture.responses[routes[-1]]["truncated"]
                    elif fault == "wrong-job":
                        fixture.responses[routes[-1]]["jobs"][0]["run_attempt"] = 1
                    if fault in ("missing-event", "unsupported"):
                        routes = []
                    log, output, authority = self.run_bootstrap(
                        fixture, routes, response=response, local_fault=fault
                    )
                    self.assertEqual(
                        log,
                        f"Focused launch: event={event} operation=check "
                        f"stage={stage} result={result}\n",
                    )
                    self.assertEqual(output, "")
                    self.assertEqual(authority is not None, fault == "output")

    def test_bootstrap_reports_only_real_bounded_status_and_allowlisted_labels(self) -> None:
        for event in ("pull_request", "merge_group"):
            for code in (100, 403, 599, 99, 600, "403", True, None):
                with self.subTest(event=event, code=code):
                    fixture = ProviderFixture(event, "gate")
                    headers = Message()
                    headers["X-Private-Fixture"] = "unsafe header value"
                    error = HTTPError(
                        "https://unsafe.example.invalid/private",
                        403,
                        "unsafe\nfixture-text",
                        headers,
                        io.BytesIO(b"unsafe response body"),
                    )
                    vars(error)["code"] = code
                    log, output, authority = self.run_bootstrap(
                        fixture, self.bootstrap_routes(fixture)[:1], response=error
                    )
                    status = (
                        f" http_status={code}" if type(code) is int and 100 <= code <= 599 else ""
                    )
                    self.assertEqual(
                        log,
                        f"Focused launch: event={event} operation=gate stage=workflow-registration "
                        f"result=request-unavailable{status}\n",
                    )
                    self.assertEqual((output, authority), ("", None))
        fixture = ProviderFixture()
        fixture.env["GITHUB_EVENT_NAME"] = "unsafe\nfixture-text"
        fixture.operation = "unsafe\nfixture-text"
        self.assertEqual(
            self.run_bootstrap(fixture, []),
            (
                "Focused launch: event=unknown operation=unknown "
                "stage=event-identity result=unknown\n",
                "",
                None,
            ),
        )

    def test_bootstrap_preserves_the_request_deadline_and_does_not_retry(self) -> None:
        for event in ("pull_request", "merge_group"):
            fixture = ProviderFixture(event, "plan")
            for times, routes in (
                ((100, 122), []),
                ((100, 121, 122), self.bootstrap_routes(fixture)[:1]),
            ):
                with (
                    self.subTest(event=event, calls=len(routes)),
                    patch.object(launch, "time", Mock(monotonic=Mock(side_effect=times))),
                ):
                    self.assertEqual(
                        self.run_bootstrap(fixture, routes),
                        (
                            f"Focused launch: event={event} operation=plan "
                            "stage=workflow-registration result=request-refused\n",
                            "",
                            None,
                        ),
                    )

    def test_public_registration_transport_sends_no_credentials(self) -> None:
        response = Mock()
        response.read.return_value = b'{"id":324427239}'
        reader = Mock()
        reader.open.return_value = nullcontext(response)
        with patch.object(launch, "build_opener", return_value=reader):
            self.assertEqual(launch.PublicAPI()("actions/workflows/324427239"), {"id": 324427239})
        request = reader.open.call_args.args[0]
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(request.host, "api.github.com")
        self.assertNotIn("Authorization", dict(request.header_items()))
        self.assertIsNone(request.data)

    def test_exact_attempt_each_operation_and_live_origin(self) -> None:
        for operation in launch.SLOTS:
            for event in ("pull_request", "merge_group"):
                with self.subTest(operation=operation, event=event):
                    fixture = ProviderFixture(event, operation)
                    authority = fixture.admit()
                    with (
                        patch(
                            "boxferry_ci.focused_observation.PublicAPI",
                            return_value=fixture.responses.__getitem__,
                        ),
                        patch(
                            "boxferry_ci.focused_observation.core.GitHub",
                            return_value=fixture.provider(),
                        ) as reader,
                    ):
                        result = observe(
                            authority, "inert-fixture" if event == "merge_group" else ""
                        )
                        self.assertEqual(reader.call_count, int(event == "merge_group"))
                    assert result is not None
                    self.assertEqual(
                        (result["source"], result["job_id"], result["slot"]),
                        (SOURCE, 123, launch.SLOTS[operation]),
                    )

    def test_pr_registration_associations_cannot_conflict_with_live_pr(self) -> None:
        fixture = ProviderFixture("pull_request")
        attempt = fixture.responses["actions/runs/450/attempts/2"]
        attempt["pull_requests"] = [fixture.pr]
        self.assertEqual(fixture.admit()["source"], SOURCE)
        for invalid in ([fixture.pr, fixture.pr], [{**fixture.pr, "number": 18}]):
            attempt["pull_requests"] = invalid
            with self.assertRaises(launch.Refused):
                fixture.admit()
        attempt["pull_requests"] = []
        fixture.responses["pulls/17"] = {**fixture.pr, "number": 18}
        with self.assertRaises(launch.Refused):
            fixture.admit()

    def test_registration_is_not_slot_or_graph_proof(self) -> None:
        for fault in (
            "registration",
            "attempt",
            "pin",
            "job",
            "slot",
            "waiter binding",
            "workflow ref",
            "tree",
            "moved base",
            "denied",
        ):
            with self.subTest(fault=fault):
                fixture = ProviderFixture()
                responses = fixture.responses
                attempt = responses["actions/runs/450/attempts/2"]
                if fault == "registration":
                    responses["actions/workflows/324427239"]["state"] = "disabled_manually"
                elif fault == "attempt":
                    attempt["run_attempt"] = 1
                elif fault == "pin":
                    attempt["referenced_workflows"][0]["sha"] = SOURCE
                elif fault == "job":
                    responses["actions/runs/450/attempts/2/jobs?per_page=100"]["jobs"][0][
                        "name"
                    ] = "other"
                elif fault == "slot":
                    raw = assembled_caller()
                    fixture.install(
                        launch.CALLER, raw.replace("operation: plan", "operation: gate").encode()
                    )
                    fixture.set_tree(BASE, "1" * 40, fixture.entries, [])
                    fixture.set_tree(
                        TESTED, "2" * 40, {**fixture.entries, ".gitignore": "9" * 40}, [BASE]
                    )
                elif fault == "waiter binding":
                    raw = assembled_caller()
                    fixture.install(
                        launch.CALLER,
                        raw.replace(
                            "boxferry_admission_v2: true", "boxferry_admission_v2: false"
                        ).encode(),
                    )
                    fixture.set_tree(BASE, "1" * 40, fixture.entries, [])
                    tested_entries = {
                        **fixture.entries,
                        ".gitignore": git_blob(b"/tmp/\n# adjustment\n"),
                    }
                    fixture.set_tree(TESTED, "2" * 40, tested_entries, [BASE])
                elif fault == "workflow ref":
                    fixture.env["GITHUB_WORKFLOW_REF"] = "other"
                elif fault == "tree":
                    responses[f"git/trees/{'2' * 40}?recursive=1"]["truncated"] = True
                elif fault == "moved base":
                    responses["branches/main"]["commit"]["sha"] = SOURCE
                else:
                    with self.assertRaises(HTTPError):
                        launch.admission(
                            Mock(
                                side_effect=HTTPError(
                                    "https://api.github.com/", 429, "inert denial", Message(), None
                                )
                            ),
                            fixture.env,
                            fixture.event,
                            "plan",
                            IMPLEMENTATION,
                        )
                    continue
                with self.assertRaises(launch.Refused):
                    fixture.admit()

    def test_queue_sources_and_liveness(self) -> None:
        for fault in ("release", "empty", "duplicate", "moved", "moved entry", "denied", "rate"):
            with self.subTest(fault=fault):
                fixture = ProviderFixture()
                authority = fixture.admit()
                if fault == "release":
                    fixture.pr["head"]["ref"] = "release-plz-test"
                provider = fixture.provider()
                nodes = provider.request.return_value["data"]["repository"]["mergeQueue"][
                    "entries"
                ]["nodes"]
                if fault == "empty":
                    nodes.clear()
                elif fault == "duplicate":
                    nodes.extend(nodes[:])
                elif fault == "moved":
                    ref, first, second, _ = tuple(provider.get.side_effect)
                    provider.get.side_effect = [
                        ref,
                        first,
                        second,
                        {**ref, "object": {"type": "commit", "sha": SOURCE}},
                    ]
                elif fault == "moved entry":
                    original = provider.request.return_value
                    next_snapshot = deepcopy(original)
                    entry = next_snapshot["data"]["repository"]["mergeQueue"]["entries"]
                    entry["totalCount"], entry["nodes"] = 0, []
                    provider.request.side_effect = [original, next_snapshot]
                elif fault in {"denied", "rate"}:
                    provider.request.side_effect = launch.Refused(f"inert {fault}")
                with patch("boxferry_ci.focused_observation.core.GitHub", return_value=provider):
                    if fault in {"empty", "duplicate", "denied", "rate"}:
                        with self.assertRaises(ValueError):
                            observe(authority, "inert-fixture")
                    else:
                        self.assertIsNone(observe(authority, "inert-fixture"))

    def test_required_dependency_rejects_replayed_or_mismatched_results(self) -> None:
        fixture = ProviderFixture(operation="gate")
        with patch("boxferry_ci.focused_observation.core.GitHub", return_value=fixture.provider()):
            proof = observe(fixture.admit(), "inert-fixture")
        assert proof is not None
        policy = load_policy(POLICY_INPUT)
        comparison = Comparison("merge_group", BASE, TESTED, TESTED)
        returned = [
            proof[key] for key in ("base_tree", "tested_tree", "caller_blob", "policy_blob")
        ]
        returned.append(assembled_caller())
        with patch.dict(os.environ, fixture.env):
            for changed in (
                {},
                {"operation": "plan"},
                {"attempt": 1},
                {"tested": SOURCE},
                {"implementation": SOURCE},
            ):
                with (
                    self.subTest(changed=changed),
                    patch("boxferry_ci.focused_observation.git_text", side_effect=returned),
                ):
                    dependency = json.dumps(
                        {
                            "result": "success",
                            "outputs": {"observation": json.dumps({**proof, **changed})},
                        }
                    )
                    self.assertEqual(
                        verified_path(ROOT, policy, comparison, IMPLEMENTATION, "gate", dependency),
                        "" if changed else ".gitignore",
                    )
            for status in ("skipped", "failure", "cancelled", "missing"):
                dependency = json.dumps(
                    {"result": status, "outputs": {"observation": json.dumps(proof)}}
                )
                self.assertEqual(
                    verified_path(ROOT, policy, comparison, IMPLEMENTATION, "gate", dependency), ""
                )

    def test_isolated_assembly_and_explicit_gate_dependency(self) -> None:
        fixture = assembly()
        raw = fixture["workflow"]()
        reusable = yaml.safe_load(raw)
        steps = reusable["jobs"]["observe"]["steps"][1:]
        self.assertEqual(reusable["permissions"], {"contents": "read"})
        self.assertIn("/usr/bin/python3 -I -S", steps[0]["run"])
        self.assertNotIn("github.token", str(steps[:3]))
        self.assertIn("steps.admission.outputs.admitted", steps[1]["if"])
        self.assertIn("steps.source.outputs.verified", steps[3]["if"])
        self.assertIn("github.token", steps[3]["env"]["BOXFERRY_QUEUE_READ"])
        self.assertNotIn("${BOXFERRY_QUEUE_READ}", steps[3]["run"])
        assembled = assembled_caller()
        jobs = yaml.safe_load(assembled)["jobs"]
        self.assertEqual(jobs["pr-gate"]["name"], "Required CI")
        self.assertIn("focused-gate-origin", jobs["pr-gate"]["needs"])
        self.assertIn("lockfile-release-age", jobs["pr-gate"]["needs"])
        self.assertIn("focused-plan-origin", jobs["validation-plan"]["needs"])
        self.assertIn("focused-check-origin", jobs["documentation"]["needs"])

    def test_scoped_launcher_uses_only_the_immutable_import_and_allowed_environment(self) -> None:
        reusable = yaml.safe_load(assembly()["workflow"]())
        scoped = next(
            step for step in reusable["jobs"]["observe"]["steps"] if step.get("id") == "observe"
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            candidate = root / "candidate"
            package = root / "_focused_automation/automation/src/boxferry_ci"
            candidate.mkdir()
            package.mkdir(parents=True)
            (candidate / "sitecustomize.py").write_text("print('candidate startup')\n")
            (candidate / "boxferry_ci.py").write_text("print('candidate module')\n")
            (candidate / "uv.toml").write_text("[pip]\nno-deps = true\n")
            (package / "__init__.py").touch()
            (package / "focused_observation.py").write_text(
                "import os, sys\n"
                "def hosted():\n"
                "    assert set(os.environ) == {'BOXFERRY_QUEUE_READ', 'FOCUSED_OPERATION'}\n"
                "    assert os.environ.pop('BOXFERRY_QUEUE_READ') == 'inert-fixture'\n"
                "    assert 'inert-fixture' not in sys.argv\n"
                "    print('immutable fixture')\n"
            )
            result = subprocess.run(
                ("/bin/bash", "-c", scoped["run"]),
                env={
                    "GITHUB_WORKSPACE": directory,
                    "BOXFERRY_QUEUE_READ": "inert-fixture",
                    "FOCUSED_OPERATION": "plan",
                    "PYTHONPATH": str(candidate),
                    "PYTHONHOME": str(candidate),
                    "UV_CONFIG_FILE": str(candidate / "uv.toml"),
                    "HTTPS_PROXY": "http://inert.invalid",
                },
                cwd=root,
                capture_output=True,
                check=True,
                text=True,
            )
            self.assertEqual(result.stdout, "immutable fixture\n")
            self.assertEqual(result.stderr, "")

    def test_main_observers_complete_inertly_and_admit_distribution(self) -> None:
        workflow = yaml.safe_load(assembly()["workflow"]())
        observer = workflow["jobs"]["observe"]
        inert, admission, checkout, verify_source, scoped = observer["steps"]
        main = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
        self.assertEqual(inert["if"], main)
        self.assertEqual(inert["run"], ":")
        self.assertNotIn("env", inert)
        self.assertNotIn("id", inert)
        self.assertEqual(
            admission["if"],
            "github.event_name == 'pull_request' || github.event_name == 'merge_group'",
        )
        for step in (checkout, verify_source):
            self.assertEqual(step["if"], "steps.admission.outputs.admitted == 'true'")
        self.assertEqual(scoped["if"], "steps.source.outputs.verified == 'true'")
        self.assertEqual(
            observer["outputs"], {"observation": "${{ steps.observe.outputs.observation }}"}
        )
        self.assertEqual(
            subprocess.run(
                ("/bin/bash", "-c", inert["run"]), env={}, capture_output=True, check=True
            ).stdout,
            b"",
        )

        installed = yaml.safe_load((ROOT / launch.CALLER).read_text())["jobs"]
        jobs = (
            installed
            if installed.keys() & launch.SLOTS.values()
            else yaml.safe_load(assembled_caller())["jobs"]
        )
        names = []
        for slot in launch.SLOTS.values():
            spec = jobs[slot]
            self.assertIn(f"({main}) ||", spec["if"])
            self.assertEqual(spec["permissions"], {"contents": "read"})
            names.append(f"{spec['name']} / {observer['name']}")
        source = {"id": 450, "run_attempt": 2, "head_sha": TESTED}
        other_names = [
            spec.get("name", name)
            for name, spec in jobs.items()
            if name not in launch.SLOTS.values()
        ]
        rows = [
            {
                "name": name,
                "run_id": 450,
                "run_attempt": 2,
                "head_sha": TESTED,
                "status": "completed",
                "conclusion": "success",
            }
            for name in (*names, *other_names)
        ]
        provider = Mock()
        provider.get.return_value = {"jobs": rows, "total_count": len(rows)}
        _jobs(provider, source)
        provider.get.assert_called_once_with("actions/runs/450/attempts/2/jobs?per_page=100")
        for row in rows[: len(names)]:
            for conclusion in ("skipped", "failure"):
                with self.subTest(slot=row["name"], conclusion=conclusion):
                    with (
                        patch.dict(row, {"conclusion": conclusion}),
                        self.assertRaisesRegex(
                            DistributionError, "every current-attempt main CI job must succeed"
                        ),
                    ):
                        _jobs(provider, source)
