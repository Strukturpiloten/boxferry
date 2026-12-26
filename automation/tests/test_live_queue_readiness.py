"""Model the #387 and #759 provider race with their exact tested identities."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from email.message import Message
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.request import Request

from test_recovery import CheckpointAPI

from boxferry_ci import eligibility as core
from boxferry_ci import queue_tree, release
from boxferry_ci.eligibility import GitHub

PIN = "79833af33f6bd48c8989ab36c3353b26c7005995"
REPOSITORY = "Strukturpiloten/boxferry"
OTHER = "f" * 40


@dataclass(frozen=True)
class Incident:
    number: int
    run: int
    writer: int
    base: str
    tested: str
    source: str
    stale_merge: str
    title: str
    observed: str


INCIDENTS = (
    Incident(
        387,
        49158210844,
        49158213978,
        "3a83ed570c3842563af8de5f61aadd40aec26211",
        "5cdc337eb440d089d55f567b5d6fec6de19f0634",
        "a13e5ace12f4ceee9f27052029e018069cda4f36",
        "77435072ed2e44e50cae25be4f9accc8e689aa4c",
        "Update Rust to v1.100.1",
        "2026-12-13T20:14:00Z",
    ),
    Incident(
        759,
        49172297500,
        49172300138,
        "a5ad899cef6d8187f846816ff0bc63b0f653ae53",
        "c1fcf5023e2958cdf40d1e21de411604ab4c22db",
        "482d845e2fb568740ac69247fa6433d069f90b10",
        "992eb2454b49e0808ba7a240581212268ddb5cf5",
        "Update Strukturpiloten/boxferry digest to 3a83ed5",
        "2026-12-13T22:25:23Z",
    ),
)


class Clock:
    def __init__(self) -> None:
        self.now = 10.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class Model(CheckpointAPI):
    """Inert provider. Only the exact incident identities are retained observations."""

    def __init__(self, incident: Incident, *states: object) -> None:
        super().__init__()
        self.repository = REPOSITORY
        self.incident = incident
        self.clock = Clock()
        self.deadline = 490
        self.floor = core.utc("2026-12-04T04:19:08Z")
        self.target = incident.base
        self.nodes = [
            {
                "baseCommit": {"oid": incident.base},
                "headCommit": {"oid": incident.tested},
                "pullRequest": {"number": incident.number, "headRefOid": incident.source},
            }
        ]
        self.rules: list[dict[str, Any]] = [
            {
                "type": "merge_queue",
                "parameters": {
                    "max_entries_to_build": 1,
                    "max_entries_to_merge": 1,
                    "grouping_strategy": "ALLGREEN",
                },
            }
        ]
        self.pull: dict[str, Any] = {
            "number": incident.number,
            "state": "open",
            "merge_commit_sha": incident.stale_merge,
            "base": {"ref": "main", "sha": incident.base, "repo": {"full_name": REPOSITORY}},
            "head": {"sha": incident.source, "repo": {"full_name": REPOSITORY}},
            "title": incident.title,
            "user": {"login": "renovate[bot]", "type": "Bot"},
        }
        self.states = states
        self.reads = 0
        self.read_paths: list[str] = []
        self.after_read: Callable[[Model, int], None] | None = None
        self.now = core.utc(incident.observed)
        previous = self.writer(incident.writer - 1, self.now - timedelta(minutes=1))
        previous.update(status="completed", conclusion="success")
        self.add(
            previous,
            {
                "schema": 1,
                "repository": REPOSITORY,
                "workflow_path": core.WORKFLOW_PATH,
                "implementation_revision": PIN,
                "run_id": previous["id"],
                "run_attempt": 1,
                "observed_at": previous["created_at"],
                "dependency_state": {"schema_version": 1, "first_seen": {}},
                "reruns": {},
                "recoveries": {},
                "reports": {},
                "scan_cursor": 0,
                "recovery_frontier": {
                    "protocol": 1,
                    "floor": self.floor.isoformat(),
                    "service_created_at": previous["created_at"],
                    "authority": True,
                    "fence": "modeled prior unresolved history",
                    "pending": [],
                    "predecessor_run_id": None,
                },
            },
        )
        self.add(self.writer(incident.writer, self.now))
        self.responses[""] = {"default_branch": "main"}
        self.responses[f"actions/runs/{incident.run}"] = {
            "id": incident.run,
            "event": "merge_group",
            "run_attempt": 1,
            "repository": {"full_name": REPOSITORY},
            "head_repository": {"full_name": REPOSITORY},
            "name": "CI",
            "path": ".github/workflows/ci.yml",
            "head_sha": incident.tested,
            "status": "in_progress",
        }
        self.responses[f"compare/{incident.base}...main"] = {"status": "identical"}
        self.responses[f"compare/{incident.base}...{incident.tested}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": incident.base},
        }

    def writer(self, identifier: int, created: datetime) -> dict[str, Any]:
        return {
            "id": identifier,
            "run_number": 2 if identifier == self.incident.writer else 1,
            "run_attempt": 1,
            "event": "workflow_run",
            "path": core.WORKFLOW_PATH,
            "repository": {"full_name": REPOSITORY},
            "head_sha": self.incident.base,
            "head_branch": "main",
            "created_at": created.isoformat(),
            "status": "in_progress",
            "conclusion": None,
            "referenced_workflows": [{"path": f"{core.SHARED_WORKFLOW_PATH}@{PIN}", "sha": PIN}],
        }

    def pull_response(self) -> dict[str, Any]:
        self.reads += 1
        shape = self.states[min(self.reads - 1, len(self.states) - 1)]
        pull = deepcopy(self.pull)
        if isinstance(shape, dict):
            pull.update(deepcopy(shape))
        else:
            pull["mergeable"] = shape
        if self.after_read is not None:
            self.after_read(self, self.reads)
        return pull

    def get(self, suffix: str) -> dict[str, Any]:
        self._charge_request()
        self.read_paths.append(suffix)
        if suffix == f"pulls/{self.incident.number}":
            return self.pull_response()
        if suffix == "git/ref/heads/main":
            return {"ref": "refs/heads/main", "object": {"type": "commit", "sha": self.target}}
        if suffix == f"git/commits/{PIN}":
            return {"sha": PIN, "committer": {"date": self.floor.isoformat()}}
        if suffix.startswith("actions/workflows/dependency-eligibility.yml/runs?"):
            if "status=success" in suffix:
                return {
                    "total_count": 1,
                    "workflow_runs": [deepcopy(self.runs[self.incident.writer - 1])],
                }
        return super().get(suffix)

    def items(self, suffix: str) -> list[dict[str, Any]]:
        self._charge_request()
        if suffix == "rules/branches/main?per_page=100&page=1":
            return deepcopy(self.rules)
        return super().items(suffix)

    def request(self, method: str, path: str, data: dict[str, Any] | None = None) -> object:
        self._charge_request()
        if method == "GET" and path == f"/repos/{REPOSITORY}/git/commits/{PIN}":
            return {"sha": PIN, "committer": {"date": self.floor.isoformat()}}
        if method == "POST" and path == "/graphql":
            assert data is not None and "mergeQueue(" in data["query"]
            return self.queue_response()
        raise AssertionError((method, path))

    def queue_response(self) -> dict[str, Any]:
        return {
            "data": {
                "repository": {
                    "mergeQueue": {
                        "entries": {
                            "totalCount": len(self.nodes),
                            "nodes": deepcopy(self.nodes),
                        }
                    }
                }
            }
        }

    def post(self, suffix: str, data: dict[str, Any]) -> None:
        # A modeled status is the only allowed write in a ready test.
        assert suffix == f"statuses/{self.incident.tested}"
        super().post(suffix, data)

    def time(self) -> contextlib.AbstractContextManager[Any]:
        return patch.object(core, "time", self.clock)

    def classify(self) -> tuple[int, str, list[str]]:
        error = io.StringIO()
        data = {
            "GITHUB_EVENT_NAME": "merge_group",
            "GITHUB_REPOSITORY": REPOSITORY,
            "GH_TOKEN": "fixture",
        }
        with (
            self.time(),
            patch.dict(os.environ, data),
            patch.object(core, "GitHub", return_value=self),
            patch.object(release, "verify_bindings"),
            patch.object(release, "write_outputs") as outputs,
            contextlib.redirect_stderr(error),
        ):
            try:
                status = release.main(
                    [
                        "classify-queue",
                        "--repository-root",
                        ".",
                        "--candidate-sha",
                        self.incident.tested,
                        "--automation-sha",
                        PIN,
                        "--queue-base-sha",
                        self.incident.base,
                        "--default-branch",
                        "main",
                    ]
                )
            except SystemExit as refused:
                assert isinstance(refused.code, int)
                status = refused.code
        return (
            status,
            error.getvalue(),
            [call.args[0]["release_type"] for call in outputs.call_args_list],
        )

    def service(self, output: Path, *, action: str = "requested") -> dict[str, Any]:
        with (
            self.time(),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            return core.service(
                self,
                event_name="workflow_run",
                event={"action": action, "workflow_run": {"id": self.incident.run}},
                implementation=PIN,
                run_id=self.incident.writer,
                run_attempt=1,
                output=output,
                now=self.now,
            )


class MetadataResponse(io.BytesIO):
    def __init__(self, value: object, read_hook: Callable[[], bytes | None]) -> None:
        super().__init__(json.dumps(value).encode())
        self.read_hook = read_hook

    def read(self, size: int | None = -1, /) -> bytes:
        replacement = self.read_hook()
        if replacement is not None:
            return replacement
        return super().read(size)


class TransportModel(Model):
    """Route live queue observations through the real client and an inert opener."""

    on_read: Callable[[TransportModel, str, float], bytes | None] | None = None
    target_url = f"/repos/{REPOSITORY}/git/ref/heads/main"
    rules_url = f"/repos/{REPOSITORY}/rules/branches/main?per_page=100&page=1"

    def __init__(self, incident: Incident, *states: object) -> None:
        super().__init__(incident, *states)
        self.opened: list[str] = []

    @property
    def pull_url(self) -> str:
        return f"/repos/{REPOSITORY}/pulls/{self.incident.number}"

    def open(self, request: Request, timeout: float) -> MetadataResponse:
        self.opened.append(request.selector)
        value: object
        if request.selector == self.pull_url:
            assert request.get_method() == "GET"
            value = self.pull_response()
        elif request.selector == self.target_url:
            assert request.get_method() == "GET"
            value = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": self.target}}
        elif request.selector == self.rules_url:
            assert request.get_method() == "GET"
            value = self.rules
        else:
            assert request.selector == "/graphql" and request.get_method() == "POST"
            assert isinstance(request.data, bytes) and b"mergeQueue(" in request.data
            value = self.queue_response()
        hook = self.on_read
        return MetadataResponse(
            value, lambda: None if hook is None else hook(self, request.selector, timeout)
        )

    def get(self, suffix: str) -> dict[str, Any]:
        if suffix in (f"pulls/{self.incident.number}", "git/ref/heads/main"):
            return GitHub.get(self, suffix)
        if suffix.startswith("actions/workflows/dependency-eligibility.yml/runs?") and (
            "status=success" in suffix
        ):
            self._charge_request()
            successful = [run for run in self.runs.values() if run["conclusion"] == "success"]
            return {
                "total_count": len(successful),
                "workflow_runs": sorted(
                    deepcopy(successful), key=lambda run: run["created_at"], reverse=True
                ),
            }
        return super().get(suffix)

    def items(self, suffix: str) -> list[dict[str, Any]]:
        if suffix == "rules/branches/main?per_page=100&page=1":
            return GitHub.items(self, suffix)
        return super().items(suffix)

    def request(self, method: str, path: str, data: dict[str, Any] | None = None) -> object:
        if path in {self.pull_url, self.target_url, self.rules_url, "/graphql"}:
            return GitHub.request(self, method, path, data)
        return super().request(method, path, data)


def pass_report(
    _api: core.GitHub, candidate: core.Candidate, state: dict[str, Any], _now: datetime
) -> dict[str, Any]:
    return {
        "status": "pass",
        "candidate_sha": candidate.head,
        "base_sha": candidate.base,
        "source_head_sha": candidate.source_head,
        "pull_request": candidate.number,
        "scope": candidate.scope,
        "state": state,
    }


class LiveQueueReadinessTests(unittest.TestCase):
    def setUp(self) -> None:
        tree = patch.object(queue_tree, "verify_queue_tree")
        self.tree = tree.start()
        self.addCleanup(tree.stop)
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.output = Path(self.directory.name) / core.STATE_FILE

    def resolve(self, api: Model) -> core.Candidate:
        with api.time():
            return core.queue_candidate(api, api.incident.tested, "main", wait_for_pending=True)

    def test_both_incidents_transient_semver_and_ready_no_wait(self) -> None:
        for incident in INCIDENTS:
            with self.subTest(pr=incident.number):
                transient = Model(incident, None, True)
                ready = Model(incident, True)
                for api in (transient, ready):
                    self.tree.reset_mock()
                    self.assertEqual(api.classify(), (0, "", [""]))
                    self.assertEqual(self.tree.call_count, 2)
                    self.assertEqual(api.posts, [])
                    self.assertNotIn(f"git/commits/{incident.stale_merge}", api.read_paths)
                self.assertEqual(transient.clock.sleeps, [1])
                self.assertEqual(ready.clock.sleeps, [])
                self.assertEqual(transient.requests - ready.requests, 5)

    def test_second_proof_and_closed_read_do_not_get_another_wait(self) -> None:
        for sequence in ((None, True, None), (None, True, True, True, None)):
            with self.subTest(sequence=sequence):
                api = Model(INCIDENTS[1], *sequence)
                status, error, outputs = api.classify()
                self.assertNotEqual(status, 0)
                self.assertIn("computing", error)
                self.assertEqual(outputs, [])
                self.assertEqual(api.clock.sleeps, [1])
                self.assertEqual(api.posts, [])

    def test_second_readiness_reread_can_finish_the_single_window(self) -> None:
        api = Model(INCIDENTS[1], None, None, True)
        self.assertEqual(api.classify(), (0, "", [""]))
        self.assertEqual(api.clock.sleeps, [1, 1])
        self.assertEqual(self.tree.call_count, 2)
        self.assertEqual(api.posts, [])

    def test_persistent_wait_is_bounded_and_never_proves_tree(self) -> None:
        api = Model(INCIDENTS[1], None)
        with self.assertRaises(core.CandidateComputationPending):
            self.resolve(api)
        self.assertEqual(api.clock.sleeps, [1, 1])
        self.assertEqual(api.reads, 3)
        self.assertEqual(api.requests, 14)
        self.tree.assert_not_called()
        self.assertEqual(api.posts, [])

    def test_invalid_or_drifting_pr_denies(self) -> None:
        incident = INCIDENTS[1]
        for bad in (
            {},
            False,
            "unknown",
            {"state": "closed"},
            {"number": 123},
            {"head": {"sha": incident.source, "repo": {"full_name": "foreign"}}},
            {"head": {"sha": OTHER, "repo": {"full_name": REPOSITORY}}, "mergeable": None},
            {"base": {"ref": "other", "repo": {"full_name": REPOSITORY}}},
            {"user": {"login": "maintainer", "type": "User"}, "mergeable": True},
            {"title": "feat!: changed while waiting", "mergeable": None},
            {"merge_commit_sha": "invalid", "mergeable": None},
        ):
            with self.subTest(metadata=bad):
                api = Model(incident, None, bad)
                with self.assertRaises(core.EligibilityError):
                    self.resolve(api)
                self.assertEqual(api.reads, 2)
                self.assertEqual(api.clock.sleeps, [1])
                self.assertEqual(api.posts, [])
        self.tree.assert_not_called()

    def test_snapshot_drift_during_wait_denies(self) -> None:
        for field in ("queue", "rule", "target"):
            with self.subTest(field=field):
                api = Model(INCIDENTS[1], None, True)

                def mutate(model: Model, reads: int, field: str = field) -> None:
                    if reads != 2:
                        return
                    if field == "queue":
                        model.nodes.clear()
                    elif field == "rule":
                        model.rules[0]["parameters"]["grouping_strategy"] = "changed"
                    else:
                        model.target = OTHER

                api.after_read = mutate
                with self.assertRaisesRegex(core.EligibilityError, "pending queue"):
                    self.resolve(api)
                self.assertEqual(api.clock.sleeps, [1])
                self.assertEqual(api.posts, [])
        self.tree.assert_not_called()

    def test_exhaustion_denies_without_extending_budgets(self) -> None:
        for deadline, request_limit, failure in (
            (40.5, 500, core.CandidateComputationPending),
            (490, 8, core.EligibilityError),
        ):
            with self.subTest(deadline=deadline, requests=request_limit):
                api = Model(INCIDENTS[1], None, True)
                api.deadline, api.request_limit = deadline, request_limit
                with self.assertRaises(failure) as raised:
                    self.resolve(api)
                self.assertIs(type(raised.exception), failure)
                self.assertEqual((api.deadline, api.request_limit), (deadline, request_limit))
                self.assertEqual(api.posts, [])
        self.tree.assert_not_called()

    def test_transport_child_expiry_writes_exact_deferral_and_no_observer_gap(self) -> None:
        incident = INCIDENTS[1]
        for mode in ("late-response", "late-pending", "read-timeout", "wrapped-timeout"):
            with self.subTest(mode=mode):
                api = TransportModel(incident, None, None if mode == "late-pending" else True)
                prior = api.runs[incident.writer - 1]
                prior_state = core.decode_artifact(api.artifact(prior["id"] + 10000))
                ages = {"ab" * 32: prior["created_at"]}
                prior_state["dependency_state"]["first_seen"] = ages
                api.add(prior, prior_state)

                def expire(
                    api: TransportModel, path: str, timeout: float, mode: str = mode
                ) -> None:
                    if path != api.pull_url or api.reads != 2:
                        return
                    self.assertEqual(timeout, 4)
                    api.clock.now += timeout
                    if mode == "read-timeout":
                        raise TimeoutError("modeled socket read")
                    if mode == "wrapped-timeout":
                        raise URLError(TimeoutError("modeled urllib socket timeout"))

                api.on_read = expire
                self.tree.reset_mock()
                with (
                    patch.object(core, "build_opener", return_value=api),
                    patch.object(core, "evaluate") as evaluate,
                    patch.object(core, "_resolution_guard", wraps=core._resolution_guard) as guard,
                ):
                    result = api.service(self.output)
                evaluate.assert_not_called()
                self.tree.assert_not_called()
                guard.assert_called_once_with(
                    "queue-readiness-window-expired", source_pr_number=759
                )
                self.assertEqual(api.clock.sleeps, [1])
                self.assertEqual((api.deadline, api.request_limit), (490, 500))
                self.assertEqual(api.posts, [])
                self.assertEqual(json.loads(self.output.read_text()), result)
                self.assertEqual(result["reports"], {})
                self.assertEqual(result["dependency_state"]["first_seen"], ages)
                self.assertEqual(result["reruns"], {})
                self.assertEqual(result["recoveries"], {})
                self.assertEqual(
                    result["recovery_frontier"]["fence"], prior_state["recovery_frontier"]["fence"]
                )
                (deferral,) = result["deferred_candidates"]
                self.assertEqual(deferral["pull_request"], incident.number)
                self.assertEqual(deferral["source_head_sha"], incident.tested)
                self.assertEqual(deferral["source_run_id"], incident.run)
                self.assertIn("optional queue readiness window expired", deferral["reason"])

                later = TransportModel(
                    replace(
                        incident,
                        writer=incident.writer + 1,
                        observed=(api.now + timedelta(minutes=2)).isoformat(),
                    ),
                    True,
                )
                later.add(prior, prior_state)
                requested = api.writer(incident.writer, api.now)
                requested.update(status="completed", conclusion="success")
                later.add(requested, result)
                later.responses[f"actions/runs/{incident.run}"].update(
                    status="completed", conclusion="success"
                )
                with (
                    patch.object(core, "build_opener", return_value=later),
                    patch.object(core, "evaluate", side_effect=pass_report),
                ):
                    observed = later.service(self.output, action="completed")
                self.assertEqual(later.clock.sleeps, [])
                self.assertEqual(observed["dependency_state"]["first_seen"], ages)
                self.assertNotIn(
                    incident.writer, observed["recovery_frontier"].get("observation_gaps", [])
                )
                self.assertEqual(set(observed["reports"]), {incident.tested})
                self.assertEqual(len(later.posts), 1)
                self.assertEqual(self.tree.call_count, 2)

    def test_transport_keeps_outer_deadline_and_request_exhaustion_fatal(self) -> None:
        for limit, advance, error in (
            (500, 479, core.ProofDeadline),
            (7, 4, core.ProofDeadline),
            (500, 479, core.ClippedSocketTimeout),
            (7, 4, core.ClippedSocketTimeout),
        ):
            with self.subTest(limit=limit, error=error):
                api = TransportModel(INCIDENTS[1], None, True)
                api.request_limit = limit

                def expire(
                    api: TransportModel,
                    path: str,
                    timeout: float,
                    advance: int = advance,
                    error: type[core.EligibilityError] = error,
                ) -> None:
                    if path == api.pull_url and api.reads == 2:
                        self.assertEqual(timeout, 4)
                        api.clock.now += advance
                        if error is core.ClippedSocketTimeout:
                            raise TimeoutError("modeled late socket timeout")

                api.on_read = expire
                with (
                    patch.object(core, "build_opener", return_value=api),
                    self.assertRaises(error),
                ):
                    self.resolve(api)
                self.assertEqual((api.deadline, api.request_limit), (490, limit))
                self.assertEqual(api.posts, [])
        self.tree.assert_not_called()

    def test_real_transport_keeps_early_timeout_and_provider_errors_fatal(self) -> None:
        for error, message in (
            (TimeoutError("early"), "transport failed"),
            (URLError(TimeoutError("early")), "transport failed"),
            (ConnectionResetError("at boundary"), "transport failed"),
            (HTTPError("https://api.github.com", 503, "unavailable", Message(), None), "HTTP 503"),
            (None, "not valid JSON"),
        ):
            with self.subTest(error=type(error).__name__):
                api = TransportModel(INCIDENTS[1], None, True)

                def fail(
                    api: TransportModel,
                    path: str,
                    timeout: float,
                    error: Exception | None = error,
                ) -> bytes | None:
                    if path != api.pull_url or api.reads != 2:
                        return None
                    if isinstance(error, ConnectionResetError | HTTPError):
                        api.clock.now += timeout
                    if error is not None:
                        raise error
                    return b"{"

                api.on_read = fail
                with (
                    patch.object(core, "build_opener", return_value=api),
                    self.assertRaisesRegex(core.EligibilityError, message) as refusal,
                ):
                    api.service(self.output)
                self.assertNotIsInstance(refusal.exception, core.CandidateComputationPending)
                self.assertFalse(self.output.exists())
                self.assertEqual(api.posts, [])
                self.assertEqual((api.deadline, api.request_limit), (490, 500))
        self.tree.assert_not_called()

    def test_buffered_refusals_survive_before_at_and_after_the_child_cutoff(self) -> None:
        incident = INCIDENTS[1]
        api = TransportModel(incident, None, True)
        cases = (
            (api.pull_url, b"{", "not valid JSON"),
            (api.pull_url, b"[]", "must be an object"),
            (api.pull_url, b" " * (core.MAX_JSON_BYTES + 1), "exceeds its size budget"),
            (
                api.pull_url,
                json.dumps({**api.pull, "mergeable": True, "title": "feat!: changed"}).encode(),
                "source/author/title changed",
            ),
            (
                api.pull_url,
                json.dumps(
                    {
                        **api.pull,
                        "mergeable": None,
                        "head": {"sha": OTHER, "repo": {"full_name": REPOSITORY}},
                    }
                ).encode(),
                "source/author/title changed",
            ),
            (
                api.target_url,
                json.dumps(
                    {
                        "ref": "refs/heads/main",
                        "object": {"sha": OTHER, "type": "commit"},
                    }
                ).encode(),
                "target changed",
            ),
            (
                api.rules_url,
                json.dumps([*api.rules, {"type": "required_signatures"}]).encode(),
                "protection changed",
            ),
            (
                "/graphql",
                b'{"data":{"repository":{"mergeQueue":{"entries":{"totalCount":0,"nodes":[]}}}}}',
                "composition changed",
            ),
            (
                "/graphql",
                b'{"errors":[{"type":"FORBIDDEN","path":["repository","mergeQueue"]}]}',
                "FORBIDDEN",
            ),
        )
        for path, body, message in cases:
            for offset in (-0.001, 0, 0.001):
                with self.subTest(path=path, message=message, offset=offset):
                    api = TransportModel(incident, None, True)
                    witness: list[int] = []

                    def receive(
                        api: TransportModel,
                        selector: str,
                        timeout: float,
                        path: str = path,
                        body: bytes = body,
                        offset: float = offset,
                        witness: list[int] = witness,
                    ) -> bytes | None:
                        if selector == path and api.reads == 2:
                            self.assertEqual((api.deadline, timeout), (15, 4))
                            api.clock.now = api.deadline + offset
                            witness.append(len(api.opened))
                            return body
                        return None

                    api.on_read = receive
                    with (
                        patch.object(core, "build_opener", return_value=api),
                        patch.object(core, "evaluate") as evaluate,
                        self.assertRaisesRegex(core.EligibilityError, message) as refusal,
                    ):
                        api.service(self.output)
                    evaluate.assert_not_called()
                    self.assertNotIsInstance(refusal.exception, core.CandidateComputationPending)
                    self.assertEqual(witness, [len(api.opened)])
                    self.assertFalse(self.output.exists())
                    self.assertEqual((api.deadline, api.request_limit), (490, 500))
                    self.assertIsNone(api._queue_reply_deadline)
                    self.assertEqual(api.posts, [])
        self.tree.assert_not_called()

    def test_cutoff_during_json_decode_checks_refusal_without_accepting_ready(self) -> None:
        loads = json.loads
        expected = {
            "title": "source/author/title changed",
            "malformed": "not valid JSON",
            "ready": "optional queue readiness window expired",
            "parent": "budget exhausted",
            "last-request": "budget exhausted",
        }
        for outcome, message in expected.items():
            for classifier in (False, True):
                with self.subTest(outcome=outcome, classifier=classifier):
                    api = TransportModel(INCIDENTS[1], None, True)
                    witness: list[int] = []

                    def finish_decode(
                        value: object,
                        outcome: str = outcome,
                        api: TransportModel = api,
                        witness: list[int] = witness,
                    ) -> object:
                        if api.reads != 2 or not isinstance(value, dict) or "title" not in value:
                            return value
                        self.assertEqual(api.clock.now, 11)
                        self.assertEqual(api.deadline, 15)
                        witness.append(len(api.opened))
                        api.clock.now = 490 if outcome == "parent" else 15
                        if outcome == "last-request":
                            api.request_limit = api.requests
                        if outcome in ("title", "parent", "last-request"):
                            value["title"] = "feat!: parse finished with drift"
                        if outcome == "malformed":
                            raise ValueError("modeled decoder refusal")
                        return value

                    self.output.unlink(missing_ok=True)
                    with (
                        patch.object(core, "build_opener", return_value=api),
                        patch.object(
                            core.json,
                            "loads",
                            side_effect=lambda *args, finish=finish_decode, **options: finish(
                                loads(*args, **options)
                            ),
                        ),
                    ):
                        if classifier:
                            status, error, outputs = api.classify()
                            self.assertNotEqual(status, 0)
                            self.assertIn(message, error)
                            if outcome != "ready":
                                self.assertNotIn("optional queue readiness window expired", error)
                            self.assertEqual(outputs, [])
                        elif outcome == "ready":
                            result = api.service(self.output)
                            self.assertEqual(result["reports"], {})
                            self.assertIn(message, result["deferred_candidates"][0]["reason"])
                            self.assertTrue(self.output.is_file())
                        else:
                            with self.assertRaisesRegex(core.EligibilityError, message) as refusal:
                                api.service(self.output)
                            self.assertNotIsInstance(
                                refusal.exception, core.CandidateComputationPending
                            )
                            self.assertFalse(self.output.exists())
                    self.assertEqual(api.posts, [])
                    self.assertEqual(witness, [len(api.opened)])
                    self.assertEqual(api.deadline, 490)
                    self.assertIsNone(api._queue_reply_deadline)
        self.tree.assert_not_called()

    def test_semver_transport_ready_boundary_and_later_expirations(self) -> None:
        for phase in ("on-time", "optional-membership", "second-proof"):
            with self.subTest(phase=phase):
                api = TransportModel(INCIDENTS[1], None, True)
                self.tree.reset_mock()

                def expire(
                    api: TransportModel, path: str, timeout: float, phase: str = phase
                ) -> None:
                    if phase == "on-time" and path == api.pull_url and api.reads == 2:
                        api.clock.now += timeout - 0.001
                    if phase == "optional-membership" and path == "/graphql" and api.reads == 2:
                        api.clock.now += timeout
                    if phase == "second-proof" and path == api.pull_url and api.reads == 5:
                        api.clock.now = api.deadline

                api.on_read = expire
                with patch.object(core, "build_opener", return_value=api):
                    status, error, outputs = api.classify()
                if phase == "on-time":
                    self.assertEqual((status, error, outputs), (0, "", [""]))
                    self.assertEqual(self.tree.call_count, 2)
                elif phase == "optional-membership":
                    self.assertNotEqual(status, 0)
                    self.assertIn("optional queue readiness window expired", error)
                    self.assertEqual(outputs, [])
                    self.tree.assert_not_called()
                else:
                    self.assertNotEqual(status, 0)
                    self.assertIn("budget exhausted", error)
                    self.assertNotIn("optional queue readiness window expired", error)
                    self.assertEqual(outputs, [])
                    self.tree.assert_called_once()
                self.assertEqual(api.posts, [])
                self.assertEqual(api.clock.sleeps, [1])

    def test_no_wait_with_marker_legacy_fallback_or_ambiguous_source(self) -> None:
        incident = INCIDENTS[1]
        for marker in (incident.source, incident.stale_merge, incident.tested):
            with self.subTest(marker=marker):
                api = Model(incident, None, True)
                api.nodes[0]["headCommit"]["oid"] = marker
                if marker == incident.tested:
                    api.nodes.append(deepcopy(api.nodes[0]))
                with self.assertRaises(core.EligibilityError):
                    self.resolve(api)
                self.assertEqual(api.clock.sleeps, [])
                self.assertEqual(api.posts, [])
        marker_as_tested = replace(incident, tested=incident.source)
        api = Model(marker_as_tested, None, True)
        with self.assertRaises(core.CandidateComputationPending):
            self.resolve(api)
        self.assertEqual(api.clock.sleeps, [])
        self.tree.assert_not_called()

    def test_tree_mismatch_and_final_pr_drift_still_refuse(self) -> None:
        api = Model(INCIDENTS[1], None, True)
        self.tree.side_effect = queue_tree.QueueTreeError("independent tree mismatch")
        with self.assertRaisesRegex(core.EligibilityError, "tree mismatch"):
            self.resolve(api)
        self.tree.side_effect = None
        api = Model(INCIDENTS[1], None, True, {"title": "changed", "mergeable": True})
        with self.assertRaisesRegex(core.EligibilityError, "title changed"):
            self.resolve(api)
        self.assertEqual(api.posts, [])

    def test_writer_requests_only_publish_one_ready_exact_status(self) -> None:
        for incident in INCIDENTS:
            for states, action, reports in (
                ((None, True), "requested", 1),
                ((None,), "requested", 0),
                ((None, True), "completed", 0),
                ((None, True, True, None), "requested", 0),
            ):
                with (
                    self.subTest(pr=incident.number, states=states, action=action),
                    patch.object(core, "evaluate", side_effect=pass_report) as evaluate,
                ):
                    api = Model(incident, *states)
                    result = api.service(self.output, action=action)
                    self.assertEqual(len(result["reports"]), reports)
                    self.assertEqual(len(api.posts), reports)
                    self.assertEqual(result["reruns"], {})
                    self.assertEqual(result["recoveries"], {})
                    self.assertTrue(result["recovery_frontier"]["fence"])
                    if reports:
                        self.assertEqual(evaluate.call_args.args[1].head, incident.tested)
                        self.assertEqual(result["reports"][incident.tested]["scope"], "merge_group")
                    elif states in ((None,), (None, True)):
                        evaluate.assert_not_called()

    def test_queue_receipt_needs_completed_writer_and_exact_candidate_base(self) -> None:
        api = Model(INCIDENTS[1], None, True)
        incident = api.incident
        with patch.object(core, "evaluate", side_effect=pass_report):
            payload = api.service(self.output)

        def receipt(tested: str, base: str) -> dict[str, Any] | None:
            with api.time():
                return core.candidate_receipt(
                    api, tested, PIN, "main", api.now, expected_base_sha=base
                )

        self.assertIsNone(receipt(incident.tested, incident.base))
        completed = api.writer(incident.writer, api.now)
        completed.update(status="completed", conclusion="success")
        api.add(completed, payload)
        self.assertEqual(
            receipt(incident.tested, incident.base), payload["reports"][incident.tested]
        )
        self.assertIsNone(receipt(incident.tested, OTHER))
        self.assertIsNone(receipt(incident.stale_merge, incident.base))

        # Give the old ordinary candidate an authentic receipt, even with a
        # wrongly reused status link on the queue SHA. The old row is never
        # accepted for the current queue subject.
        old = deepcopy(payload)
        old["reports"] = {
            incident.stale_merge: {
                **payload["reports"][incident.tested],
                "candidate_sha": incident.stale_merge,
                "base_sha": OTHER,
                "scope": "pull_request",
            }
        }
        api.add(completed, old)
        api.responses[f"commits/{incident.stale_merge}/statuses?per_page=100"] = api.responses[
            f"commits/{incident.tested}/statuses?per_page=100"
        ]
        ordinary = receipt(incident.stale_merge, OTHER)
        assert ordinary is not None
        self.assertEqual(ordinary["scope"], "pull_request")
        self.assertIsNone(receipt(incident.tested, incident.base))
        self.assertEqual(len(api.posts), 1)

    def test_757_completion_cannot_wait_on_or_publish_for_its_successor(self) -> None:
        successor = INCIDENTS[1]
        completion = replace(successor, run=49170821635, writer=49172273555, tested=successor.base)
        api = Model(completion, None, True)
        api.nodes[0]["headCommit"]["oid"] = successor.tested
        api.responses[f"actions/runs/{completion.run}"]["status"] = "completed"
        with (
            patch.object(core, "evaluate") as evaluate,
            self.assertRaisesRegex(core.EligibilityError, "exact source binding"),
        ):
            api.service(self.output, action="completed")
        evaluate.assert_not_called()
        self.tree.assert_not_called()
        self.assertEqual(api.clock.sleeps, [])
        self.assertEqual(api.posts, [])
        self.assertFalse(self.output.exists())

    def test_ordinary_pr_still_does_not_wait(self) -> None:
        api = Model(INCIDENTS[1], None, True)
        with api.time(), self.assertRaises(core.CandidateComputationPending):
            core.pr_candidate(api, api.incident.number)
        self.assertEqual(api.reads, 1)
        self.assertEqual(api.clock.sleeps, [])
        self.assertEqual(api.posts, [])
