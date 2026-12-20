"""Inert service visits with metered scheduling and exact checkpoint readback."""

import base64
import json
import tempfile
import unittest
from collections.abc import Callable, Generator
from contextlib import contextmanager, nullcontext
from copy import deepcopy
from email.message import Message
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import call, patch
from urllib.error import HTTPError, URLError
from urllib.request import Request

from test_admission_job import held_files
from test_dependencies import cargo_metadata, cargo_record
from test_eligibility import (
    API,
    BASE,
    IMPLEMENTATION,
    NOW,
    SOURCE,
    ci_run,
    legacy_producer,
    run_metadata,
    scheduled_page_fixture,
    state_payload,
)

from boxferry_ci import dependencies, fresh_binding, recovery, retry_selection
from boxferry_ci import eligibility as core
from boxferry_ci.admission_job import CALLER

OPEN_ROWS = "pulls?state=open&per_page=100&sort=updated&direction=desc"
QUEUE_RUNS = "actions/workflows/ci.yml/runs?event=merge_group&per_page=20"
LEGACY_ORDINARY_RUNS = f"actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20"


class MeteredAPI(API):
    def __init__(self) -> None:
        super().__init__()
        self.page_reads: list[str | None] = []
        self.request_log: list[tuple[str, str]] = []
        self.transform_page: Callable[[object], object] = lambda response: response

    def get(self, suffix: str) -> dict[str, Any]:
        self._charge_request()
        self.request_log.append(("GET", suffix))
        return super().get(suffix)

    def request(self, method: str, path: str, data: dict[str, Any] | None = None) -> object:
        self._charge_request()
        self.request_log.append((method, path))
        response = super().request(method, path, data)
        if data and "pullRequests(first:" in data["query"]:
            self.page_reads.append(data["variables"]["after"])
            return self.transform_page(response)
        return response

    def post(self, suffix: str, data: dict[str, Any]) -> object:
        self._charge_request()
        self.request_log.append(("POST", suffix))
        return super().post(suffix, data)


class ScheduledScanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 1000.0
        self.enterContext(patch.object(core.time, "monotonic", lambda: self.now))
        self.api = MeteredAPI()
        self.api.responses[""] = {"default_branch": "main"}
        self.api.responses[f"compare/{BASE}...main"] = {"status": "identical"}
        self.api.responses[QUEUE_RUNS] = {"workflow_runs": []}
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20"] = {
            "workflow_runs": []
        }
        self.api.responses[OPEN_ROWS] = []
        self.queue = core.Candidate(
            BASE, "b" * 40, 1000, SOURCE, "renovate[bot]", "Bot", "merge_group"
        )
        self.visited: list[int] = []
        self.expensive: set[int] = set()
        self.evaluate_hook: Callable[[core.GitHub, core.Candidate], None] = lambda _api, _pr: None
        self.real_evaluate = core.evaluate
        self.real_receipt = core.verified_candidate_receipt
        self.enterContext(patch.object(fresh_binding, "scheduled", return_value=None))
        self.enterContext(patch.object(recovery, "probe_retained", return_value=None))
        self.enterContext(patch.object(core, "pr_candidate", side_effect=self.pr_candidate))
        self.queue_proof = self.enterContext(
            patch.object(core, "queue_candidate", return_value=self.queue)
        )
        self.enterContext(patch.object(core, "evaluate", side_effect=self.evaluate))
        self.enterContext(patch.object(core, "still_current", return_value=True))
        self.enterContext(patch.object(core, "ordinary_receipt_context", return_value=None))
        self.enterContext(patch.object(core, "verified_candidate_receipt", return_value=None))
        self.enterContext(patch.object(core, "_queue_entries", return_value=[{}]))
        self.output = Path(self.enterContext(tempfile.TemporaryDirectory())) / "state.json"

    @contextmanager
    def policy(self, versions: dict[str, int], *, delay: int) -> Generator[None]:
        def lock(_api: core.GitHub, sha: str, root: Path, *_args: object) -> None:
            packages = "".join(
                cargo_record(f"fixture-{number:03d}", "2.0.0")
                for number in range(versions.get(sha, 0))
            )
            (root / "Cargo.lock").write_text("version = 4\n" + packages)

        def registry(url: str, _headers: object = None) -> bytes:
            self.now += delay
            package, version = url.rsplit("/", 2)[-2:]
            return cargo_metadata(package, version)

        with (
            patch.object(core, "changed_paths", return_value=["Cargo.lock"]),
            patch.object(core, "snapshot", side_effect=lock),
            patch.object(dependencies, "fetch_metadata", side_effect=registry),
            patch.object(core, "evaluate", self.real_evaluate),
            patch.object(core, "verified_candidate_receipt", self.real_receipt),
        ):
            yield

    @contextmanager
    def page_transport(self, fault: Callable[[Request, str | None], None]) -> Generator[None]:
        """Use the production request client with an inert one-response opener."""

        def respond(request: Request, timeout: float) -> BytesIO:
            self.assertEqual(request.get_method(), "POST")
            self.assertEqual(request.full_url, "https://api.github.com/graphql")
            self.assertLessEqual(timeout, 20)
            self.assertIsInstance(request.data, bytes)
            assert isinstance(request.data, bytes)
            body = json.loads(request.data)
            self.assertEqual(body["query"], core._SCHEDULED_OPEN_PR_QUERY)
            self.api.request_log.append((request.get_method(), "/graphql"))
            after = body["variables"]["after"]
            self.api.page_reads.append(after)
            fault(request, after)
            page = scheduled_page_fixture(self.api.repository, body, self.api.responses[OPEN_ROWS])
            return BytesIO(json.dumps(page).encode())

        with (
            patch.object(self.api, "request", core.GitHub.request.__get__(self.api)),
            patch.object(core, "build_opener") as opener,
        ):
            opener.return_value.open.side_effect = respond
            yield

    def set_pulls(self, *numbers: int) -> None:
        self.api.responses[OPEN_ROWS] = [
            {"number": number, "head": {"sha": SOURCE}} for number in numbers
        ]

    def set_queue(self) -> None:
        self.api.responses[QUEUE_RUNS] = {
            "workflow_runs": [dict(ci_run(), event="merge_group", head_sha=self.queue.head)]
        }

    @staticmethod
    def pr_candidate(_api: core.GitHub, number: int) -> core.Candidate:
        return core.Candidate(
            BASE, f"{number:040x}", number, SOURCE, "renovate[bot]", "Bot", "pull_request"
        )

    def evaluate(
        self, api: core.GitHub, candidate: core.Candidate, state: dict[str, Any], _now: object
    ) -> dict[str, Any]:
        self.visited.append(candidate.number)
        self.evaluate_hook(api, candidate)
        if candidate.number in self.expensive:
            while True:
                api._charge_request()
        return {
            "status": "pass",
            "state": deepcopy(state),
            "candidate_sha": candidate.head,
            "base_sha": candidate.base,
            "source_head_sha": candidate.source_head,
            "pull_request": candidate.number,
            "scope": candidate.scope,
        }

    def visit(
        self, previous: dict[str, Any], *, spent: int = 0, callback: bool = False
    ) -> dict[str, Any]:
        self.visited.clear()
        self.api.posted.clear()
        self.api.page_reads.clear()
        self.api.request_log.clear()
        self.api.requests = spent
        self.api.deadline = self.now + 480
        identifier = previous["run_id"] + 1
        event_name = "workflow_run" if callback else "schedule"
        self.api.responses[f"actions/runs/{identifier}"] = dict(
            run_metadata(identifier), event=event_name
        )
        self.api.responses["actions/runs/50"] = dict(
            ci_run(), event="merge_group", head_sha=self.queue.head
        )
        frontier = {
            "protocol": 1,
            "authority": False,
            "fence": "history incomplete",
            "service_created_at": NOW.isoformat(),
            "pending": [],
            "observation_only": True,
        }
        context = recovery.ServiceContext(previous, frontier, NOW, identifier, 1, False, False)
        with (
            patch.object(core, "previous_state", return_value=previous),
            patch.object(recovery, "service_context", return_value=context),
        ):
            payload = core.service(
                self.api,
                event_name=event_name,
                event={"workflow_run": {"id": 50}, "action": "completed"} if callback else {},
                implementation=IMPLEMENTATION,
                run_id=identifier,
                output=self.output,
                now=NOW,
            )
        self.assertEqual(payload, json.loads(self.output.read_text()))
        self.assertEqual(payload["dependency_state"], previous["dependency_state"])
        self.assertEqual(payload["reruns"], previous["reruns"])
        self.assertEqual(payload["recoveries"], previous.get("recoveries", {}))
        self.assertTrue(payload["recovery_frontier"]["observation_only"])
        self.assertEqual(self.api.request_limit, 500)
        self.assertLessEqual(self.api.requests, 500)
        self.assertTrue(all(path.startswith("statuses/") for path, _ in self.api.posted))
        return payload

    def test_expensive_attempts_advance_but_unstarted_candidate_remains_next(self) -> None:
        self.set_pulls(17, 18, 19)
        self.expensive.update((17, 18))
        previous = state_payload()
        for number in (17, 18):
            with self.subTest(number=number):
                previous = self.visit(previous, spent=123)
                self.assertEqual(self.visited, [number])
                self.assertEqual(previous["scan_cursor"], number)
                self.assertEqual(previous["scan_after"], f"fixture-{number}")
                self.assertEqual(previous["reports"], {})
                self.assertEqual(self.api.posted, [])
                self.assertEqual(self.api.requests, 500)
        previous = self.visit(previous)
        self.assertEqual(self.visited, [19])
        self.assertEqual(previous["reports"][f"{19:040x}"]["status"], "pass")
        self.assertIsNone(previous["scan_after"])
        self.assertEqual(self.api.page_reads, ["fixture-18"])
        previous = self.visit(previous, spent=123)
        self.assertEqual(self.visited, [17])
        self.assertEqual(previous["scan_after"], "fixture-17")

    def test_more_than_one_hundred_open_prs_and_legitimate_wrap(self) -> None:
        self.set_pulls(*range(1, 102))
        previous = state_payload()
        for start in range(1, 102, 20):
            previous = self.visit(previous)
            self.assertEqual(self.visited, list(range(start, min(start + 20, 102))))
            self.assertEqual(self.api.page_reads, [None if start == 1 else f"fixture-{start - 1}"])
        self.assertIsNone(previous["scan_after"])
        self.visit(previous)
        self.assertEqual(self.visited, list(range(1, 21)))

    def test_callback_carries_both_positions_without_consuming_the_page(self) -> None:
        self.set_pulls(16, 17, 18, 19)
        backup = {"after": "fixture-16", "number": 16, "refusals": 1}
        previous = dict(
            state_payload(),
            scan_cursor=17,
            scan_after="fixture-17",
            scan_recovery=backup,
            scan_ordinary_next=True,
        )
        previous = self.visit(previous, callback=True)
        self.assertEqual(self.visited, [1000])
        self.assertEqual(self.api.page_reads, [])
        self.assertEqual(previous["scan_after"], "fixture-17")
        self.assertEqual(previous["scan_cursor"], 17)
        self.assertEqual(previous["scan_recovery"], backup)
        self.assertTrue(previous["scan_ordinary_next"])
        self.visit(previous)
        self.assertEqual(self.visited, [18, 19])

    def test_queue_budget_exhaustion_preserves_an_ordinary_visit(self) -> None:
        for legacy in (False, True):
            mode = legacy_producer if legacy else nullcontext()
            with self.subTest(legacy=legacy), mode:
                self.check_queue_budget_exhaustion(legacy=legacy)

    def check_queue_budget_exhaustion(self, *, legacy: bool) -> None:
        self.set_pulls(17)
        self.set_queue()
        self.expensive.add(self.queue.number)
        result = self.visit(state_payload(), spent=175)
        self.assertEqual(self.visited, [1000])
        self.assertEqual(result["reports"], {})
        self.assertTrue(result["scan_ordinary_next"])
        self.assertEqual(self.api.requests, 500)
        result = self.visit(result, spent=175)
        self.assertEqual(self.visited, [17])
        self.assertEqual(set(result["reports"]), {f"{17:040x}"})
        self.assertFalse(result["scan_ordinary_next"])
        self.assertEqual(self.api.requests, 181 if legacy else 180)
        self.assertEqual(self.api.request_log.count(("GET", LEGACY_ORDINARY_RUNS)), int(legacy))
        self.visit(result, spent=175)
        self.assertEqual(self.visited, [1000])

    def test_supported_ordinary_graphs_publish_after_evaluation_and_receipt_lookup(self) -> None:
        for number, (versions, delay) in enumerate(((84, 0), (100, 0), (70, 2)), start=17):
            # Each graph is an independent candidate with its own publication.
            self.set_pulls(number)
            candidate = f"{number:040x}"
            endpoint = f"commits/{candidate}/statuses?per_page=100"
            with (
                self.subTest(versions=versions, delay=delay),
                self.policy({candidate: versions}, delay=delay),
                patch.object(self.api, "items", wraps=self.api.items) as items,
            ):
                result = self.visit(state_payload())
                self.assertEqual(len(result["reports"][candidate]["results"]), versions)
                self.assertEqual(result["reports"][candidate]["status"], "pass")
                self.assertEqual(self.api.posted[0][1]["state"], "success")
                self.assertEqual(items.call_args_list.count(call(endpoint)), 4)

    def test_unmarked_protected_caller_probe_is_shared_by_pr_and_queue(self) -> None:
        self.set_pulls(17)
        self.set_queue()
        # This protected base remains unmarked even when the checkout adopts v2.
        caller = held_files()[CALLER]
        path = f"contents/{CALLER}?ref={BASE}"
        self.api.responses[path] = {
            "type": "file",
            "encoding": "base64",
            "size": len(caller),
            "content": base64.b64encode(caller).decode(),
        }
        result = self.visit(state_payload(), spent=175)
        self.assertEqual(self.visited, [self.queue.number, 17])
        self.assertEqual(set(result["reports"]), {self.queue.head, f"{17:040x}"})
        self.assertEqual(self.api.read_paths.count(path), 1)
        self.assertEqual(
            [status["context"] for _, status in self.api.posted], [core.STATUS_CONTEXT] * 2
        )

    def test_partial_policy_work_has_no_status_and_gets_a_full_ordinary_visit(self) -> None:
        self.set_pulls(17)
        self.set_queue()
        candidate = f"{17:040x}"
        with self.policy({self.queue.head: 155, candidate: 100}, delay=2):
            shared = self.visit(state_payload())
            self.assertEqual(set(shared["reports"]), {self.queue.head})
            self.assertEqual([path for path, _ in self.api.posted], [f"statuses/{self.queue.head}"])
            self.assertEqual(shared["scan_cursor"], 0)
            self.assertTrue(shared["scan_ordinary_next"])
            self.assertIn("scheduled proof deferred", shared["infrastructure_errors"][-1])
            own = self.visit(shared)
            self.assertEqual(set(own["reports"]), {candidate})
            self.assertEqual(own["reports"][candidate]["status"], "pass")
            self.assertEqual(self.api.posted[0][1]["state"], "success")
            self.assertFalse(own["scan_ordinary_next"])
            self.assertIn(self.queue.head, self.visit(own)["reports"])

    def test_bad_pages_preserve_the_position_and_publish_legitimate_queue_work(self) -> None:
        self.set_pulls(17, 18, 19)
        self.set_queue()
        previous = dict(state_payload(), scan_cursor=17, scan_after="fixture-17")
        for fault in (
            "no-page-info",
            "wrong-tail",
            "no-head",
            "wrong-repo",
            "duplicate",
            "order",
            "partial-error",
            "truncated",
        ):

            def damage(response: object, case: str = fault) -> object:
                assert isinstance(response, dict)
                page = response["data"]["repository"]["pullRequests"]
                if case == "no-page-info":
                    del page["pageInfo"]
                elif case == "wrong-tail":
                    page["pageInfo"]["endCursor"] = "wrong-tail"
                elif case == "no-head":
                    del page["edges"][0]["node"]["headRefOid"]
                elif case == "wrong-repo":
                    response["data"]["repository"]["nameWithOwner"] = "foreign/repo"
                elif case == "duplicate":
                    page["edges"][1]["cursor"] = page["edges"][0]["cursor"]
                elif case == "partial-error":
                    response["errors"] = [{"message": "fixture field unavailable"}]
                elif case == "truncated":
                    page["pageInfo"]["hasNextPage"] = True
                else:
                    page["edges"].reverse()
                    page["pageInfo"]["endCursor"] = page["edges"][-1]["cursor"]
                return response

            with self.subTest(fault=fault):
                self.api.transform_page = damage
                result = self.visit(previous)
                self.assertEqual(self.visited, [1000])
                self.assertEqual(set(result["reports"]), {self.queue.head})
                self.assertEqual(result["scan_cursor"], 17)
                self.assertEqual(result["scan_after"], "fixture-17")
                self.assertIn("open PR discovery deferred", result["infrastructure_errors"][-1])

    def test_invalid_provider_cursor_defers_and_restarts_safely(self) -> None:
        self.set_pulls(18, 19)
        previous = dict(state_payload(), scan_cursor=17, scan_after="fixture-17")
        for error_data in (None, {"repository": None}):

            def provider_error(response: object, data: object = error_data) -> object:
                assert isinstance(response, dict)
                if "errors" in response:
                    response["data"] = data
                return response

            with self.subTest(data=error_data):
                self.api.transform_page = provider_error
                result = self.visit(previous)
                self.assertEqual(self.visited, [])
                self.assertEqual(result["reports"], {})
                self.assertEqual(result["scan_cursor"], 17)
                self.assertEqual(result["scan_after"], "fixture-17")
                self.assertEqual(result["scan_recovery"]["refusals"], 2)
                self.visit(result)
                self.assertEqual(self.visited, [18, 19])

    def test_malformed_persisted_cursor_restarts_without_dropping_history(self) -> None:
        self.set_pulls(18, 19)
        previous = dict(state_payload(), scan_cursor=17, scan_after="invalid\nvalue")
        self.visit(previous)
        self.assertEqual(self.api.page_reads, [None])
        self.assertEqual(self.visited, [18, 19])

    def test_transport_failure_retries_the_same_cursor(self) -> None:
        self.set_pulls(17, 18)
        previous = dict(state_payload(), scan_cursor=17, scan_after="fixture-17")

        def unavailable(_response: object) -> object:
            raise core.ServiceUnavailable("fixture HTTP 503")

        self.api.transform_page = unavailable
        previous = self.visit(previous)
        self.assertEqual(self.visited, [])
        self.assertEqual(previous["scan_after"], "fixture-17")
        self.api.transform_page = lambda response: response
        self.visit(previous)
        self.assertEqual(self.api.page_reads, ["fixture-17"])
        self.assertEqual(self.visited, [18])

    def test_graphql_http_503_uses_the_preceding_edge_or_wraps(self) -> None:
        for legacy in (False, True):
            mode = legacy_producer if legacy else nullcontext()
            with self.subTest(legacy=legacy), mode:
                self.check_graphql_http_503_overlap(legacy=legacy)

    def check_graphql_http_503_overlap(self, *, legacy: bool) -> None:
        self.set_pulls(*range(17, 37), 57)
        self.set_queue()
        for overlap_unavailable in (False, True):
            previous = self.visit(state_payload())
            self.assertEqual(previous["scan_after"], "fixture-36")
            self.assertEqual(previous["scan_recovery"]["after"], "fixture-35")

            def unavailable(
                request: Request, after: str | None, overlap: bool = overlap_unavailable
            ) -> None:
                if after == "fixture-36" or (overlap and after == "fixture-35"):
                    # Bytes in an unsuccessful response supply no discovery hints.
                    assert isinstance(request.data, bytes)
                    body = scheduled_page_fixture(
                        self.api.repository, json.loads(request.data), self.api.responses[OPEN_ROWS]
                    )
                    raise HTTPError(
                        request.full_url,
                        503,
                        "fixture unavailable",
                        Message(),
                        BytesIO(json.dumps(body).encode()),
                    )

            with (
                self.subTest(overlap_unavailable=overlap_unavailable),
                self.page_transport(unavailable),
            ):
                for refusals in (1, 2):
                    previous = self.visit(previous)
                    self.assertEqual(self.api.page_reads, ["fixture-36"])
                    self.assertEqual(self.api.requests, 6)
                    self.assertEqual(self.visited, [1000])
                    self.assertEqual(set(previous["reports"]), {self.queue.head})
                    self.assertEqual(previous["scan_cursor"], 36)
                    self.assertEqual(previous["scan_recovery"]["refusals"], refusals)
                previous = self.visit(previous)
                self.assertEqual(self.api.page_reads, ["fixture-35"])
                self.assertIsNone(previous["scan_after"])
                self.assertEqual(previous["scan_recovery"]["refusals"], 0)
                if overlap_unavailable:
                    self.assertEqual(self.api.requests, 6)
                    self.assertEqual(self.visited, [1000])
                    self.assertEqual(set(previous["reports"]), {self.queue.head})
                    self.assertEqual(previous["scan_cursor"], 36)
                    self.visit(previous)
                    self.assertEqual(self.api.page_reads, [None])
                    self.assertEqual(self.visited, [1000, *range(17, 37)])
                else:
                    self.assertEqual(self.api.requests, 8 if legacy else 7)
                    self.assertEqual(
                        self.api.request_log.count(("GET", LEGACY_ORDINARY_RUNS)), int(legacy)
                    )
                    self.assertEqual(self.visited, [1000, 57])
                    self.assertEqual(previous["reports"][f"{57:040x}"]["status"], "pass")

    def test_http_denials_and_socket_drops_keep_the_primary_cursor(self) -> None:
        self.set_pulls(17, 18)
        self.set_queue()
        responses = self.api.responses
        caller = f"contents/{CALLER}?ref={BASE}"
        queue_status = f"statuses/{self.queue.head}"
        for status in (401, 403, 429, 500, None):
            self.api = MeteredAPI()
            self.api.responses = deepcopy(responses)
            previous = dict(state_payload(), scan_cursor=17, scan_after="fixture-17")

            def refuse(request: Request, _after: str | None, code: int | None = status) -> None:
                if code is None:
                    raise URLError(ConnectionResetError("inert socket drop"))
                raise HTTPError(request.full_url, code, "inert HTTP error", Message(), None)

            with self.page_transport(refuse):
                for cold in (True, False):
                    with self.subTest(status=status, cold=cold):
                        predecessor = previous["run_id"]
                        assert isinstance(predecessor, int)
                        run = predecessor + 1
                        expected = [
                            ("GET", ""),
                            ("GET", f"actions/runs/{run}"),
                            ("GET", f"compare/{BASE}...main"),
                            ("GET", QUEUE_RUNS),
                        ]
                        if cold:
                            expected.append(("GET", caller))
                        expected.extend([("POST", queue_status), ("POST", "/graphql")])

                        previous = self.visit(previous)
                        self.assertEqual(self.api.request_log, expected)
                        self.assertEqual(self.api.requests, len(expected))
                        self.assertEqual(self.api.page_reads, ["fixture-17"])
                        self.assertEqual(self.visited, [1000])
                        self.assertEqual(set(previous["reports"]), {self.queue.head})
                        self.assertEqual(previous["reports"][self.queue.head]["status"], "pass")
                        self.assertEqual(previous["scan_cursor"], 17)
                        self.assertEqual(previous["scan_after"], "fixture-17")
                        self.assertEqual(
                            previous["scan_recovery"], {"after": None, "number": 0, "refusals": 0}
                        )
                        self.assertFalse(previous["scan_ordinary_next"])
                        [(path, published)] = self.api.posted
                        self.assertEqual(path, queue_status)
                        self.assertEqual(published["state"], "success")
                        self.assertEqual(published["context"], core.STATUS_CONTEXT)
                        receipt_run = run if cold else predecessor
                        self.assertEqual(
                            published["target_url"],
                            f"https://github.com/{self.api.repository}/actions/runs/{receipt_run}",
                        )
                        reason = (
                            f"GitHub metadata request failed with HTTP {status}"
                            if status is not None
                            else "GitHub metadata transport failed: URLError"
                        )
                        self.assertEqual(
                            previous["infrastructure_errors"][-1],
                            f"Scheduled open PR discovery deferred: {reason}",
                        )

    @staticmethod
    def unrelated_posts() -> tuple[tuple[str, dict[str, Any]], ...]:
        return (
            (
                "/graphql",
                {"query": '{repository(owner:"x", name:"y"){mergeQueue{entries{totalCount}}}}'},
            ),
            ("/graphql", {"query": "mutation {addLabelsToLabelable(input:{}){clientMutationId}}"}),
            ("/repos/Strukturpiloten/boxferry/actions/runs/50/rerun-failed-jobs", {}),
            (
                "/repos/Strukturpiloten/boxferry/pulls/36/labels",
                {"query": core._SCHEDULED_OPEN_PR_QUERY},
            ),
        )

    @legacy_producer
    def test_unrelated_graphql_and_effect_posts_do_not_classify_http_503_as_transient(self) -> None:
        status = (f"/repos/{self.api.repository}/statuses/{self.queue.head}", {"state": "success"})
        for path, body in (*self.unrelated_posts(), status):
            with self.subTest(path=path, body=body), patch.object(core, "build_opener") as opener:
                request = opener.return_value.open
                request.side_effect = HTTPError(
                    "https://api.github.com" + path, 503, "inert", Message(), None
                )
                api = core.GitHub(self.api.repository, "inert-token")
                with self.assertRaisesRegex(core.EligibilityError, "HTTP 503") as caught:
                    api.request("POST", path, body)
                self.assertIs(type(caught.exception), core.EligibilityError)
                self.assertEqual(api.requests, 1)
                request.assert_called_once()

    def test_native_unrelated_posts_are_denied_before_budget_or_transport(self) -> None:
        self.assertIs(
            retry_selection.source_policy(self.api.repository),
            retry_selection.ProducerPolicy.NATIVE_PREFIX,
        )
        for path, body in self.unrelated_posts():
            with self.subTest(path=path, body=body), patch.object(core, "build_opener") as opener:
                api = core.GitHub(self.api.repository, "inert-token")
                with self.assertRaisesRegex(
                    core.EligibilityError,
                    "^native listener has no protected outbound effect authorization$",
                ) as caught:
                    api.request("POST", path, body)
                self.assertIs(type(caught.exception), core.EligibilityError)
                self.assertEqual(api.requests, 0)
                opener.assert_not_called()

    def test_native_status_post_preserves_metered_transport_error(self) -> None:
        api = core.GitHub(self.api.repository, "inert-token")
        path = f"/repos/{self.api.repository}/statuses/{self.queue.head}"
        with patch.object(core, "build_opener") as opener:
            request = opener.return_value.open
            request.side_effect = HTTPError(
                "https://api.github.com" + path, 503, "inert", Message(), None
            )
            with self.assertRaisesRegex(core.EligibilityError, "HTTP 503") as caught:
                api.request("POST", path, {"state": "success"})
            self.assertIs(type(caught.exception), core.EligibilityError)
            self.assertEqual(api.requests, 1)
            request.assert_called_once()

    def test_persistent_partial_or_invalid_cursor_resumes_from_preceding_edge(self) -> None:
        self.set_pulls(*range(17, 37), 57)
        self.set_queue()
        for invalid in (False, True):
            with self.subTest(invalid=invalid):
                self.api.transform_page = lambda response: response
                previous = self.visit(state_payload())
                self.assertEqual(previous["scan_after"], "fixture-36")
                self.assertEqual(previous["scan_recovery"]["after"], "fixture-35")

                def fault(response: object, invalidate: bool = invalid) -> object:
                    assert isinstance(response, dict)
                    if self.api.page_reads[-1] == "fixture-36":
                        if invalidate:
                            return {
                                "data": {"repository": None},
                                "errors": [
                                    {
                                        "type": "INVALID_CURSOR_ARGUMENTS",
                                        "path": ["repository", "pullRequests", "edges"],
                                    }
                                ],
                            }
                        response["errors"] = [{"type": "INTERNAL"}]
                    return response

                self.api.transform_page = fault
                for _ in range(1 if invalid else 2):
                    previous = self.visit(previous)
                    self.assertEqual(previous["scan_after"], "fixture-36")
                    self.assertEqual(set(previous["reports"]), {self.queue.head})
                previous = self.visit(previous)
                self.assertEqual(self.api.page_reads, ["fixture-35"])
                self.assertEqual(self.visited, [1000, 57])
                self.assertIn(f"{57:040x}", previous["reports"])
                self.assertIsNone(previous["scan_after"])

    def test_auth_failure_does_not_invalidate_the_cursor(self) -> None:
        self.set_pulls(17, 18)
        previous = dict(state_payload(), scan_cursor=17, scan_after="fixture-17")
        for response in (
            {"data": {"repository": None}, "errors": [{"type": "UNAUTHORIZED"}]},
            {
                "data": {"repository": {"nameWithOwner": self.api.repository}},
                "errors": [{"extensions": {"code": "FORBIDDEN"}}],
            },
        ):
            with self.subTest(response=response):
                self.api.transform_page = lambda _, response=response: response
                previous = self.visit(previous)
                self.assertEqual(self.visited, [])
                self.assertEqual(previous["scan_after"], "fixture-17")
                self.assertEqual(previous["scan_recovery"]["refusals"], 0)

    def test_registry_budget_respects_the_candidate_slice(self) -> None:
        with patch.object(dependencies, "fetch_metadata", return_value=b"{}") as transport:
            with self.api.scheduled_budget(
                requests=2, seconds=100, ceiling=450, reserve_seconds=30
            ):
                for _ in range(2):
                    self.assertEqual(
                        core.registry_fetch(self.api, "https://example.invalid"), b"{}"
                    )
                with self.assertRaises(URLError):
                    core.registry_fetch(self.api, "https://example.invalid")
            self.assertEqual(self.api.requests, 2)
            self.assertEqual(transport.call_count, 2)

    def test_pr_time_exhaustion_advances_before_the_next_visit(self) -> None:
        self.set_pulls(17, 18)
        outer_deadline = self.now + 480

        def proof(api: core.GitHub, candidate: core.Candidate) -> None:
            if candidate.number == 17:
                self.now = api.deadline
                api.check_deadline()

        self.evaluate_hook = proof
        result = self.visit(state_payload())
        self.assertEqual(self.visited, [17])
        self.assertEqual(result["reports"], {})
        self.assertEqual(result["scan_after"], "fixture-17")
        self.assertEqual(self.api.deadline, outer_deadline)
        self.visit(result)
        self.assertEqual(self.visited, [18])


if __name__ == "__main__":
    unittest.main()
