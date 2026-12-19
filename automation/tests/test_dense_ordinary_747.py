"""Exercise the stock ordinary retry budget after a full interleaved writer history."""

from __future__ import annotations

import base64
import json
import time
import unittest
from collections.abc import Callable, Generator
from contextlib import AbstractContextManager, ExitStack, contextmanager, nullcontext
from contextvars import copy_context
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta
from email.message import Message
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.request import Request

import test_interleaved_scoped_747 as stock
from test_dependencies import cargo_metadata, cargo_record

from boxferry_ci import admission_job, dependencies, recovery, retry_accounting, retry_routes
from boxferry_ci import eligibility as core
from boxferry_ci import retry_ledger_local_custody as custody
from boxferry_ci import retry_ledger_scoped_bridge as bridge
from boxferry_ci.scoped_retry import ScopedRetry

ANCHOR = 100
SUPPLEMENTAL = tuple(range(230, 255))
PREDECESSOR, EDGE = SUPPLEMENTAL[-2:]
WRITER = 260
CHECKSUM = "b" * 64
REGISTRY = "https://crates.io/api/v1/crates/tokio/1.54.2"
LOCK_PATHS = (
    "Cargo.toml",
    "package-lock.json",
    "automation/devcontainer/package-lock.json",
    "automation/uv.lock",
)
OPERATIONAL = (
    ".devcontainer/devcontainer.json",
    ".devcontainer/devcontainer-lock.json",
    ".devcontainer/Dockerfile",
    "scripts/podman-live-conformance.sh",
    "automation/renovate-runtime.json",
    "automation/tool-artifacts.json",
    "automation/src/boxferry_ci/locked_semver_data/proposed-tool-lock-v2.patch",
    "fixtures/conformance/podman-live/matrix.tsv",
    *(
        f"fixtures/conformance/{name}-application/images.tsv"
        for name in ("forgejo", "immich", "nextcloud", "observability", "paperless-ngx", "supabase")
    ),
)
REFUSAL = "PR 17: independent retry admission is unavailable"
RECEIPT_RESERVE = (
    "PR 17: accounting cannot leave the receipt service reserve for enrollment and claim"
)
MISSING_DOWNLOAD = "trusted artifact download transport failed"
SCAN_FIELDS = ("scan_cursor", "scan_after", "scan_recovery", "scan_ordinary_next")


class DenseOrdinaryFixture(unittest.TestCase):
    appointed_client: core.GitHub
    proposed_client: core.GitHub

    use_batches = False
    full_snapshot = False
    host_bracket = True
    wrong_client = False
    substitute_service = False
    change_credential = False
    supplemental = SUPPLEMENTAL

    def setUp(self) -> None:
        self.enterContext(
            patch.object(stock.cold.ColdOrdinaryBridgeFixture, "bounded_ordinary", True)
        )
        self.enterContext(
            patch.object(
                stock.cold.ColdOrdinaryBridgeFixture, "immutable_blob_batches", self.use_batches
            )
        )
        self.enterContext(patch.object(stock, "FREEZE_ANCHOR", ANCHOR))
        observations = {
            **stock.OBSERVATIONS,
            stock.HOLD: (ANCHOR, *stock.OBSERVATIONS[stock.HOLD][1:]),
        }
        self.enterContext(patch.object(stock, "OBSERVATIONS", observations))
        original_actor = stock.shared.ScopedServiceTests.actor
        original_ordinals = {stock.HOLD: 2, stock.PASS: 3, stock.OTHER_PR: 4, stock.OTHER_QUEUE: 5}

        def actor(
            provider: stock.shared.ScopedServiceTests,
            run: int,
            serial: int,
            instant: datetime,
            target: str,
        ) -> dict[str, Any]:
            return original_actor(
                provider, run, original_ordinals.get(run, serial), instant, target
            )

        self.enterContext(patch.object(stock.shared.ScopedServiceTests, "actor", actor))
        self.visit = stock.InterleavedScoped747()
        self.addCleanup(self.visit.doCleanups)
        self.visit.setUp()
        self.api = self.visit.api
        self.case = self.visit.case
        self.owner = self.visit.owner
        self.lane = self.visit.lane

        # Allocate the real selected actor only after discarding the unused draft.
        draft = self.case.writer_row
        self.assertNotIn(draft["id"], self.api.runs)
        self.assertNotIn(f"actions/runs/{draft['id']}", self.api.responses)
        self.assertNotIn(f"actions/runs/{draft['id']}/attempts/1", self.api.responses)
        self.assertIsNone(self.owner.appointment)
        writer = dict(draft, id=WRITER, check_suite_id=WRITER + 1, run_number=6)
        self.install_writer(writer)
        self.case.subject.writer = retry_accounting.Writer(self.case.scope(WRITER), 1122)
        self.case.subject.invocation = f"{WRITER:064x}"
        self.enterContext(patch.object(stock, "WRITER", WRITER))
        self.seed_locks()

        # Keep the actual registry request charged. Only its response is modeled.
        actual_evaluate = core.evaluate

        def metadata(url: str, headers: dict[str, str] | None = None) -> bytes:
            self.assertEqual(url, REGISTRY)
            self.assertFalse(headers)
            return cargo_metadata("tokio", "1.54.2", stock.shared.CREATED.isoformat(), CHECKSUM)

        def evaluate(
            api: core.GitHub,
            candidate: core.Candidate,
            state: dict[str, Any],
            now: datetime,
            *,
            historical: bool = False,
            snapshots: core._HistoricalSnapshots | None = None,
        ) -> dict[str, Any]:
            with patch.object(dependencies, "fetch_metadata", side_effect=metadata):
                return actual_evaluate(
                    api, candidate, state, now, historical=historical, snapshots=snapshots
                )

        self.enterContext(patch.object(core, "evaluate", side_effect=evaluate))

    def install_writer(self, writer: dict[str, Any]) -> None:
        self.case.writer_row = writer
        self.api.add(writer)
        self.api.responses[f"actions/runs/{WRITER}/attempts/1"] = deepcopy(writer)

    def reader_appointment(self) -> AbstractContextManager[object]:
        if not (self.use_batches and self.host_bracket and self.owner.appoint_bounded_transport):
            return nullcontext()
        execution = self.owner.stock_execution
        assert execution is not None
        initialize = core.GitHub.__init__
        initial_client: core.GitHub | None = None

        def assigned(api: core.GitHub, repository: str, token: str) -> None:
            nonlocal initial_client
            initialize(api, repository, token)
            if initial_client is None:
                # The stock receiver privately constructs its service client.
                # Hold that instance before handing control to either caller.
                self.assertEqual((repository, token), (self.api.repository, "offline-only"))
                initial_client = api
                reader = bridge.OrdinaryBlobReader.for_client(execution, api)

                def read(candidate: bridge.LocalExecution) -> bridge.OrdinaryBlobReader:
                    self.assertIs(candidate, execution)
                    return reader

                owner = execution.owner
                assert isinstance(owner, Mock)
                owner.ordinary_blob_reader.side_effect = read
                self.appointed_client = api

        return patch.object(core.GitHub, "__init__", assigned)

    def bracket(self, api: core.GitHub) -> AbstractContextManager[object]:
        if self.use_batches and self.host_bracket:
            return self.owner.lane.bridge.ordinary_blob_visit(api)
        return nullcontext()

    def seed_locks(self) -> None:
        root = Path(__file__).resolve().parents[2]
        paths = (*LOCK_PATHS, *OPERATIONAL) if self.full_snapshot else LOCK_PATHS
        unchanged = {name: (root / name).read_bytes() for name in paths}
        before = ("version = 4\n" + cargo_record("tokio", "1.54.1")).encode()
        after = ("version = 4\n" + cargo_record("tokio", "1.54.2", CHECKSUM)).encode()
        for revision in (
            stock.P,
            stock.shared.B,
            stock.shared.H,
            stock.N,
            stock.OTHER_MERGE,
            stock.Q,
        ):
            tree = self.api.responses[f"git/trees/{revision}?recursive=1"]["tree"]
            files = {
                entry["path"]: base64.b64decode(
                    self.api.responses[f"contents/{entry['path']}?ref={revision}"]["content"],
                    validate=True,
                )
                for entry in tree
            }
            files.update(unchanged)
            files["Cargo.lock"] = before if revision in {stock.P, stock.shared.B} else after
            self.api.files(revision, files)
            new_tree = self.api.responses[f"git/trees/{revision}?recursive=1"]["tree"]
            for entry in new_tree:
                if entry["path"] in paths and (root / entry["path"]).stat().st_mode & 0o111:
                    entry["mode"] = "100755"

    def archive_outage(self) -> AbstractContextManager[object]:
        fetch = self.api.artifact

        def unavailable(identifier: int) -> bytes:
            if identifier == PREDECESSOR + 10000:
                raise core.MissingResource("modeled missing predecessor archive download")
            return fetch(identifier)

        return patch.object(self.api, "artifact", side_effect=unavailable)

    def produce_checkpoint(self, row: dict[str, Any], at: datetime, *, outage: bool) -> None:
        self.api.add(row)
        self.api.status_clock = at
        client = core.GitHub(self.api.repository, "inert-dense-producer")
        output = self.visit.output.with_name(f"producer-{row['id']}.json")
        before_posts = len(self.api.posts)
        before_wire = len(self.lane.requests_seen)
        with self.archive_outage() if outage else nullcontext():
            state = core.service(
                client,
                event_name="schedule",
                event={},
                implementation=stock.C,
                run_id=row["id"],
                output=output,
                now=at,
            )
        self.assertEqual(json.loads(output.read_bytes()), state)
        frontier = state["recovery_frontier"]
        self.assertIs(frontier["authority"], False)
        self.assertIs(frontier["observation_only"], True)
        self.assertEqual(
            (state["reruns"], state["ordinary_subjects"], state["recoveries"]), ({}, {}, {})
        )
        self.assertEqual(self.api.posts[before_posts:], [])
        if row["id"] == EDGE:
            result = 404 if outage else 200
            self.assertIn(
                ("GET", f"/archive/{PREDECESSOR + 10000}", result),
                self.lane.requests_seen[before_wire:],
            )
        if outage:
            self.assertEqual(frontier["observation_gaps"], [PREDECESSOR])
            self.assertEqual(state["state_source"], "incomplete-observation")
        else:
            self.assertNotIn("observation_gaps", frontier)
        self.visit.archive_service_state(row, state, at)

    def seed_history(self, *, outage: bool) -> list[dict[str, Any]]:
        status_page = self.visit.visit_sequence()
        queue = self.api.runs[stock.OTHER_QUEUE]
        start = core.utc(queue["updated_at"])
        until = core.utc(self.case.writer_row["created_at"])
        self.assertLess(start + timedelta(seconds=len(self.supplemental) * 5 + 2), until)
        template = core.decode_artifact(self.api.archives[stock.OTHER_QUEUE + 10000])
        self.assertNotIn("observation_gaps", template["recovery_frontier"])
        self.api.responses[stock.OPEN_ROWS] = []
        self.assertEqual(self.api.responses[stock.QUEUE_RUNS], {"workflow_runs": []})
        self.assertFalse(self.api.queue_nodes)
        for offset, run in enumerate(self.supplemental, 1):
            at = start + timedelta(seconds=offset * 5)
            row = self.lane.actor(run, queue["run_number"] + offset, at, stock.P)
            if run in (PREDECESSOR, EDGE):
                self.produce_checkpoint(row, at, outage=outage and run == EDGE)
            else:
                state = deepcopy(template)
                state.update(run_id=run, observed_at=at.isoformat(), reports={})
                state["recovery_frontier"]["service_created_at"] = at.isoformat()
                self.visit.archive_service_state(row, state, at)
        latest = self.api.runs[EDGE]
        self.case.boundary = replace(
            self.case.boundary,
            observer=self.case.scope(EDGE),
            run_number=latest["run_number"],
            established_at=core.utc(latest["updated_at"]) + timedelta(seconds=1),
        )
        self.install_writer({**self.case.writer_row, "run_number": latest["run_number"] + 1})
        expected_ids = (
            ANCHOR,
            stock.HOLD,
            stock.PASS,
            stock.OTHER_PR,
            stock.OTHER_QUEUE,
            *self.supplemental,
            WRITER,
        )
        actual = sorted(self.api.runs.values(), key=lambda row: row["run_number"])
        self.assertEqual([row["id"] for row in actual], list(expected_ids))
        self.assertEqual(
            [row["run_number"] for row in actual], list(range(1, len(expected_ids) + 1))
        )
        self.owner.allocate()
        return status_page

    def examine_writer(
        self,
        *,
        outage: bool,
        still_missing: bool,
        allow_send: bool = False,
        extra_attempt_reads: int = 0,
        log_redirects: bool = False,
        cold_final: bool = False,
        after_history: Callable[[], None] | None = None,
        service_rows: bool = False,
        allow_publication: bool = False,
    ) -> tuple[dict[str, Any], list[tuple[str, str, int | None]]]:
        status = self.seed_history(outage=outage)
        if after_history is not None:
            after_history()
        first = len(self.lane.requests_seen)
        first_batch = len(self.api.immutable_batches)
        first_graphql = len(self.api.graphql_operations)
        posts = self.api.posts.copy()
        log_hops: list[tuple[str, str, int]] = []
        cold = False
        opened = self.api.open
        service = core.service
        artifact = core.GitHub.artifact
        saved: list[dict[str, Any]] = []
        failures: list[tuple[int, str]] = []

        def transport(request: Request, timeout: float) -> BytesIO:
            nonlocal cold
            client = self.case.client
            assert client is not None
            path = request.selector
            if cold_final and not cold and client._ordinary_final is not None:
                cold = True
                objects = client._ordinary_objects
                stock_reader = client._ordinary_stock
                assert objects is not None and stock_reader is not None
                self.assertIsNotNone(stock_reader.digests)
                self.assertIs(stock_reader.digests, client._retained_reader_digests)
                # Occupy the actual bounded cache, just as the stock sparse
                # final-ceiling control does. Sealed reader digests stay intact.
                objects.trees.clear()
                objects.entries.clear()
                objects.bodies.clear()
                objects.trees.update({("other", f"{i:040x}"): {} for i in range(8)})
                objects.bodies.update(
                    {("other", f"{i:040x}", "unrelated"): b"" for i in range(128)}
                )
            if log_redirects and path.startswith("/step/"):
                self.assertIsNone(request.get_header("Authorization"))
                _, _, phase, job, step = path.split("/")
                log_hops.append((phase, "body", client.requests))
                return BytesIO(self.api.step_log(int(job), int(step)))
            if log_redirects and path.endswith("/logs"):
                phase = "final" if client._ordinary_final is not None else "initial"
                _, _, job, _, step, _ = path.rsplit("/", 6)[-6:]
                header = Message()
                header["Location"] = f"https://step.example.invalid/step/{phase}/{job}/{step}"
                log_hops.append((phase, "redirect", client.requests))
                raise HTTPError(request.full_url, 302, "fixture signed step", header, None)
            return opened(request, timeout)

        def observe_artifact(api: core.GitHub, artifact_id: int) -> bytes:
            before = api.requests
            try:
                return artifact(api, artifact_id)
            except core.EligibilityError as error:
                if api is self.case.client and artifact_id == PREDECESSOR + 10000:
                    failures.append((api.requests - before, str(error)))
                raise

        def observe_service(
            api: core.GitHub,
            *,
            event_name: str,
            event: dict[str, Any],
            implementation: str,
            run_id: int,
            output: Path,
            now: datetime | None = None,
            scoped_retry: ScopedRetry | None = None,
        ) -> dict[str, Any]:
            bound = (
                core.GitHub(api.repository, "independent-inert-client")
                if self.wrong_client
                else api
            )
            self.proposed_client = bound
            if self.change_credential:
                self.assertIs(api, self.appointed_client)
                api.token = "replaced-inert-credential"
            if service_rows:
                # The stock joined harness defaults to an empty queue and one PR.
                # Offer the second test's actual wire rows only for this visit.
                self.api.responses[stock.QUEUE_RUNS] = {
                    "workflow_runs": [
                        {
                            **self.lane.original_run,
                            "id": 66,
                            "event": "merge_group",
                            "head_sha": stock.Q,
                            "pull_requests": [],
                        }
                    ]
                }
                self.api.responses[stock.OPEN_ROWS] = [self.lane.pr, self.visit.other]
            with self.bracket(bound):
                state = service(
                    bound if self.substitute_service else api,
                    event_name=event_name,
                    event=event,
                    implementation=implementation,
                    run_id=run_id,
                    output=output,
                    now=now,
                    scoped_retry=scoped_retry,
                )
            saved.append(json.loads(output.read_bytes()))
            return state

        with (
            patch.object(stock.joined, "EDGE", EDGE),
            patch.object(core, "service", side_effect=observe_service),
            patch.object(core.GitHub, "artifact", observe_artifact),
            patch.object(self.api, "open", side_effect=transport),
            self.archive_outage() if still_missing else nullcontext(),
            self.reader_appointment(),
        ):
            state = self.owner.visit(extra_attempt_reads=extra_attempt_reads)
        wire = self.lane.requests_seen[first:]
        client = self.case.client
        assert client is not None
        frontier = state["recovery_frontier"]
        quote = self.case.quote
        queue = f"/repos/{self.api.repository}/{stock.QUEUE_RUNS}"
        self.batches = self.api.immutable_batches[first_batch:]
        self.graphql = self.api.graphql_operations[first_graphql:]
        self.log_hops = log_hops
        self.dense_evidence: dict[str, Any] = {
            "paid_requests": client.requests,
            "wire_requests": len(wire),
            "download_failures": failures,
            "predecessor_downloads": [
                code
                for method, path, code in wire
                if method == "GET" and path == f"/archive/{PREDECESSOR + 10000}"
            ],
            "queue_discovery": sum(path == queue for _, path, _ in wire),
            "ordinary_discovery": self.graphql.count("ordinary"),
            "batches": [list(batch) for batch in self.batches],
            "log_hops": log_hops,
            "request_phases": self.case.hops.copy(),
            "quote": None
            if quote is None
            else {field: quote[field] for field in ("before", "cap", "setup", "claim", "required")},
            "state_source": state["state_source"],
            "reports": {head: report["status"] for head, report in state["reports"].items()},
            "errors": state["infrastructure_errors"],
            "scan": {key: state[key] for key in SCAN_FIELDS},
            "authority": frontier["authority"],
            "observation_only": frontier["observation_only"],
            "fence": frontier["fence"],
            "legacy_fence": frontier.get("legacy_fence"),
            "observation_gaps": frontier.get("observation_gaps"),
            "pending": frontier["pending"],
            "approval_reads": len(self.owner.lane.approval_reads),
            "writes": self.case.writes.copy(),
            "provider_writes": len(self.api.posts) - len(posts),
            "retry_sends": len(self.lane.send_hops),
        }
        # The visit counter includes local witness and registry debits in addition to
        # physical requests. Count redirect and error attempts using the same client.
        self.assertGreaterEqual(client.requests, len(wire) + len(log_hops))
        self.assertLessEqual(client.requests, 468)
        self.assertEqual(saved, [state])
        self.assertEqual(self.api.responses[stock.LIST], status)
        self.assertIs(state["recovery_frontier"]["authority"], False)
        self.assertIs(state["recovery_frontier"]["observation_only"], True)
        if not allow_send:
            if not allow_publication:
                self.assertEqual(self.api.posts, posts)
            self.assertEqual(self.case.writes, [])
            self.assertEqual(
                (state["reruns"], state["ordinary_subjects"], state["recoveries"]), ({}, {}, {})
            )
            self.assertEqual(self.owner.lane.approval_reads, [])
            self.assertFalse(self.lane.debits)
            self.visit.assert_no_effect()
        return state, wire

    def assert_queue_before_ordinary(self, wire: list[tuple[str, str, int | None]]) -> None:
        queue = ("GET", f"/repos/{self.api.repository}/{stock.QUEUE_RUNS}", 200)
        ordinary = ("POST", "/graphql", 200)
        self.assertEqual(wire.count(queue), 1)
        self.assertEqual(self.graphql.count("ordinary"), 1)
        graphql_rows = [index for index, row in enumerate(wire) if row == ordinary]
        self.assertEqual(len(graphql_rows), len(self.graphql))
        self.assertLess(wire.index(queue), graphql_rows[self.graphql.index("ordinary")])

    def assert_unbatched_dense_refusal(self) -> None:
        state, wire = self.examine_writer(outage=False, still_missing=False)
        self.assertEqual(state["reports"][stock.N]["status"], "pass")
        self.assert_queue_before_ordinary(wire)
        self.assertEqual(state["state_source"], f"trusted-run:{EDGE}")
        self.assertNotIn("observation_gaps", state["recovery_frontier"])
        self.assertEqual(state["recovery_frontier"]["pending"], [])
        receipt = self.owner.receipt
        assert receipt is not None
        self.assertEqual(
            (receipt.run_id, receipt.run_attempt, receipt.artifact_id),
            (stock.PASS, 1, stock.PASS + 10000),
        )
        self.assertEqual(
            self.visit.hosted_read(
                "fresh exact waiter", "pull_request", "pass", attempt=2, publisher=stock.PASS
            ),
            [],
        )
        for run in (
            ANCHOR,
            stock.HOLD,
            stock.PASS,
            stock.OTHER_PR,
            stock.OTHER_QUEUE,
            *SUPPLEMENTAL,
        ):
            self.assertIn(("GET", f"/archive/{run + 10000}", 200), wire)
            self.assertIn(
                ("GET", f"/repos/{self.api.repository}/actions/artifacts/{run + 10000}/zip", 302),
                wire,
            )
        quote, client = self.case.quote, self.case.client
        assert quote is not None and client is not None
        self.assertEqual(
            (quote["scheduled_cap"], quote["cap"], quote["setup"], quote["claim"]),
            (500, 468, 13, 115),
        )
        self.assertEqual(quote["before"], client.requests)
        self.assertEqual(quote["required"], quote["setup"] + quote["claim"])
        self.assertEqual((quote["before"], quote["required"]), (418, 128))
        self.assertEqual(self.batches, [])
        self.assertGreater(quote["before"] + quote["required"], quote["cap"])
        self.assertIn(REFUSAL, state["infrastructure_errors"])

    def assert_missing_archive(
        self, state: dict[str, Any], wire: list[tuple[str, str, int | None]]
    ) -> None:
        self.assertIn(("GET", f"/archive/{PREDECESSOR + 10000}", 404), wire)
        self.assertIn(
            (
                "GET",
                f"/repos/{self.api.repository}/actions/artifacts/{PREDECESSOR + 10000}/zip",
                302,
            ),
            wire,
        )
        failed_downloads = wire.count(("GET", f"/archive/{PREDECESSOR + 10000}", 404))
        self.assertGreater(failed_downloads, 0)
        self.assertEqual(
            self.dense_evidence["download_failures"], [(2, MISSING_DOWNLOAD)] * failed_downloads
        )
        self.assertNotIn(("GET", f"/archive/{PREDECESSOR + 10000}", 200), wire)
        self.assertEqual(state["state_source"], "incomplete-observation")
        frontier = state["recovery_frontier"]
        self.assertEqual(frontier["fence"], MISSING_DOWNLOAD)
        self.assertEqual(frontier["legacy_fence"], stock.GLOBAL_FENCE)
        self.assertEqual(frontier["cutover"], self.case.cutover)
        self.assertEqual(frontier["predecessor_run_id"], ANCHOR)
        self.assertIs(frontier["cutover_terminal"], False)
        self.assertEqual(frontier["observation_gaps"], [PREDECESSOR])
        self.assertEqual(frontier["pending"], [{"run_id": PREDECESSOR, "run_attempt": 1}])
        self.assertIsNone(self.case.quote)
        self.assertEqual(self.case.grants, [])
        self.assertEqual(self.case.enrolled, [])


class UnbatchedDenseOrdinary747Tests(DenseOrdinaryFixture):
    def test_healthy_dense_stock_path_still_pays_418_and_refuses(self) -> None:
        self.assert_unbatched_dense_refusal()

    def test_missing_predecessor_paid_start_guard_defers_scans(self) -> None:
        state, wire = self.examine_writer(outage=True, still_missing=True)
        self.assert_missing_archive(state, wire)
        self.assertEqual(state["reports"], {})
        self.assertEqual(state["deferred_candidates"], [])
        self.assertEqual(state["no_action_candidates"], [])
        self.assertEqual(
            state["infrastructure_errors"],
            [
                "Prior dependency observations remain incomplete within the history window",
                f"Recovery suspended: {MISSING_DOWNLOAD}",
                "Recovery deferred: another service attempt has no completed closure yet",
                "Remaining candidates deferred to preserve evaluation/state budget",
            ],
        )
        self.assertEqual(self.dense_evidence["paid_requests"], 253)
        self.assertEqual(self.dense_evidence["queue_discovery"], 0)
        self.assertEqual(self.dense_evidence["ordinary_discovery"], 0)
        previous = core.decode_artifact(self.api.archives[EDGE + 10000])
        self.assertEqual(state["dependency_state"], previous["dependency_state"])
        self.assertEqual(
            {key: state[key] for key in SCAN_FIELDS}, {key: previous[key] for key in SCAN_FIELDS}
        )
        self.assertIsNone(self.owner.receipt)


class DenseOrdinary747Tests(DenseOrdinaryFixture):
    use_batches = True

    def assert_batch_bindings(self, *, full_snapshot: bool) -> None:
        from boxferry_ci import admission_job

        trees = {
            rev: {
                row["path"]: (row["mode"], row["sha"])
                for row in self.api.responses[f"git/trees/{rev}?recursive=1"]["tree"]
            }
            for rev in (stock.P, stock.N, stock.C)
        }
        paths = {
            path
            for path in trees[stock.P]
            if path.startswith(".github/workflows/") and path not in admission_job.PINNED_WORKFLOWS
        } | {*LOCK_PATHS, "Cargo.lock"}
        if full_snapshot:
            paths.update(OPERATIONAL)
            self.assertEqual(trees[stock.P]["scripts/podman-live-conformance.sh"][0], "100755")
        authority = (".github/automation.json", "scripts/shared-validation-policy.json")
        groups = (
            {(stock.C, path) for path in recovery.SCOPED_READER_CLOSURE},
            {
                (stock.P, path)
                for path in (
                    ".github/dependency-retry-accounting.json",
                    ".github/workflows/dependency-eligibility.yml",
                )
            },
            {
                (stock.P, path)
                for path in (*authority, *admission_job.PINNED_WORKFLOWS)
                if path != ".github/workflows/dependency-eligibility.yml"
            },
            {(stock.P, path) for path in paths}
            | {(stock.N, path) for path in (*LOCK_PATHS, "Cargo.lock")},
            {(stock.N, path) for path in authority}
            | {(stock.C, path) for path in recovery.READER_CLOSURE},
        )
        self.assertNotEqual(trees[stock.P]["Cargo.lock"][1], trees[stock.N]["Cargo.lock"][1])
        self.assertEqual(
            self.batches,
            [tuple(trees[rev][path][1] for rev, path in sorted(group)) for group in groups],
        )

    def assert_four_log_redirects(self) -> None:
        for phase in ("initial", "final"):
            rows = [(kind, paid) for scope, kind, paid in self.log_hops if scope == phase]
            self.assertEqual([kind for kind, _ in rows], ["redirect", "body", "redirect", "body"])
            self.assertEqual([rows[i + 1][1] - rows[i][1] for i in (0, 2)], [1, 1])

    def test_dense_positive_uses_stock_cache_and_five_batches(self) -> None:
        state, wire = self.examine_writer(outage=False, still_missing=False, allow_send=True)
        self.assert_batch_bindings(full_snapshot=False)
        self.assert_queue_before_ordinary(wire)
        quote, client = self.case.quote, self.case.client
        assert quote is not None and client is not None
        self.assertEqual((quote["before"], quote["required"], quote["cap"]), (338, 128, 468))
        self.assertEqual(quote["time_required"], 101.5)
        self.assertGreater(quote["time_left"], quote["time_required"])
        self.assertEqual(state["infrastructure_errors"], [stock.SCOPED_FENCE])
        self.assertEqual(state["reruns"], {stock.N: stock.admission.RUN})
        self.assertEqual(self.case.writes, ["admit", "intent", "charge"])
        self.owner.lane.protected_debit.assert_called_once()
        (opened,) = self.owner.opened
        self.assertLessEqual(opened, 468)
        self.assertEqual((self.owner.initiations, self.lane.send_hops), ([opened], [opened]))
        self.assertEqual(self.api.posts.count(stock.shared.RAW_POST), 1)
        self.assertEqual(
            [last - first for name, first, last, _ in self.case.hops if name == "witness"], [3, 3]
        )

    def test_full_snapshot_natural_cache_preserves_paid_log_redirects(self) -> None:
        self.full_snapshot = True
        self.seed_locks()
        state, wire = self.examine_writer(
            outage=False, still_missing=False, allow_send=True, log_redirects=True
        )
        self.assert_batch_bindings(full_snapshot=True)
        self.assert_four_log_redirects()
        self.assert_queue_before_ordinary(wire)
        quote, client = self.case.quote, self.case.client
        assert quote is not None and client is not None
        self.assertEqual((quote["before"], quote["setup"], quote["claim"]), (340, 13, 115))
        self.assertEqual(quote["cap"], 468)
        self.assertLess(client.requests, 468)
        self.assertEqual(state["infrastructure_errors"], [stock.SCOPED_FENCE])
        self.assertEqual(state["reruns"], {stock.N: stock.admission.RUN})
        self.assertEqual(self.case.writes, ["admit", "intent", "charge"])
        self.owner.lane.protected_debit.assert_called_once()
        self.assertEqual(len(self.owner.opened), 1)
        self.assertEqual(self.owner.opened, self.lane.send_hops)
        self.assertEqual(self.api.posts.count(stock.shared.RAW_POST), 1)

    def test_healthy_dense_batched_retry_fits_at_468_with_ambiguous_reply(self) -> None:
        self.full_snapshot = True
        self.seed_locks()
        self.owner.lost_reply = True
        state, wire = self.examine_writer(
            outage=False, still_missing=False, allow_send=True, log_redirects=True, cold_final=True
        )
        self.assert_batch_bindings(full_snapshot=True)
        self.assert_four_log_redirects()
        self.assert_queue_before_ordinary(wire)
        self.assertEqual(state["reports"][stock.N]["status"], "pass")
        self.assertEqual(state["state_source"], f"trusted-run:{EDGE}")
        self.assertNotIn("observation_gaps", state["recovery_frontier"])
        self.assertIn(stock.LOST_REPLY, state["infrastructure_errors"])
        quote = self.case.quote
        assert quote is not None
        self.assertEqual(
            (quote["before"], quote["cap"], quote["setup"], quote["claim"]), (340, 468, 13, 115)
        )
        self.assertEqual(quote["time_required"], 101.5)
        self.assertGreater(quote["time_left"], quote["time_required"])
        self.assertEqual(self.case.writes, ["admit", "intent", "charge"])
        for observed in (
            self.owner.lane.protected_enrollment,
            self.owner.lane.protected_intent,
            self.owner.lane.protected_debit,
        ):
            observed.assert_called_once()
        (witness,) = self.owner.confirmed
        self.assertEqual(
            [(start, end) for name, start, end, _ in self.case.hops if name == "witness"],
            [(371, 374), (463, 466)],
        )
        self.assertEqual(
            (self.owner.initiations, self.owner.opened, self.lane.send_hops), ([468], [468], [468])
        )
        self.assertEqual(self.api.posts.count(stock.shared.RAW_POST), 1)
        self.assertEqual(state["reruns"], {stock.N: stock.admission.RUN})
        self.assertEqual(
            state["ordinary_subjects"],
            {recovery.ordinary_subject(17, stock.shared.H): stock.admission.RUN},
        )
        receipt = self.owner.receipt
        assert receipt is not None
        self.assertEqual(
            (receipt.run_id, receipt.run_attempt, receipt.artifact_id),
            (stock.PASS, 1, stock.PASS + 10000),
        )
        self.assertEqual(
            self.visit.hosted_read(
                "fresh exact waiter", "pull_request", "pass", attempt=2, publisher=stock.PASS
            ),
            [],
        )
        queued_node = {
            "baseCommit": {"oid": stock.P},
            "headCommit": {"oid": stock.OTHER_MERGE},
            "pullRequest": {"number": stock.PR, "headRefOid": stock.OTHER_HEAD},
        }
        with patch.object(self.api, "queue_nodes", [queued_node]):
            self.assertEqual(
                self.visit.hosted_read(
                    "separate queue receipt",
                    "merge_group",
                    "pass",
                    head=stock.Q,
                    number=stock.PR,
                    source=stock.OTHER_HEAD,
                    publisher=stock.OTHER_QUEUE,
                ),
                [],
            )
        for run in (
            ANCHOR,
            stock.HOLD,
            stock.PASS,
            stock.OTHER_PR,
            stock.OTHER_QUEUE,
            *SUPPLEMENTAL,
        ):
            self.assertIn(("GET", f"/archive/{run + 10000}", 200), wire)
        for role in (stock.P, stock.N):
            self.assertIn(
                ("GET", f"/repos/{self.api.repository}/contents/uv.lock?ref={role}", 404), wire
            )

        self.revisit_charge(state, witness)

    def revisit_charge(
        self, state: dict[str, Any], witness: retry_accounting.VerifiedClaim, *, sends: int = 1
    ) -> None:
        (selected,) = self.case.enrolled
        writer = selected.admission.writer
        self.case.known[writer.scope] = writer, selected.admission.invocation
        close = self.case.store.close(writer.scope, self.case.maintenance)
        self.assertEqual(self.case.store.settle(close, self.case.maintenance), (witness.charge,))
        self.visit.archive_service_state(
            self.case.writer_row, state, core.utc(state["observed_at"])
        )
        next_number = self.case.writer_row["run_number"] + 1
        successor = {**self.case._rotate(), "run_number": next_number}
        self.case.writer_row = successor
        self.case.subject.writer = retry_accounting.Writer(self.case.scope(WRITER + 1), 1123)
        self.api.add(successor)
        self.api.responses[f"actions/runs/{WRITER + 1}/attempts/1"] = deepcopy(successor)
        attempts_before_revisit = len(self.api.immutable_batches)
        store = self.case.store
        approval_reads = len(self.owner.lane.approval_reads)
        with (
            patch.object(stock, "REVISIT", WRITER + 1),
            patch.object(stock.joined, "EDGE", EDGE),
        ):
            # The stock bridge is one-use and the same journal cannot be
            # re-opened as a fresh bridge. Keep the durable real-store control.
            self.owner.appoint_bounded_transport = False
            self.owner.allocate()
            appointment = self.owner.appointment
            assert appointment is not None
            with self.assertRaisesRegex(
                retry_accounting.Refused, "^local execution was already selected on this bridge$"
            ) as declined:
                self.owner.appoint_stock_execution(appointment)
            self.owner.lost_reply = False
            later = self.owner.visit(close, prior_admission=witness.admission)
        self.assertIs(self.case.store, store)
        self.assertEqual(len(self.api.immutable_batches), attempts_before_revisit)
        receiver, client = self.case.receiver, self.case.client
        assert receiver is not None and receiver.claim_observer is not None and client is not None
        self.assertIsNot(client, self.appointed_client)
        settlement = receiver.claim_observer.subject_settlement
        assert settlement is not None
        aliases = {
            f"run:{stock.admission.RUN}",
            f"tested:{stock.N}",
            f"subject:{recovery.ordinary_subject(17, stock.shared.H)}",
        }
        self.assertEqual(set(settlement.spent_aliases), aliases)
        self.assertEqual(set(witness.admission.binding.allowance_keys), aliases)
        (retired,) = settlement.retirements
        self.assertEqual((retired.close, retired.charges), (close, (witness.charge,)))
        self.assertEqual(len(self.owner.lane.approval_reads), approval_reads)
        self.owner.lane.protected_debit.assert_called_once()
        self.dense_evidence["successor"] = {
            "writer": successor["id"],
            "paid_requests": client.requests,
            "appointment_denial": str(declined.exception),
            "aliases": sorted(aliases),
            "retry_sends": len(self.lane.send_hops),
        }
        self.assertEqual(later["reruns"], state["reruns"])
        self.assertEqual(later["ordinary_subjects"], state["ordinary_subjects"])
        self.assertEqual(self.api.posts.count(stock.shared.RAW_POST), sends)
        self.assertEqual(len(self.owner.opened), sends)
        self.assertEqual(len(self.lane.send_hops), sends)
        self.assertEqual(self.case.writes, ["admit", "intent", "charge"])

    def test_exact_reader_replaced_inside_cutoff_cannot_open_or_replay(self) -> None:
        witnessed: list[retry_accounting.VerifiedClaim] = []
        replaced_at: list[int] = []
        late_lookups: list[int] = []

        def arm() -> None:
            execution = self.owner.stock_execution
            assert execution is not None
            owner = execution.owner
            assert isinstance(owner, Mock)
            ordered = self.case.custody._ordered

            @contextmanager
            def at_cutoff(
                parent: retry_routes.RequestMeter, *, on_success: Callable[[], None] | None = None
            ) -> Generator[retry_routes.RequestMeter]:
                with ordered(parent, on_success=on_success) as meter:
                    yield meter
                window = core._RETAINED_RETRY_WINDOW.get()
                if window is None or on_success is None:
                    return
                client = self.appointed_client
                self.assertIs(window.client, client)
                self.assertIs(owner.require_current(execution), execution.principal)
                witness, decision = execution._final, execution._decision
                assert witness is not None and decision is not None
                self.assertIs(decision.selection, execution.selected)
                self.assertTrue(decision.consumed)
                current = owner.ordinary_blob_reader(execution)
                replacement = bridge.OrdinaryBlobReader.for_client(execution, client)
                self.assertIsNot(current, replacement)
                self.assertTrue(replacement.matches(execution, client))
                witnessed.append(witness)
                replaced_at.append(client.requests)

                def replace_reader(candidate: bridge.LocalExecution) -> bridge.OrdinaryBlobReader:
                    self.assertIs(candidate, execution)
                    late_lookups.append(client.requests)
                    return replacement

                # The real ordered callback has completed. Only this read
                # appointment changes before control returns to the cutoff.
                owner.ordinary_blob_reader.side_effect = replace_reader

            self.enterContext(patch.object(self.case.custody, "_ordered", side_effect=at_cutoff))

        state, _ = self.examine_writer(
            outage=False, still_missing=False, allow_send=True, after_history=arm
        )
        self.assert_batch_bindings(full_snapshot=False)
        (witness,) = witnessed
        (paid,) = replaced_at
        self.assertEqual(set(late_lookups), {paid})
        self.assertEqual(self.appointed_client.requests, paid)
        self.assertLessEqual(paid, 468)
        quote = self.case.quote
        assert quote is not None
        self.assertEqual((quote["before"], quote["required"], quote["cap"]), (338, 128, 468))
        self.assertEqual(state["reruns"], {stock.N: stock.admission.RUN})
        self.assertEqual(self.case.writes, ["admit", "intent", "charge"])
        self.owner.lane.protected_debit.assert_called_once()
        self.assertEqual((self.owner.opened, self.lane.send_hops), ([], []))
        self.assertNotIn(stock.shared.RAW_POST, self.api.posts)
        self.dense_evidence["reader_replaced_at_cutoff"] = {
            "paid": paid,
            "cutoff_returns": self.owner.initiations.copy(),
        }
        self.revisit_charge(state, witness, sends=0)

    def expect_owner_lookup_deadline(
        self,
        api: core.GitHub,
        operation: Callable[[], object],
        hops: list[tuple[str, str, int]],
        observed: list[dict[str, Any]],
    ) -> None:
        execution = self.owner.stock_execution
        objects = api._ordinary_objects
        assert execution is not None and objects is not None and objects.blob_batches is not None
        owner = execution.owner
        assert isinstance(owner, Mock)
        appointed = owner.ordinary_blob_reader.side_effect
        assert callable(appointed)
        work = api._scheduled_work
        assert work is not None
        narrow, broad = api.deadline, min(objects.blob_batches.deadline, work.deadline)
        clock = time.monotonic()
        self.assertLess(clock, narrow)
        self.assertLess(narrow, broad)
        paid, wire = api.requests, len(self.lane.requests_seen)
        advanced: list[float] = []

        def lookup(candidate: bridge.LocalExecution) -> bridge.OrdinaryBlobReader:
            nonlocal clock
            reader = appointed(candidate)
            if (
                not advanced
                and api.requests == paid + len(hops)
                and self.lane.requests_seen[wire:] == hops
            ):
                self.assertIs(candidate, execution)
                self.assertTrue(reader.matches(candidate, api))
                self.assertLess(clock, narrow)
                clock = narrow
                advanced.append(clock)
            return reader

        with (
            patch.object(core, "time", SimpleNamespace(monotonic=lambda: clock, sleep=time.sleep)),
            patch.object(owner.ordinary_blob_reader, "side_effect", lookup),
        ):
            try:
                operation()
            except core.ProofDeadline:
                self.assertEqual(advanced, [narrow])
                self.assertEqual(api.requests, paid + len(hops))
                self.assertEqual(self.lane.requests_seen[wire:], hops)
                observed.append(
                    {
                        "before": paid,
                        "after": api.requests,
                        "wire_after": wire + len(hops),
                        "wire_hops": hops,
                        "narrow": narrow,
                        "broader": broad,
                        "sampled": advanced[0],
                    }
                )
                raise
            self.fail("protected lookup returned proof at its expired deadline")

    def test_receipt_memo_refuses_owner_return_at_narrow_deadline(self) -> None:
        enrolled = admission_job.enrolled_receipt_base
        observed: list[dict[str, Any]] = []

        def at_memo(api: core.GitHub, base: str, implementation: str) -> bool:
            objects = api._ordinary_objects
            if (
                api is self.appointed_client
                and objects is not None
                and objects.blob_batches is not None
                and (base, implementation) == (stock.P, stock.C)
                and api._admission_receipt_bases.get((base, implementation)) is True
                and api.deadline < objects.blob_batches.deadline
            ):
                self.assertLessEqual(api.deadline, time.monotonic() + 10)
                self.expect_owner_lookup_deadline(
                    api, lambda: enrolled(api, base, implementation), [], observed
                )
                self.fail("expired enrollment memo returned")
            return enrolled(api, base, implementation)

        def arm() -> None:
            self.enterContext(
                patch.object(admission_job, "enrolled_receipt_base", side_effect=at_memo)
            )

        state, _ = self.examine_writer(outage=False, still_missing=False, after_history=arm)
        (proof,) = observed
        self.assertEqual(self.appointed_client.requests, proof["after"])
        self.assertEqual(len(self.lane.requests_seen), proof["wire_after"])
        self.assertNotIn(stock.N, state["reports"])
        self.assertIsNone(self.case.quote)
        self.dense_evidence["receipt_memo_deadline"] = proof

    def test_paid_final_cache_miss_refuses_owner_return_at_narrow_deadline(self) -> None:
        file_bytes = core.file_bytes
        observed: list[dict[str, Any]] = []

        def at_file(api: core.GitHub, path: str, head: str) -> bytes | None:
            objects = api._ordinary_objects
            key = (api.repository, head, path)
            if (
                api is self.appointed_client
                and api._ordinary_final is not None
                and objects is not None
                and objects.blob_batches is not None
                and key in objects.blob_batches.expected
                and key not in objects.entries
                and (api.repository, head) not in objects.trees
            ):
                stock_reader = api._ordinary_stock
                assert stock_reader is not None and stock_reader.digests is not None
                self.assertIs(stock_reader.digests, api._retained_reader_digests)
                route = f"/repos/{api.repository}/contents/{path}?ref={head}"
                with api.proof_window(min(time.monotonic() + 2, api.deadline - 1)):
                    self.expect_owner_lookup_deadline(
                        api, lambda: file_bytes(api, path, head), [("GET", route, 200)], observed
                    )
                self.fail("expired final Contents proof returned")
            return file_bytes(api, path, head)

        def arm() -> None:
            self.enterContext(patch.object(core, "file_bytes", side_effect=at_file))

        state, _ = self.examine_writer(
            outage=False, still_missing=False, allow_send=True, cold_final=True, after_history=arm
        )
        (proof,) = observed
        self.assertEqual(self.appointed_client.requests, proof["after"])
        self.assertEqual(len(self.lane.requests_seen), proof["wire_after"])
        self.assertEqual(state["reruns"], {stock.N: stock.admission.RUN})
        self.assertEqual(self.case.writes, ["admit", "intent", "charge"])
        self.owner.lane.protected_debit.assert_called_once()
        self.assertEqual(
            (self.owner.initiations, self.owner.opened, self.lane.send_hops), ([], [], [])
        )
        self.assertNotIn(stock.shared.RAW_POST, self.api.posts)
        self.dense_evidence["final_contents_deadline"] = proof

    def test_same_base_queue_and_unrelated_ordinary_keep_independent_stock_reads(self) -> None:
        # A distinct shorter history leaves budget for all three candidates.
        # Closures, aliases and the 31-position price controls stay separate.
        self.supplemental = (PREDECESSOR, EDGE)
        roles = ((stock.Q, "merge_group"), (stock.OTHER_MERGE, "pull_request"))
        confirmed: list[tuple[str, str, int, int]] = []
        evaluated: list[tuple[str, str, int, int, bool]] = []
        current = stock.shared.STILL_CURRENT
        evaluate = core.evaluate

        def verify_current(api: core.GitHub, candidate: core.Candidate, branch: str) -> bool:
            before = api.requests
            outcome = current(api, candidate, branch)
            if candidate.head in {stock.Q, stock.OTHER_MERGE} and outcome:
                self.assertEqual(candidate.base, stock.P)
                self.assertEqual(candidate.source_head, stock.OTHER_HEAD)
                confirmed.append((candidate.head, candidate.scope, before, api.requests))
            return outcome

        def verify_evaluation(
            api: core.GitHub,
            candidate: core.Candidate,
            state: dict[str, Any],
            now: datetime,
            *,
            historical: bool = False,
            snapshots: core._HistoricalSnapshots | None = None,
        ) -> dict[str, Any]:
            before = api.requests
            objects = api._ordinary_objects
            optimized = objects is not None and objects.blob_batches is not None
            result = evaluate(
                api, candidate, state, now, historical=historical, snapshots=snapshots
            )
            evaluated.append((candidate.head, candidate.scope, before, api.requests, optimized))
            return result

        def offer_live_candidates() -> None:
            self.api.queue_nodes = [
                {
                    "baseCommit": {"oid": stock.P},
                    "headCommit": {"oid": stock.OTHER_MERGE},
                    "pullRequest": {"number": stock.PR, "headRefOid": stock.OTHER_HEAD},
                }
            ]
            # Keep the earlier writer archives. Model the two unrelated status
            # pages without their prior status pointers, so these independent
            # reports must establish their own publication and waiter receipts.
            for head, _ in roles:
                self.api.responses[f"commits/{head}/statuses?per_page=100"] = []
            self.enterContext(
                patch.object(stock.shared, "STILL_CURRENT", side_effect=verify_current)
            )
            self.enterContext(patch.object(core, "evaluate", side_effect=verify_evaluation))

        state, wire = self.examine_writer(
            outage=True,
            still_missing=True,
            after_history=offer_live_candidates,
            service_rows=True,
            allow_publication=True,
        )
        self.assert_queue_before_ordinary(wire)
        self.assertEqual(set(state["reports"]), {stock.N, stock.Q, stock.OTHER_MERGE})
        self.assertEqual(
            [(head, role, optimized) for head, role, _, _, optimized in evaluated],
            [
                (stock.Q, "merge_group", False),
                (stock.N, "pull_request", True),
                (stock.OTHER_MERGE, "pull_request", False),
            ],
        )
        self.assertTrue(all(last > first for _, _, first, last, _ in evaluated))
        self.assertEqual(state["recovery_frontier"]["observation_gaps"], [PREDECESSOR])
        self.assertIsNone(self.case.quote)
        self.assertTrue(self.batches)
        self.assertLess(len(self.batches), 5)
        base_manifest = (
            f"/repos/{self.api.repository}/contents/{recovery.MANIFEST_PATH}?ref={stock.P}"
        )
        self.assertIn(("GET", base_manifest, 200), wire)
        receipts = []
        for head, scope in roles:
            lock = f"/repos/{self.api.repository}/contents/Cargo.lock?ref={head}"
            self.assertIn(("GET", lock, 200), wire)
            self.assertTrue(
                any(
                    sha == head and role == scope and last > first
                    for sha, role, first, last in confirmed
                )
            )
            report = state["reports"][head]
            context = core.admission_status_name(
                stock.C, scope, stock.PR if scope == "pull_request" else None
            )
            self.assertEqual(
                (
                    report["status"],
                    report["candidate_sha"],
                    report["base_sha"],
                    report["source_head_sha"],
                    report["pull_request"],
                    report["scope"],
                    report[core.ADMISSION_RECEIPT_CONTEXT],
                ),
                ("pass", head, stock.P, stock.OTHER_HEAD, stock.PR, scope, context),
            )
            page = self.api.responses[f"commits/{head}/statuses?per_page=100"]
            (row,) = page
            self.assertEqual((row["state"], row["context"]), ("success", context))
            self.assertTrue(row["target_url"].endswith(f"/actions/runs/{WRITER}"))
            receipts.append((head, scope, context, row["id"]))
        self.assertNotEqual(receipts[0][2:], receipts[1][2:])
        self.visit.archive_service_state(
            self.case.writer_row, state, core.utc(state["observed_at"])
        )
        for head, scope in roles:
            self.assertEqual(
                self.visit.hosted_read(
                    "independent same-base receipt",
                    scope,
                    "pass",
                    head=head,
                    number=stock.PR,
                    source=stock.OTHER_HEAD,
                    publisher=WRITER,
                ),
                [],
            )
        self.dense_evidence.update(
            live_current=confirmed, evaluation=evaluated, independent_receipts=receipts
        )

    def test_batched_ordinary_does_not_send_after_final_graph_moves(self) -> None:
        self.case.change_at_witness = True
        state, _ = self.examine_writer(outage=False, still_missing=False, allow_send=True)
        self.assert_batch_bindings(full_snapshot=False)
        self.assertEqual(self.case.writes, ["admit", "intent", "charge"])
        self.assertEqual(len(self.owner.lane.approval_reads), 1)
        self.owner.lane.protected_debit.assert_called_once()
        self.assertEqual(state["reruns"], {stock.N: stock.admission.RUN})
        self.assertEqual(
            state["ordinary_subjects"],
            {recovery.ordinary_subject(17, stock.shared.H): stock.admission.RUN},
        )
        self.assertEqual(
            (self.owner.initiations, self.owner.opened, self.lane.send_hops), ([], [], [])
        )
        self.assertNotIn(stock.shared.RAW_POST, self.api.posts)

    def test_owner_revoked_after_second_witness_keeps_debit_without_send(self) -> None:
        witnessed: list[retry_accounting.VerifiedClaim] = []
        paid_at_revocation: list[int] = []

        def arm() -> None:
            execution = self.owner.stock_execution
            assert execution is not None
            owner = execution.owner
            assert isinstance(owner, Mock)
            witness = execution.witness

            def observe(
                decision: custody._Initiation,
                ack: retry_accounting.ClaimAck,
                minimum: retry_accounting.Checkpoint,
                challenge: str,
                evidence: retry_accounting.VerifiedClaim,
                receiver: recovery.ServiceContext | None,
            ) -> None:
                witness(decision, ack, minimum, challenge, evidence, receiver)
                witnessed.append(evidence)
                if len(witnessed) == 2:
                    paid_at_revocation.append(self.appointed_client.requests)
                    owner.require_current.side_effect = retry_accounting.Refused(
                        "fixture owner revoked after second witness"
                    )

            self.enterContext(patch.object(execution, "witness", side_effect=observe))

        state, _ = self.examine_writer(
            outage=False, still_missing=False, allow_send=True, after_history=arm
        )
        self.assert_batch_bindings(full_snapshot=False)
        first, final = witnessed
        self.assertEqual(first.charge, final.charge)
        self.assertNotEqual(first.challenge, final.challenge)
        (paid,) = paid_at_revocation
        self.assertEqual(self.appointed_client.requests, paid)
        self.assertTrue(any("owner" in reason for reason in state["infrastructure_errors"][1:]))
        self.assertEqual(state["reruns"], {stock.N: stock.admission.RUN})
        self.assertEqual(
            state["ordinary_subjects"],
            {recovery.ordinary_subject(17, stock.shared.H): stock.admission.RUN},
        )
        self.assertEqual(self.case.writes, ["admit", "intent", "charge"])
        self.owner.lane.protected_debit.assert_called_once()
        self.assertEqual(
            (self.owner.initiations, self.owner.opened, self.lane.send_hops), ([], [], [])
        )
        self.assertNotIn(stock.shared.RAW_POST, self.api.posts)
        self.dense_evidence["revoked_after_witness"] = paid

    def test_dense_one_paid_read_over_quote_refuses_before_enrollment(self) -> None:
        state, _ = self.examine_writer(
            outage=False,
            still_missing=False,
            extra_attempt_reads=1,
            log_redirects=True,
        )
        self.assert_batch_bindings(full_snapshot=False)
        quote = self.case.quote
        assert quote is not None
        self.assertEqual((quote["before"], quote["required"], quote["cap"]), (341, 128, 468))
        self.assertEqual(state["infrastructure_errors"], [stock.SCOPED_FENCE, RECEIPT_RESERVE])
        self.assertEqual(state["reports"][stock.N]["status"], "pass")
        self.assertGreater(quote["before"] + quote["required"], quote["cap"])
        client = self.case.client
        assert client is not None
        self.assertEqual(client.requests, 341)
        self.assertEqual([phase for phase, _, _ in self.log_hops], ["initial"] * 4)

    def test_option_without_host_bracket_keeps_stock_paid_refusal(self) -> None:
        self.host_bracket = False
        self.assert_unbatched_dense_refusal()

    def test_missing_predecessor_still_fences_after_optimized_discovery(self) -> None:
        state, wire = self.examine_writer(outage=True, still_missing=True)
        self.assert_missing_archive(state, wire)
        self.assert_queue_before_ordinary(wire)
        self.assertIn(MISSING_DOWNLOAD, state["recovery_frontier"]["fence"])
        self.assertNotIn(
            "Remaining candidates deferred to preserve evaluation/state budget",
            state["infrastructure_errors"],
        )
        self.assertTrue(self.batches)
        self.assertLess(len(self.batches), 5)

    def test_restored_predecessor_archive_does_not_close_the_gap(self) -> None:
        state, wire = self.examine_writer(outage=True, still_missing=False)
        self.assertEqual(state["reports"][stock.N]["status"], "pass")
        self.assert_queue_before_ordinary(wire)
        self.assertIn(("GET", f"/archive/{PREDECESSOR + 10000}", 200), wire)
        self.assertEqual(state["state_source"], "incomplete-observation")
        self.assertEqual(state["recovery_frontier"]["observation_gaps"], [PREDECESSOR])
        self.assertIn(
            "PR 17: subject reconciliation lacks the exact live receiver",
            state["infrastructure_errors"],
        )
        self.assertIsNone(self.case.quote)
        self.assertTrue(self.batches)
        self.assertLess(len(self.batches), 5)


def malformed_blob_reply(raw: bytes, fault: str) -> bytes:
    data = json.loads(raw)
    repository = data["data"]["repository"]
    first = repository["blob0"]
    if fault == "duplicate-key":
        return raw.replace(b'"blob0":', b'"blob0":null,"blob0":', 1)
    if fault == "oversized":
        return b" " * (core.MAX_JSON_BYTES + 1)
    if fault == "partial":
        del repository["blob0"]
    elif fault == "extra":
        repository["unexpected"] = first
    elif fault == "null":
        repository["blob0"] = None
    elif fault == "errors":
        data["errors"] = [{"message": "modeled execution error"}]
    elif fault == "outer-repository":
        repository["nameWithOwner"] = "elsewhere/boxferry"
    elif fault == "outer-database-id":
        repository["fullDatabaseId"] = str(int(repository["fullDatabaseId"]) + 1)
    elif fault == "blob-repository":
        first["repository"]["fullDatabaseId"] = 1318220645  # Wrong scalar type.
    elif fault == "object-type":
        first["__typename"] = "Tree"
    elif fault == "oid":
        first["oid"] = "0" * 40
    elif fault == "size":
        first["byteSize"] += 1
    elif fault == "body-oid":
        first["text"] = ("x" if first["text"][0] != "x" else "y") + first["text"][1:]
    elif fault == "binary":
        first["isBinary"] = True
    elif fault == "truncated":
        first["isTruncated"] = True
    elif fault == "non-text":
        first["text"] = 123
    elif fault == "no-body":
        del first["text"]
    else:
        raise AssertionError(f"unrecognized fixture fault: {fault}")
    return json.dumps(data, ensure_ascii=False).encode("utf-8")


class ImmutableBlobRefusal747Tests(DenseOrdinaryFixture):
    use_batches = True

    def assert_no_batch_effect(self) -> None:
        self.assertIsNone(self.case.quote)
        self.assertEqual(self.owner.lane.approval_reads, [])
        self.assertEqual(self.case.writes, [])
        self.assertFalse(self.lane.debits)
        self.visit.assert_no_effect()

    def test_final_prefetch_rejects_partial_reply_without_spend_or_fallback(self) -> None:
        normal = self.api.immutable_reply
        attempts: list[int] = []
        rereads: list[tuple[int, int]] = []
        evaluated: list[tuple[core.Candidate, str, int]] = []
        old_status: list[dict[str, Any]] = []
        old_archive: bytes | None = None
        evaluate = core.evaluate
        prefetch = core._prefetch_ordinary_blobs
        artifact_id = stock.PASS + 10000

        def observe_evaluation(
            api: core.GitHub,
            candidate: core.Candidate,
            state: dict[str, Any],
            now: datetime,
            *,
            historical: bool = False,
            snapshots: core._HistoricalSnapshots | None = None,
        ) -> dict[str, Any]:
            report = evaluate(
                api, candidate, state, now, historical=historical, snapshots=snapshots
            )
            evaluated.append((candidate, report["status"], api.requests))
            return report

        def partial(payload: dict[str, Any]) -> bytes:
            raw = normal(payload)
            batch = len(self.api.immutable_batches)
            attempts.append(batch)
            return malformed_blob_reply(raw, "partial") if batch == 5 else raw

        def arm() -> None:
            nonlocal old_archive
            self.assertEqual(self.api.immutable_batches, [])
            old_status.extend(deepcopy(self.api.responses[stock.LIST]))
            old_archive = self.api.archives[artifact_id]
            self.enterContext(patch.object(self.api, "immutable_reply", side_effect=partial))
            self.enterContext(patch.object(core, "_prefetch_ordinary_blobs", side_effect=acquire))
            self.enterContext(patch.object(core, "evaluate", side_effect=observe_evaluation))

        def acquire(api: core.GitHub, paths: set[tuple[str, str]]) -> None:
            paid = api.requests
            if len(self.api.immutable_batches) != 4:
                prefetch(api, paths)
                return
            [(candidate, status, evaluated_at)] = evaluated
            self.assertEqual(candidate, self.lane.graph)
            self.assertEqual(status, "pass")
            self.assertLess(evaluated_at, paid)
            (receipt,) = self.case.receipts
            self.assertEqual(receipt, self.owner.receipt)
            self.assertEqual(
                (receipt.run_id, receipt.run_attempt, receipt.artifact_id),
                (stock.PASS, 1, artifact_id),
            )
            self.assertEqual(receipt.report["status"], "pass")
            self.assertEqual(receipt.status_page, core.receipt_status_page(old_status))
            objects = api._ordinary_objects
            assert objects is not None and objects.blob_batches is not None
            key = (api.repository, stock.N, "Cargo.lock")
            self.assertIn(key, objects.batch_bodies)
            try:
                prefetch(api, paths)
            except core.EligibilityError:
                # The earlier proof already staged this exact selected body.
                # The same failed proof must not use it even if its caller
                # catches the later decoder refusal.
                before = api.requests
                self.assertEqual(before, paid + 1)
                self.assertTrue(objects.blob_batches.failed)
                self.assertIn(key, objects.blob_batches.expected)
                self.assertFalse(objects.batch_bodies)
                with self.assertRaisesRegex(
                    core.EligibilityError, "^immutable blobs are outside their appointed visit$"
                ):
                    core.file_bytes(api, "Cargo.lock", stock.N)
                rereads.append((before, api.requests))
                raise

        state, wire = self.examine_writer(outage=False, still_missing=False, after_history=arm)
        self.assertEqual(attempts, [1, 2, 3, 4, 5])
        [(before, after)] = rereads
        self.assertEqual(before, after)
        self.assertEqual([len(batch) for batch in self.batches], [11, 2, 6, 36, 30])
        self.assertNotIn(stock.N, state["reports"])
        self.assertEqual(self.api.responses[stock.LIST], old_status)
        self.assertEqual(self.api.archives[artifact_id], old_archive)
        self.assertFalse(
            any(
                method == "POST" and path.endswith(f"/statuses/{stock.N}")
                for method, path, _ in wire
            )
        )
        self.assertIn(
            "PR 17: ordinary immutable blob reply has incomplete repository evidence",
            state["infrastructure_errors"],
        )
        self.dense_evidence.update(
            initial_evaluation_paid=evaluated[0][2],
            retained_receipt=[stock.PASS, 1, artifact_id],
            failed_batch_cache_refusal=[before, after],
        )
        for reader_path in recovery.READER_CLOSURE:
            self.assertFalse(
                any(f"/contents/{reader_path}?ref={stock.C}" in path for _, path, _ in wire)
            )
        self.assert_no_batch_effect()

    def test_late_blob_reply_is_one_paid_request_and_no_send(self) -> None:
        advanced: list[float] = []
        normal = self.api.immutable_reply
        monotonic = time.monotonic

        def now() -> float:
            return advanced[-1] if advanced else monotonic()

        def late(payload: dict[str, Any]) -> bytes:
            raw = normal(payload)
            client = self.case.client
            assert client is not None
            advanced.append(client.deadline)
            return raw

        def arm() -> None:
            clock = SimpleNamespace(monotonic=now, sleep=time.sleep)
            self.enterContext(patch.object(core, "time", clock))
            self.enterContext(patch.object(self.api, "immutable_reply", side_effect=late))

        with self.assertRaises(core.ProofDeadline):
            self.examine_writer(outage=False, still_missing=False, after_history=arm)
        client = self.case.client
        assert client is not None
        self.dense_evidence = {"late_batches": len(advanced), "paid": client.requests}
        self.assertEqual((len(advanced), client.requests), (1, 5))
        self.assert_no_batch_effect()

    def test_invalid_runtime_tree_mode_cannot_supply_positive_body(self) -> None:
        def arm() -> None:
            tree = self.api.responses[f"git/trees/{stock.C}?recursive=1"]["tree"]
            [entry] = [row for row in tree if row["path"] == recovery.SCOPED_READER_CLOSURE[0]]
            entry["mode"] = "120000"

        with self.assertRaises((core.EligibilityError, recovery.RecoveryRefused)):
            self.examine_writer(outage=False, still_missing=False, after_history=arm)
        self.assert_no_batch_effect()

    def test_cross_client_bracket_cannot_optimize_selected_client(self) -> None:
        self.wrong_client = True
        batches = []

        def observe() -> None:
            batches.extend(self.api.immutable_batches)

        with self.assertRaises((core.EligibilityError, recovery.RecoveryRefused)):
            self.examine_writer(outage=False, still_missing=False, after_history=observe)
        self.assertEqual(self.api.immutable_batches, batches)
        self.assert_no_batch_effect()

    def test_same_repo_substitute_at_bracket_and_service_is_not_appointed(self) -> None:
        self.wrong_client = self.substitute_service = True
        self.assert_refused_before_batch("substitute")

    def test_original_client_credential_change_invalidates_appointment(self) -> None:
        self.change_credential = True
        self.assert_refused_before_batch("credential")

    def assert_refused_before_batch(self, fault: str) -> None:
        with self.assertRaisesRegex(
            recovery.RecoveryRefused, "^immutable blobs lost the protected ordinary owner$"
        ) as declined:
            self.examine_writer(outage=False, still_missing=False)
        self.assertIs(self.case.client, self.appointed_client)
        if fault == "substitute":
            self.assertIsNot(self.proposed_client, self.appointed_client)
            self.assertEqual(self.proposed_client.repository, self.appointed_client.repository)
        else:
            self.assertIs(self.proposed_client, self.appointed_client)
        self.assertEqual(self.api.immutable_batches, [])
        self.assertEqual((self.appointed_client.requests, self.proposed_client.requests), (0, 0))
        self.dense_evidence = {
            "fault": fault,
            "paid_requests": self.appointed_client.requests,
            "batch_attempts": len(self.api.immutable_batches),
            "denial": str(declined.exception),
        }
        self.assert_no_batch_effect()

    def test_owner_revocation_refuses_already_acquired_reader_body(self) -> None:
        self.assert_startup_body_refusal("owner-lost")

    def test_missing_or_replaced_selected_body_cannot_fall_back_to_rest(self) -> None:
        # The outer fixture patches the stock writer and provider hooks.
        # Restore those before each probe builds its own independent history.
        self.assertTrue(self.doCleanups())
        cases = []
        for fault in ("missing", "replaced"):
            with self.subTest(fault=fault), ExitStack() as cleanup:
                probe = ImmutableBlobRefusal747Tests()
                cleanup.callback(probe.doCleanups)
                probe.setUp()
                probe.assert_startup_body_refusal(fault)
                cases.append(probe.dense_evidence)
        self.dense_evidence = {"cases": cases}

    def test_caught_copied_context_cannot_reuse_startup_bytes(self) -> None:
        self.assert_startup_body_refusal("copied")

    def assert_startup_body_refusal(self, fault: str) -> None:
        prefetch = core._prefetch_ordinary_blobs
        refusals: list[str] = []
        path = recovery.SCOPED_READER_CLOSURE[0]

        def check_read(api: core.GitHub) -> None:
            before = api.requests
            with self.assertRaises(
                (core.EligibilityError, recovery.RecoveryRefused, retry_accounting.Refused)
            ) as declined:
                core.file_bytes(api, path, stock.C)
            self.assertEqual(api.requests, before)
            refusals.append(str(declined.exception))

        def acquire(api: core.GitHub, paths: set[tuple[str, str]]) -> None:
            prefetch(api, paths)
            self.assertEqual(
                set(paths), {(stock.C, item) for item in recovery.SCOPED_READER_CLOSURE}
            )
            objects = api._ordinary_objects
            assert objects is not None
            entry = (api.repository, stock.C, path)
            body = objects.batch_bodies[entry]
            batches = objects.blob_batches
            assert batches is not None
            expected = batches.expected[entry]
            self.assertTrue(body)
            if fault == "missing":
                del objects.batch_bodies[entry]
            elif fault == "replaced":
                objects.batch_bodies[entry] = body + b"\n"
            elif fault == "owner-lost":
                execution = self.owner.stock_execution
                assert execution is not None
                owner = execution.owner
                assert isinstance(owner, Mock)
                owner.require_current.side_effect = retry_accounting.Refused(
                    "fixture owner revoked after acquisition"
                )
            elif fault == "copied":
                copy_context().run(check_read, api)
            else:
                self.fail(f"unexpected startup fault {fault}")
            self.assertEqual(batches.expected[entry], expected)
            check_read(api)

        def arm() -> None:
            self.enterContext(patch.object(core, "_prefetch_ordinary_blobs", side_effect=acquire))

        with self.assertRaises(
            (core.EligibilityError, recovery.RecoveryRefused, retry_accounting.Refused)
        ):
            self.examine_writer(outage=False, still_missing=False, after_history=arm)
        self.assertEqual(
            refusals,
            {
                "owner-lost": ["immutable blob owner is unavailable"],
                "missing": ["ordinary immutable blob missing before final proof"],
                "replaced": ["ordinary immutable blob working set changed"],
                "copied": [
                    "immutable blob visit cannot be copied",
                    "immutable blobs are outside their appointed visit",
                ],
            }[fault],
        )
        self.assertEqual(len(self.api.immutable_batches), 1)
        self.assertEqual(self.appointed_client.requests, 5)
        self.dense_evidence = {
            "fault": fault,
            "denials": refusals,
            "batch_attempts": len(self.api.immutable_batches),
            "paid_requests": self.appointed_client.requests,
        }
        self.assert_no_batch_effect()

    def test_option_without_stock_appointment_cannot_enable_batches(self) -> None:
        self.owner.appoint_bounded_transport = False
        with self.assertRaisesRegex(stock.ledger.Refused, "appointment"):
            self.examine_writer(outage=False, still_missing=False)
        self.assertEqual(self.api.immutable_batches, [])
        self.assert_no_batch_effect()

    def test_offline_opener_denies_dropped_or_fused_selection(self) -> None:
        oid = self.api.responses[f"git/trees/{stock.C}?recursive=1"]["tree"][0]["sha"]
        query = (
            "query ImmutableBlobs($owner:String!,$name:String!,$oid0:GitObjectID!)"
            "{repository(owner:$owner,name:$name,followRenames:false){nameWithOwner fullDatabaseId "
            "blob0:object(oid:$oid0){__typename ... on Blob{oid byteSize isBinary "
            "isTruncated text repository{nameWithOwner fullDatabaseId}}}}}"
        )
        variables = {"owner": "Strukturpiloten", "name": "boxferry", "oid0": oid}
        ordinary = self.api.immutable_reply({"query": query, "variables": variables})
        self.assertEqual(json.loads(ordinary)["data"]["repository"]["blob0"]["oid"], oid)
        for document in (
            query.replace("isTruncated ", ""),
            query.replace("fullDatabaseId blob0", "fullDatabaseIdblob0"),
            query.replace("oid byteSize", "oid oid byteSize"),
            query.replace("followRenames:false", "followRenames:true"),
            query + "@invalid",
        ):
            with (
                self.subTest(document=document),
                self.assertRaisesRegex(
                    AssertionError, "fixture queried different immutable fields"
                ),
            ):
                self.api.immutable_reply({"query": document, "variables": variables})


class MalformedImmutableBlob747Tests(unittest.TestCase):
    def test_bad_reply_never_reenters_batch_or_authorizes_send(self) -> None:
        self.dense_evidence: dict[str, Any] = {"cases": []}
        for fault in (
            "duplicate-key",
            "oversized",
            "partial",
            "extra",
            "null",
            "errors",
            "outer-repository",
            "outer-database-id",
            "blob-repository",
            "object-type",
            "oid",
            "size",
            "body-oid",
            "binary",
            "truncated",
            "non-text",
            "no-body",
        ):
            with self.subTest(fault=fault):
                self.exercise(fault)

    def exercise(self, fault: str) -> None:
        with ExitStack() as cleanup:
            probe = ImmutableBlobRefusal747Tests()
            cleanup.callback(probe.doCleanups)
            probe.setUp()
            start = 0
            rejected = []
            normal = probe.api.immutable_reply

            def broken(payload: dict[str, Any]) -> bytes:
                raw = normal(payload)
                rejected.append(fault)
                return malformed_blob_reply(raw, fault)

            def arm() -> None:
                nonlocal start
                start = len(probe.api.immutable_batches)
                cleanup.enter_context(
                    patch.object(probe.api, "immutable_reply", side_effect=broken)
                )

            with self.assertRaises((core.EligibilityError, recovery.RecoveryRefused)):
                probe.examine_writer(outage=False, still_missing=False, after_history=arm)
            self.assertEqual(rejected, [fault])
            self.assertEqual(len(probe.api.immutable_batches) - start, 1)
            client = probe.case.client
            assert client is not None
            self.dense_evidence["cases"].append({"fault": fault, "paid": client.requests})
            # Three service identity reads, one C tree, one attempted batch.
            self.assertEqual(client.requests, 5)
            probe.assert_no_batch_effect()
