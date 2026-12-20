"""Registered reruns, fresh hosted receipt reads, and the protected CI aggregate."""

from __future__ import annotations

import base64
import hashlib
import json
import tempfile
import unittest
from collections.abc import Callable
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta
from functools import partial
from io import BytesIO, StringIO
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.request import Request

import test_admission_job as admission
import test_native_ordinary_scheduler as ordinary
import test_native_retained_service as retained
import test_native_retry_interruption as interruption
from native_retry_waiter_fixture import Graph, waiter
from test_dependencies import cargo_metadata
from test_recovery import archive
from test_retry_cutover import CutoverAPI

from boxferry_ci import __main__ as validation
from boxferry_ci import admission_job, bootstrap, planner, queue_tree, recovery
from boxferry_ci import eligibility as core
from boxferry_ci import retry_native_service as engine

ROOT = Path(__file__).resolve().parents[2]


class FreshWaiterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.waiter = partial(waiter, self.directory)

    def archive_id(self, provider: CutoverAPI, run: int) -> int:
        (artifact,) = provider.responses[f"actions/runs/{run}/artifacts?per_page=100"]["artifacts"]
        return artifact["id"]

    def assert_waits_on(
        self, provider: CutoverAPI, graph: Graph, now: datetime, publisher: int, *, attempt: int = 2
    ) -> int:
        archive = self.archive_id(provider, publisher)
        code, console, reads = self.waiter(provider, graph, now, attempt=attempt)
        self.assertEqual(code, 0, (console, reads))
        self.assertIn(f"/repos/{provider.repository}/actions/runs/{publisher}/attempts/1", reads)
        download = f"/archive/{archive}"
        self.assertEqual([path for path in reads if path.startswith("/archive/")], [download])
        self.assertIn(
            f"/repos/{provider.repository}/{graph.status_path}", reads[reads.index(download) + 1 :]
        )
        return code

    def stop_after_acceptance(
        self, provider: CutoverAPI, run: int, invoke: Callable[[], object]
    ) -> None:
        stock_post = core.GitHub._post_failed_jobs
        accepted: list[int] = []
        opener = provider.open
        replies: list[int] = []

        def accept(request: Request, timeout: float) -> BytesIO:
            reply = opener(request, timeout)
            if request.get_method() == "POST" and request.selector.endswith("/rerun-failed-jobs"):
                self.assertEqual(
                    request.selector,
                    f"/repos/{provider.repository}/actions/runs/{run}/rerun-failed-jobs",
                )
                with reply:
                    receipt = interruption.AcceptedResponse(reply.read())
                replies.append(receipt.status)
                return receipt
            return reply

        def stop(
            api: core.GitHub, original: int, expires: datetime, authorize: Callable[[], None]
        ) -> None:
            stock_post(api, original, expires, authorize)
            accepted.append(original)
            raise interruption.Cancelled

        with (
            patch.object(provider, "open", side_effect=accept),
            patch.object(core.GitHub, "_post_failed_jobs", stop),
        ):
            try:
                result = invoke()
            except interruption.Cancelled:
                pass
            else:
                self.fail(f"registered retry never reached the accepted POST: {result}")
        self.assertEqual((accepted, replies), ([run], [201]))

    def original_after_rerun(
        self, provider: CutoverAPI, graph: Graph, publisher: int, sender: int, now: datetime
    ) -> None:
        rows = provider.responses
        self.assertNotIn(f"actions/runs/{sender}/artifacts?per_page=100", rows)
        context = core.admission_status_name(graph.reader, graph.role, graph.number)
        matching = [status for status in rows[graph.status_path] if status["context"] == context]
        self.assertEqual(
            [status["target_url"] for status in matching],
            [f"https://github.com/{provider.repository}/actions/runs/{publisher}"],
        )
        original_run = rows[f"actions/runs/{graph.run}/attempts/1"]
        self.assertEqual(original_run["conclusion"], "failure")
        second = dict(original_run, run_attempt=2, conclusion=None, status="in_progress")
        rows[f"actions/runs/{graph.run}"] = second
        rows[f"actions/runs/{graph.run}/attempts/2"] = second
        self.assertEqual(second["head_sha"], original_run["head_sha"])
        self.assertEqual(
            [parent["sha"] for parent in rows[f"git/commits/{graph.tested}"]["parents"]],
            [graph.base, graph.source],
        )
        result = self.assert_waits_on(provider, graph, now, publisher)
        self.assert_required_ci(provider, graph, result)
        wrong_source = graph.event()
        wrong_source["pull_request"]["head"]["sha"] = "ec" * 20
        self.assertEqual(self.waiter(provider, graph, now, event=wrong_source)[0], 1)
        self.assertEqual(self.waiter(provider, replace(graph, reader="ed" * 20), now)[0], 2)

    def test_registered_ordinary_rerun_reads_the_earlier_completed_pass(self) -> None:
        case = interruption.InterruptionTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        lane = case.lane
        lane.previous_charge()
        graph = Graph(
            ordinary.ORIGINAL,
            lane.case.pr,
            ordinary.BASE,
            ordinary.TESTED,
            ordinary.SOURCE,
            ordinary.READER,
        )
        publisher = ordinary.stock_ordinary.PUBLISHER
        statuses = deepcopy(lane.rows[graph.status_path])
        with patch.object(engine, "charge_and_retry", wraps=engine.charge_and_retry) as priced:
            self.stop_after_acceptance(lane.wire, graph.run, case.run_consumer)
        self.assertEqual((lane.dispatches, lane.effects), (1, 1))
        self.assertFalse((case.directory / "listener-state.json").exists())
        self.assertEqual(lane.rows[graph.status_path], statuses)
        for run, role in ((219, "pull_request"), (ordinary.PRIOR, "merge_group")):
            state = core.decode_artifact(lane.wire.archives[self.archive_id(lane.wire, run)])
            (unrelated,) = state["reports"].values()
            self.assertEqual(unrelated["scope"], role)
            self.assertNotEqual(unrelated["pull_request"], graph.number)
            self.assertNotEqual(unrelated["candidate_sha"], graph.tested)
            runs = [
                lane.rows[f"actions/runs/{identifier}"]
                for identifier in (publisher, run, ordinary.CURRENT)
            ]
            published, intervening, sending = (core.utc(row["created_at"]) for row in runs)
            self.assertLess(published, intervening)
            self.assertLess(intervening, sending)
        cancelled = lane.wire.runs[ordinary.CURRENT]
        cancelled.update(status="completed", conclusion="cancelled")
        lane.canonical_listener(cancelled, ordinary.stock_ordinary.C_JOB)
        priced.assert_called_once()
        api, scope, _proposal = case.successor(priced.call_args.args[2])
        case.verify_scheduled_successor_denies(api, scope)
        self.assertEqual((lane.dispatches, lane.effects), (1, 1))
        self.original_after_rerun(lane.wire, graph, publisher, ordinary.CURRENT, ordinary.NOW)
        self.check_current_queue(lane.wire, graph, publisher, ordinary.NOW)

    def test_registered_retained_rerun_reads_the_earlier_completed_historical_pass(self) -> None:
        lane = retained.RetainedServiceTests()
        self.addCleanup(lane.doCleanups)
        lane.setUp()
        lane.prior_topic_charge()
        stock_register = lane.register

        def register(run: int) -> str:
            event = stock_register(run)
            row = lane.actors[run]
            # Use the same registered slots. R follows S directly, leaving
            # two read-only callback visits between R and the charged sender.
            if run == retained.R:
                row["run_number"] -= 1
            if run == retained.CALLBACK_S:
                row["run_number"] += 1
                created = core.utc(lane.actors[retained.R]["updated_at"]) + timedelta(minutes=5)
                for key in ("created_at", "run_started_at", "updated_at"):
                    row[key] = retained.policy._utc_key(created)
            lane.rows[f"actions/runs/{run}/attempts/1"] = deepcopy(row)
            return event

        with patch.object(lane, "register", side_effect=register):
            staged = lane.invoke(retained.S)
            self.assertIn(retained.retained.prep.ARCHIVE_FIELD, staged)
            lane.complete(retained.S, staged)
            published = lane.invoke(retained.R)
            birth = lane.birth
            self.assertEqual(
                published["reports"][birth.tested]["evidence_kind"], recovery.HISTORICAL_REPORT
            )
            lane.complete(retained.R, published)
            lane.install_ordinary_callback()
            unrelated = lane.invoke(retained.CALLBACK_S)
            lane.complete(retained.CALLBACK_S, unrelated)
        self.assertEqual(list(unrelated["reports"]), [retained.ORDINARY_TESTED])
        self.assertEqual(unrelated["reports"][retained.ORDINARY_TESTED]["scope"], "pull_request")
        graph = Graph(birth.run, birth.pr, birth.base, birth.tested, birth.head, retained.C)
        statuses = deepcopy(lane.rows[graph.status_path])
        self.retain_unrelated_queue_visit(lane, graph)
        client_start = len(lane.clients)

        def invoke_sender() -> dict[str, Any]:
            state = lane.invoke(retained.W)
            trace = lane.traces[retained.W]
            return {
                "errors": state["infrastructure_errors"],
                "paid": trace.get("before_charge"),
                "quote": trace.get("quote"),
                "ceiling": lane.request_limit - core.RECEIPT_SERVICE_REQUESTS,
            }

        self.stop_after_acceptance(lane.provider, graph.run, invoke_sender)
        self.assertEqual(lane.effects, [graph.run])
        self.assertEqual(len(lane.preparations), 2)
        trace = lane.traces[retained.W]
        paid, quote = lane.clients[client_start].requests, trace["quote"]
        self.assertLessEqual(paid, quote)
        self.assertLessEqual(quote, lane.request_limit - core.RECEIPT_SERVICE_REQUESTS)
        print(f"Retained callback history: {paid} paid requests, {quote} reserved.")
        self.assertFalse((lane.directory / f"output-{retained.W}.json").exists())
        self.assertEqual(lane.rows[graph.status_path], statuses)
        first, _, _ = self.waiter(lane.provider, graph, lane.now, attempt=1)
        self.assertEqual(first, 1, "attempt one may not consume retained-original evidence")
        self.original_after_rerun(lane.provider, graph, retained.R, retained.W, lane.now)
        self.check_current_queue(lane.provider, graph, retained.R, lane.now, moved_base=True)

    def retain_unrelated_queue_visit(
        self, lane: retained.RetainedServiceTests, graph: Graph
    ) -> None:
        # The preceding unrelated PR callback has different source and PR IDs.
        # Give its distinct queue group a copy of the proposed lock input so the
        # service performs an actual independent age and integrity evaluation.
        other = replace(
            graph,
            run=retained.ORDINARY_RUN,
            number=retained.ORDINARY_PR,
            source=retained.ORDINARY_SOURCE,
        )
        lock = lane.rows[f"contents/Cargo.lock?ref={graph.source}"]
        lane.rows[f"contents/Cargo.lock?ref={other.source}"] = deepcopy(lock)
        callback = lane.actors[retained.CALLBACK_S]
        staged, group, publisher, _ = self.publish_queue(
            lane.provider,
            other,
            retained.CALLBACK_S,
            core.utc(callback["updated_at"]),
            queue_run=8503,
            publisher_run=retained.CALLBACK_R,
            ordinal=callback["run_number"] + 1,
            completed_writers=lane.completed,
        )
        self.assertNotEqual(group.number, graph.number)
        current = staged.responses[f"actions/runs/{publisher}"]
        exact = staged.responses[f"actions/runs/{publisher}/attempts/1"]
        # The registered writer inventory uses GitHub's canonical UTC spelling.
        # Apply the same formatting to both provider views.
        for row in (current, exact):
            row["created_at"] = retained.policy._utc_key(core.utc(row["created_at"]))
        lane.actors[publisher] = lane.completed[publisher] = current
        artifact = self.archive_id(staged, publisher)
        for key in (
            f"actions/runs/{publisher}",
            f"actions/runs/{publisher}/attempts/1",
            f"actions/runs/{publisher}/artifacts?per_page=100",
            f"actions/artifacts/{artifact}",
            group.status_path,
        ):
            lane.rows[key] = staged.responses[key]
        lane.provider.archives[artifact] = staged.archives[artifact]
        self.assert_waits_on(staged, group, core.utc(current["updated_at"]), publisher, attempt=1)

    def check_current_queue(
        self,
        original: CutoverAPI,
        graph: Graph,
        original_publisher: int,
        now: datetime,
        *,
        moved_base: bool = False,
    ) -> None:
        provider, queue, publisher, completion = self.publish_queue(
            original, graph, original_publisher, now
        )
        result = self.assert_waits_on(provider, queue, completion, publisher, attempt=1)
        self.assert_required_ci(provider, queue, result)
        if moved_base:
            self.assertNotEqual(queue.base, graph.base)
            self.assert_queue_refusals(
                provider, graph, queue, completion, original_publisher, publisher
            )

    def publish_queue(
        self,
        original: CutoverAPI,
        graph: Graph,
        original_publisher: int,
        now: datetime,
        *,
        queue_run: int = 8501,
        publisher_run: int | None = None,
        ordinal: int | None = None,
        completed_writers: dict[int, dict[str, Any]] | None = None,
    ) -> tuple[CutoverAPI, Graph, int, datetime]:
        # Keep the original PR run and archive intact while the provider opens a
        # new one-entry group at the independently read current target.
        provider = CutoverAPI()
        provider.repository = original.repository
        provider.responses = deepcopy(original.responses)
        provider.runs = deepcopy(original.runs if completed_writers is None else completed_writers)
        provider.archives = original.archives.copy()
        provider.blob_bodies = original.blob_bodies.copy()
        rows = provider.responses
        base = rows["git/ref/heads/main"]["object"]["sha"]
        queue = replace(
            graph,
            run=queue_run,
            base=base,
            tested=f"{queue_run:040x}",
            role="merge_group",
        )
        self.assertNotIn(queue.tested, (graph.tested, graph.source, queue.base))

        def files(revision: str) -> dict[str, bytes]:
            return {
                name.removeprefix("contents/").removesuffix(f"?ref={revision}"): base64.b64decode(
                    row["content"]
                )
                for name, row in rows.items()
                if name.startswith("contents/") and name.endswith(f"?ref={revision}")
            }

        before, source, tested = (files(sha) for sha in (graph.base, graph.source, graph.tested))
        current = files(base)
        lock = "Cargo.lock"
        self.assertNotEqual(before[lock], source[lock])
        self.assertEqual(source[lock], tested[lock])
        self.assertEqual(current[lock], before[lock])
        combined = {**current, lock: source[lock]}
        provider.files(queue.tested, combined)
        for sha, body in ((base, current), (queue.tested, combined)):
            for name, value in body.items():
                oid = core._git_blob_id(value)
                rows[f"git/blobs/{oid}"] = {
                    "sha": oid,
                    "size": len(value),
                    "encoding": "base64",
                    "content": base64.b64encode(value).decode(),
                }
                rows[f"contents/{name}?ref={sha}"]["sha"] = oid
        rows[f"compare/{base}...{queue.tested}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": base},
        }
        rows[f"compare/{base}...{queue.tested}?per_page=100"] = {
            **rows[f"compare/{base}...{queue.tested}"],
            "files": [{"filename": lock, "status": "modified"}],
        }
        rows[queue.status_path] = []
        provider.queue_nodes = [
            {
                "baseCommit": {"oid": base},
                "headCommit": {"oid": queue.tested},
                "pullRequest": {"number": graph.number, "headRefOid": graph.source},
            }
        ]
        rows[f"actions/runs/{queue.run}"] = {
            **rows[f"actions/runs/{graph.run}"],
            "id": queue.run,
            "event": "merge_group",
            "run_attempt": 1,
            "head_sha": queue.tested,
            "pull_requests": [],
            "head_branch": queue.event()["merge_group"]["head_ref"].removeprefix("refs/heads/"),
        }
        provider.status_clock = now + timedelta(minutes=1)
        publisher = queue.run + 1 if publisher_run is None else publisher_run
        old = rows[f"actions/runs/{original_publisher}"]
        rows[f"actions/runs/{publisher}"] = {
            **old,
            "id": publisher,
            "run_number": old["run_number"] + 20 if ordinal is None else ordinal,
            "check_suite_id": publisher + 100,
            "event": "workflow_run",
            "head_sha": base,
            "created_at": retained.policy._utc_key(provider.status_clock),
            "run_started_at": provider.status_clock.isoformat(),
            "updated_at": provider.status_clock.isoformat(),
            "status": "in_progress",
            "conclusion": None,
        }
        self.assertEqual(self.waiter(provider, queue, provider.status_clock, attempt=1)[0], 1)
        self.assertNotEqual(rows[graph.status_path], rows[queue.status_path])

        def tree(
            repository: str, current_base: str, source_head: str, head: str, *, deadline: float
        ) -> None:
            # The live Git fetch/merge runs outside this portable replay. Check
            # the full modeled queue contents and both original lock resolutions.
            self.assertEqual(
                (repository, current_base, source_head, head),
                (provider.repository, base, graph.source, queue.tested),
            )
            if files(head) != {**files(current_base), lock: files(source_head)[lock]}:
                raise queue_tree.QueueTreeError(
                    "combined fixture does not preserve the source lock"
                )
            self.assertGreater(deadline, 0)

        def registry(api: core.GitHub, url: str, headers: dict[str, str] | None = None) -> bytes:
            self.assertEqual(api.repository, provider.repository)
            self.assertEqual(url, "https://crates.io/api/v1/crates/serde/1.0.228")
            self.assertIsNone(headers)
            return cargo_metadata("serde", "1.0.228", (now - timedelta(days=4)).isoformat())

        output = self.directory / "completed-queue-listener.json"
        with (
            patch.object(core, "build_opener", return_value=provider),
            patch.object(queue_tree, "verify_queue_tree", side_effect=tree),
            patch.object(core, "registry_fetch", side_effect=registry),
        ):
            client = core.GitHub(provider.repository, "fixture")
            admission_job.workflow_catalog(client, base, queue.tested, graph.reader)
            state = core.service(
                client,
                event_name="workflow_run",
                event={"action": "requested", "workflow_run": {"id": queue.run}},
                implementation=graph.reader,
                run_id=publisher,
                run_attempt=1,
                output=output,
                now=provider.status_clock,
            )
        self.assertEqual(state, json.loads(output.read_text()))
        self.assertEqual(list(state["reports"]), [queue.tested], state["infrastructure_errors"])
        report = state["reports"][queue.tested]
        self.assertEqual(
            (report["status"], report["scope"], report["base_sha"], report["source_head_sha"]),
            ("pass", "merge_group", base, graph.source),
        )
        self.assertTrue(report["results"], "the queue must independently evaluate a dependency")
        self.assertNotIn("evidence_kind", report)
        self.assertNotIn("protected_queue_required", report)
        self.assertEqual([path for path, _ in provider.posts], [f"statuses/{queue.tested}"])
        completion = provider.status_clock + timedelta(seconds=2)
        provider.add(
            dict(
                rows[f"actions/runs/{publisher}"],
                status="completed",
                conclusion="success",
                updated_at=completion.isoformat(),
            ),
            state,
        )
        admission.complete_enrolled_publisher(provider, publisher)
        return provider, queue, publisher, completion

    def assert_queue_refusals(
        self,
        provider: CutoverAPI,
        original: Graph,
        queue: Graph,
        now: datetime,
        original_publisher: int,
        publisher: int,
    ) -> None:
        for graph, event in (
            (queue, replace(queue, base=original.base).event()),
            (queue, replace(queue, tested=original.tested).event()),
            (replace(queue, tested=original.tested), queue.event()),
            (replace(queue, reader="ed" * 20), queue.event()),
        ):
            with self.subTest(graph=graph, event=event):
                self.assertNotEqual(self.waiter(provider, graph, now, attempt=1, event=event)[0], 0)
        assert provider.queue_nodes is not None
        with patch.dict(provider.queue_nodes[0]["pullRequest"], headRefOid="ec" * 20):
            self.assertEqual(self.waiter(provider, queue, now, attempt=1)[0], 1)

        rows = provider.responses
        (status,) = rows[queue.status_path]
        old_status = rows[original.status_path][0]
        with patch.dict(status, target_url=old_status["target_url"]):
            code, _, reads = self.waiter(provider, queue, now, attempt=1)
            self.assertEqual(code, 1)
            self.assertIn(f"/repos/{provider.repository}/actions/runs/{original_publisher}", reads)
            self.assertNotIn(f"/archive/{self.archive_id(provider, publisher)}", reads)

        publisher_attempt = rows[f"actions/runs/{publisher}/attempts/1"]
        with patch.dict(publisher_attempt, run_attempt=2):
            self.assertEqual(self.waiter(provider, queue, now, attempt=1)[0], 1)

        inventory = rows[f"actions/runs/{publisher}/artifacts?per_page=100"]
        (metadata,) = inventory["artifacts"]
        identifier = metadata["id"]
        remote = rows[f"actions/artifacts/{identifier}"]
        with patch.dict(inventory, artifacts=[], total_count=0):
            self.assertEqual(self.waiter(provider, queue, now, attempt=1)[0], 1)
        expired = (now - timedelta(seconds=1)).isoformat()
        with patch.dict(metadata, expires_at=expired), patch.dict(remote, expires_at=expired):
            self.assertEqual(self.waiter(provider, queue, now, attempt=1)[0], 1)

        state = core.decode_artifact(provider.archives[identifier])
        report = state["reports"][queue.tested]
        # Hold every graph and publisher field exact. Only substitute the
        # retained report role, with the archive transport metadata recomputed.
        report.update(
            scope="pull_request",
            evidence_kind=recovery.HISTORICAL_REPORT,
            protected_queue_required=True,
        )
        content = archive(state, core.STATE_FILE)
        identity = {
            "size_in_bytes": len(content),
            "digest": "sha256:" + hashlib.sha256(content).hexdigest(),
        }
        with (
            patch.dict(provider.archives, {identifier: content}),
            patch.dict(metadata, identity),
            patch.dict(remote, identity),
        ):
            code, _, reads = self.waiter(provider, queue, now, attempt=1)
            self.assertEqual(code, 1)
            self.assertIn(f"/archive/{identifier}", reads)

        hold_run = publisher + 10
        hold_time = now + timedelta(seconds=2)
        hold = {
            **rows[f"actions/runs/{publisher}"],
            "id": hold_run,
            "run_number": rows[f"actions/runs/{publisher}"]["run_number"] + 1,
            "check_suite_id": hold_run + 100,
            "created_at": hold_time.isoformat(),
            "run_started_at": hold_time.isoformat(),
            "updated_at": (hold_time + timedelta(seconds=1)).isoformat(),
        }
        hold_status = {
            **status,
            "id": status["id"] + 1,
            "state": "pending",
            "created_at": hold_time.isoformat(),
            "target_url": f"https://github.com/{provider.repository}/actions/runs/{hold_run}",
        }
        with patch.dict(
            rows,
            {
                queue.status_path: [hold_status, status],
                f"actions/runs/{hold_run}": hold,
                f"actions/runs/{hold_run}/attempts/1": deepcopy(hold),
                f"actions/runs/{hold_run}/artifacts?per_page=100": {
                    "artifacts": [],
                    "total_count": 0,
                },
            },
        ):
            code, _, reads = self.waiter(
                provider, queue, hold_time + timedelta(seconds=2), attempt=1
            )
            self.assertEqual(code, 1)
            self.assertNotIn(f"/archive/{identifier}", reads)

    def assert_required_ci(self, provider: CutoverAPI, graph: Graph, waiter_code: int) -> None:
        config = self.directory / admission_job.POLICY
        config.parent.mkdir(exist_ok=True)
        config.write_bytes(
            base64.b64decode(
                provider.responses[f"contents/{admission_job.POLICY}?ref={graph.base}"]["content"]
            )
        )
        path = "docs/documentation-examples.toml"
        example = self.directory / path
        example.parent.mkdir(exist_ok=True)
        example.write_bytes((ROOT / path).read_bytes())
        head = graph.source if graph.role == "pull_request" else graph.tested

        def contents(revision: str, filename: str) -> bytes:
            self.assertIn(revision, (graph.base, graph.tested))
            if filename == path:
                return example.read_bytes()
            self.assertIn(filename, (admission_job.POLICY, "Cargo.lock"))
            row = provider.responses[f"contents/{filename}?ref={revision}"]
            return base64.b64decode(row["content"])

        def offline_git(root: Path, *args: str, optional: bool = False) -> bytes | None:
            self.assertIn(root.resolve(), (self.directory, config.parent))
            if args == ("rev-parse", "--show-toplevel"):
                return str(self.directory).encode() + b"\n"
            if args[:2] == ("ls-tree", "-z") and args[3] == "--":
                raw = contents(args[2], args[4])
                return (
                    b"100644 blob "
                    + core._git_blob_id(raw).encode()
                    + b"\t"
                    + args[4].encode()
                    + b"\0"
                )
            if args[0] == "show":
                revision, filename = args[1].split(":", 1)
                return contents(revision, filename)
            if args == ("merge-base", "--is-ancestor", head, graph.tested):
                return b""
            if args[0] == "diff":
                self.assertEqual(args[-3:], (graph.base, graph.tested, "--"))
                return b"M\0Cargo.lock\0"
            self.fail(f"unexpected offline comparison {args}, optional={optional}")

        common = [
            "--repository-root",
            str(self.directory),
            "--config",
            str(config),
            "--event",
            graph.role,
            "--base-sha",
            graph.base,
            "--head-sha",
            head,
            "--tested-sha",
            graph.tested,
            "--policy-sha",
            graph.base,
            "--automation-sha",
            graph.reader,
        ]
        plan_output, error = StringIO(), StringIO()

        def automation_checkout(root: Path, expected: str, *, allow_dirty_self: bool) -> None:
            self.assertEqual(
                (root, expected, allow_dirty_self), (self.directory, graph.reader, True)
            )

        with (
            patch.object(bootstrap, "automation_identity", side_effect=automation_checkout),
            patch.object(planner, "git", side_effect=offline_git),
        ):
            with redirect_stdout(plan_output), redirect_stderr(error):
                self.assertEqual(validation.main(["plan", *common]), 0, error.getvalue())
            plan = json.loads(plan_output.getvalue())
            self.assertEqual(plan["profiles"], ["full"])
            self.assertTrue(all(plan["jobs"].values()))
            needs: dict[str, dict[str, Any]] = {
                job: {"result": "success"} for job in ("validation-plan", *plan["jobs"])
            }
            needs["devcontainer-validation"] = {
                "result": "success",
                "outputs": {"candidate_sha": graph.tested},
            }
            needs["lockfile-release-age"] = {"result": "success" if waiter_code == 0 else "failure"}
            for failed_job in (None, "dependencies", "rust", "lockfile-release-age"):
                with self.subTest(failed_job=failed_job):
                    outcomes = deepcopy(needs)
                    if failed_job is not None:
                        outcomes[failed_job]["result"] = "failure"
                    output, errors = StringIO(), StringIO()
                    with redirect_stdout(output), redirect_stderr(errors):
                        code = validation.main(
                            [
                                "gate",
                                *common,
                                "--devcontainer-validation",
                                "--plan-json",
                                json.dumps(plan),
                                "--needs-json",
                                json.dumps(outcomes),
                            ]
                        )
                    self.assertEqual(
                        code,
                        int(failed_job is not None or waiter_code != 0),
                        output.getvalue() + errors.getvalue(),
                    )
                    if failed_job is not None:
                        self.assertIn(f"selected {failed_job} concluded failure", errors.getvalue())
