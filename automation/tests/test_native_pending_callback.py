"""Reprove provider history after the durable preparation using the metered client."""

from __future__ import annotations

import io
import json
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
from typing import Any
from unittest.mock import patch
from urllib.parse import quote
from urllib.request import Request

import test_native_scheduled_engine as engine_fixture
import test_retry_native_policy as policy_fixture
import test_retry_prefix as prefix_fixture
from native_retry_fixtures import rehearsal_writer

from boxferry_ci import admission_job, retry_routes, retry_subject
from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as accounting
from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_native_service as engine

CALLBACK = 701
CALLER = prefix_fixture.HEAD
READER = prefix_fixture.IMPLEMENTATION
REST = f"https://api.github.com/repos/{policy.REPO}"


class PendingCallbackTests(unittest.TestCase):
    def setUp(self) -> None:
        case = engine_fixture.NativeScheduledEngineTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        self.case = case
        self.api = case.api
        self.wire = case.wire
        stock = policy_fixture.NativePolicyTests()
        stock.setUp()
        self.addCleanup(stock.doCleanups)
        stock.record["reader"] = READER
        stock.record["issuers"]["c"]["source"] = READER
        stock.set_rehearsal(
            rehearsal_writer(
                run=stock.rehearsal["id"],
                caller=stock.record["route_baseline"],
                reader=READER,
                created=policy._time(stock.rehearsal["created_at"]),
            )
        )
        protected, _, _ = stock.fixture()
        self.enterContext(patch.object(core, "build_opener", return_value=self.wire))
        assert protected.writer_source is not None
        commit, _ = protected.writer_source
        self.assertEqual(commit["sha"], CALLER)
        parent = protected.opening.route_baseline
        parent_row = stock.r[f"git/commits/{parent}"]
        parent_tree = stock.r[f"git/trees/{parent_row['tree']['sha']}?recursive=1"]
        writer_rows = {
            f"{REST}/git/commits/{parent}": parent_row,
            f"{REST}/git/trees/{parent_row['tree']['sha']}?recursive=1": parent_tree,
            f"{REST}/git/ref/heads/main": stock.r["git/ref/heads/main"],
        }

        initial = case.proof
        graph = initial.binding.original
        self.s = replace(
            stock.stock,
            pr=graph.pr,
            head=graph.source,
            tested=graph.tested,
            base=graph.base,
            run=initial.binding.original_run,
        )
        self.opening = replace(
            stock.opening,
            number=self.s.pr,
            head=self.s.head,
            tested=self.s.tested,
            base=self.s.base,
            run=self.s.run,
        )
        self.protected = replace(
            protected,
            opening=replace(protected.opening, revision=CALLER, reader=READER),
        )
        self.wire.epoch = replace(
            self.wire.epoch,
            repository_id=policy.REPO_ID,
            consumer=replace(self.wire.epoch.consumer, workflow_id=policy.C),
        )
        old_record, old_publish, old_open = self.wire.record, self.wire.publish, self.wire.open

        def record(
            number: int,
            workflow_id: int,
            ordinal: int,
            head: str,
            event: str,
            path: str,
            status: str,
            conclusion: str | None,
            refs: list[dict],
        ) -> dict[str, Any]:
            row = old_record(
                number, workflow_id, ordinal, head, event, path, status, conclusion, refs
            )
            repo = {"id": policy.REPO_ID, "full_name": policy.REPO}
            row.update(
                repository=repo,
                head_repository=repo,
                created_at=policy._utc_key(self.wire.now),
            )
            return row

        def publish(run: int, payload: bytes) -> None:
            old_publish(run, payload)
            self.wire.archives[run][0]["workflow_run"].update(
                repository_id=policy.REPO_ID, head_repository_id=policy.REPO_ID
            )

        self.enterContext(patch.object(self.wire, "record", side_effect=record))
        self.enterContext(patch.object(self.wire, "publish", side_effect=publish))
        self.wire.registered(
            initial.scope.run, self.wire.epoch.consumer, policy_fixture.ACTIVE_ORDINAL
        )
        self.original = record(
            self.s.run,
            policy.CI,
            self.s.run,
            self.s.head,
            "pull_request",
            retry_subject.CI_PATH,
            "completed",
            "failure",
            [],
        )
        self.original.update(created_at=policy._utc_key(self.opening.opened_at))
        self.wire.runs[self.s.run] = self.original
        failure = retry_routes.attempt_digest(self.original)
        self.template = replace(
            initial,
            scope=replace(initial.scope, repository_id=policy.REPO_ID, workflow_id=policy.C),
            binding=replace(initial.binding, original_workflow_id=policy.CI, failure_proof=failure),
            original_attempt_digest=failure,
        )

        self.timeline = stock.r["/graphql"]
        repo = self.timeline["data"]["repository"]
        repo["ref"]["target"]["oid"] = CALLER
        repo["pullRequest"].update(
            number=self.s.pr,
            headRefOid=self.s.head,
            baseRefOid=CALLER,
        )
        stock.initial_commit.update(
            oid=self.s.head, parents={"totalCount": 1, "nodes": [{"oid": CALLER}]}
        )
        queue = quote(f"gh-readonly-queue/main/pr-{self.s.pr}-{CALLER}", safe="")
        self.empty_runs = {
            f"{REST}/actions/runs?head_sha={self.s.tested}&per_page={policy.MAX_LIST}",
            f"{REST}/actions/runs?branch={queue}&per_page={policy.MAX_LIST}",
        }
        self.source_runs = f"{REST}/actions/runs?head_sha={self.s.head}&per_page={policy.MAX_LIST}"
        since = quote(">=" + stock.rehearsal["created_at"], safe="")
        self.listener = (
            f"{REST}/actions/workflows/{policy.C}/runs?created={since}"
            f"&per_page={policy.WRITER_PAGE}&page=1"
        )
        self.exact_callback = f"{REST}/actions/runs/{CALLBACK}/attempts/1"
        self.recorded_slots: frozenset[str] = frozenset()
        self.read_costs: list[int] = []
        self.commitments: list[str] = []

        def open_request(request: Request, timeout: float) -> io.BytesIO:
            url = request.full_url
            if url == "https://api.github.com/graphql":
                self.assertEqual(request.get_method(), "POST")
                assert isinstance(request.data, bytes)
                self.assertEqual(
                    json.loads(request.data),
                    {"query": core._NATIVE_TIMELINE_QUERY, "variables": {"number": self.s.pr}},
                )
                value = self.timeline
            elif url == f"{REST}/{policy_fixture.TOPIC_PATH}":
                self.assertEqual(request.get_method(), "GET")
                value = [
                    policy_fixture.topic_row(
                        self.s.pr,
                        self.opening.pr_id,
                        self.s.node,
                        self.s.head,
                        CALLER,
                        self.opening.opened_at,
                    )
                ]
            elif url in writer_rows:
                self.assertEqual(request.get_method(), "GET")
                value = writer_rows[url]
            else:
                if url == self.listener:
                    rows = [
                        self.wire.runs[number]
                        for number in sorted(self.wire.runs, reverse=True)
                        if number >= CALLBACK or number == initial.scope.run
                    ]
                    rows.append(stock.rehearsal)
                elif url == self.source_runs:
                    rows = [self.original]
                elif url in self.empty_runs:
                    rows = []
                else:
                    return old_open(request, timeout)
                self.assertEqual(request.get_method(), "GET")
                value = {"total_count": len(rows), "workflow_runs": rows}
            self.wire.paths.append(url)
            return io.BytesIO(json.dumps(value).encode())

        self.enterContext(patch.object(self.wire, "open", side_effect=open_request))

    def prove(self) -> retry_routes.RouteProof:
        start = self.api.requests
        _, digest = policy.read_provider_history(
            self.api,
            self.protected,
            self.s,
            self.opening,
            current_run_id=self.template.scope.run,
            protected_bases=(CALLER,),
            original_attempt_digest=self.template.original_attempt_digest,
            recorded_slots=self.recorded_slots,
            original_failures=frozenset({retry_subject.WAITER, retry_subject.GATE}),
        )
        self.read_costs.append(self.api.requests - start)
        self.commitments.append(digest)
        return replace(self.template, binding=replace(self.template.binding, history_proof=digest))

    def callback(self, run: int) -> dict[str, Any]:
        row = self.wire.record(
            run,
            policy.C,
            policy_fixture.ACTIVE_ORDINAL + run - CALLBACK + 1,
            CALLER,
            "workflow_run",
            core.WORKFLOW_PATH,
            "pending",
            None,
            [{"path": f"{core.SHARED_WORKFLOW_PATH}@{READER}", "sha": READER}],
        )
        row["name"] = admission_job.LISTENER_NAME
        return row

    def execute(
        self,
        *,
        listed: dict[str, Any] | None = None,
        exact: dict[str, Any] | None = None,
        slot: str | None = None,
        second: bool = False,
    ) -> None:
        def charged(binding: accounting.Binding) -> None:
            self.case.mirrors.append(binding)
            self.assertIn(200, self.wire.archives)
            self.assertEqual(self.wire.posts, [])
            self.wire.runs[CALLBACK] = self.callback(CALLBACK) | (listed or {})
            self.wire.exact[CALLBACK] = deepcopy(self.wire.runs[CALLBACK]) | (exact or {})
            if slot is not None:
                self.recorded_slots = frozenset({slot})
            if second:
                self.wire.runs[CALLBACK + 1] = self.callback(CALLBACK + 1)

        with self.api.scheduled_work():
            initial = self.prove()
            engine.charge_and_retry(
                self.api,
                self.wire.epoch,
                initial,
                self.prove,
                charged,
                caller=CALLER,
                deadline=300.0,
                authority_expires=self.wire.now + timedelta(minutes=5),
                reproof_cost=accounting.Cost(
                    policy.HISTORY_REQUESTS + policy.PENDING_CALLBACK_REQUESTS + 4, 25.0
                ),
                preparation_wait=accounting.Cost(3, 90.0),
                authorize_seconds=30.0,
                cutoff_seconds=20.0,
            )

    def assert_checkpoint(self, *, sent: bool, exact_reads: int) -> None:
        self.assertEqual(len(self.case.mirrors), 1)
        self.assertEqual(len(self.wire.preparation_requests), 1)
        callback_reads = [
            url
            for url in self.wire.paths
            if url in {self.exact_callback, f"{REST}/actions/runs/{CALLBACK + 1}/attempts/1"}
        ]
        self.assertEqual(len(callback_reads), exact_reads)
        self.assertEqual(
            self.wire.posts, [f"actions/runs/{self.s.run}/rerun-failed-jobs"] if sent else []
        )

    def test_inert_callback_appears_after_durable_charge(self) -> None:
        self.execute(
            listed={"status": "queued"},
            exact={"status": "pending"},
            slot=f"pending:{CALLBACK}:1",
        )
        self.assert_checkpoint(sent=True, exact_reads=1)
        self.assertEqual(self.read_costs, [9, 10])
        self.assertEqual(self.api.requests, 62)
        self.assertEqual(self.commitments, [self.commitments[0]] * 2)

    def test_previous_unrelated_terminal_callback_still_permits_reproof(self) -> None:
        self.execute(listed={"status": "completed", "conclusion": "success"})
        self.assert_checkpoint(sent=True, exact_reads=0)
        self.assertEqual(self.read_costs, [9, 9])
        self.assertEqual(self.commitments, [self.commitments[0]] * 2)

    def test_overlapping_pull_request_is_not_proved_inert(self) -> None:
        with self.assertRaises(policy.Refused):
            self.execute(listed={"pull_requests": [{"number": self.s.pr}]})
        self.assert_checkpoint(sent=False, exact_reads=0)

    def test_pending_schedule_is_not_proved_inert(self) -> None:
        with self.assertRaises(policy.Refused):
            self.execute(listed={"event": "schedule"})
        self.assert_checkpoint(sent=False, exact_reads=0)

    def test_exact_attempt_changed_is_not_proved_inert(self) -> None:
        with self.assertRaises(policy.Refused):
            self.execute(exact={"run_attempt": 2})
        self.assert_checkpoint(sent=False, exact_reads=1)

    def test_exact_base_changed_is_not_proved_inert(self) -> None:
        with self.assertRaises(policy.Refused):
            self.execute(exact={"head_sha": "9" * 40})
        self.assert_checkpoint(sent=False, exact_reads=1)

    def test_exact_registration_changed_is_not_proved_inert(self) -> None:
        with self.assertRaises(policy.Refused):
            self.execute(exact={"workflow_id": policy.C + 1})
        self.assert_checkpoint(sent=False, exact_reads=1)

    def test_exact_reader_changed_is_not_proved_inert(self) -> None:
        other = "9" * 40
        with self.assertRaises(policy.Refused):
            self.execute(
                exact={
                    "referenced_workflows": [
                        {"path": f"{core.SHARED_WORKFLOW_PATH}@{other}", "sha": other}
                    ],
                }
            )
        self.assert_checkpoint(sent=False, exact_reads=1)

    def test_extra_wrapper_is_not_proved_inert(self) -> None:
        with self.assertRaises(policy.Refused):
            self.execute(
                listed={
                    "referenced_workflows": [
                        {"path": f"{core.SHARED_WORKFLOW_PATH}@{READER}", "sha": READER},
                        {
                            "path": "owner/unreviewed/.github/workflows/wrapper.yml@main",
                            "sha": READER,
                        },
                    ],
                }
            )
        self.assert_checkpoint(sent=False, exact_reads=0)

    def test_exact_in_progress_callback_is_not_proved_inert(self) -> None:
        with self.assertRaises(policy.Refused):
            self.execute(exact={"status": "in_progress"})
        self.assert_checkpoint(sent=False, exact_reads=1)

    def test_pending_slot_does_not_cover_a_historical_gap(self) -> None:
        with self.assertRaises(policy.Refused):
            self.execute(slot=f"gap:{CALLBACK}")
        self.assert_checkpoint(sent=False, exact_reads=1)

    def test_second_pending_callback_exceeds_the_single_read_bound(self) -> None:
        with self.assertRaises(policy.Refused):
            self.execute(second=True)
        self.assert_checkpoint(sent=False, exact_reads=1)

    def test_exact_publisher_actor_changed_is_not_proved_inert(self) -> None:
        with self.assertRaisesRegex(policy.Refused, "exact pending callback attempt changed"):
            self.execute(exact={"triggering_actor": {"id": 82}})
        self.assert_checkpoint(sent=False, exact_reads=1)
