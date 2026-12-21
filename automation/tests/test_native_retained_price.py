"""Price the real two-ordinal retained route without provider traffic."""

from __future__ import annotations

import json
import time
import unittest
from collections.abc import Callable
from contextlib import nullcontext
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any
from unittest.mock import patch
from urllib.parse import quote
from urllib.request import Request

import test_native_retained_scheduler as retained_fixture

from boxferry_ci import admission_job, recovery, retry_prepare, retry_routes
from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_native_retained as native
from boxferry_ci import retry_native_service as engine
from boxferry_ci import retry_prefix as prefix

P, B, C = retained_fixture.P, retained_fixture.B, retained_fixture.C
R, W = retained_fixture.R, retained_fixture.W
REST, WEB = retained_fixture.REST, retained_fixture.WEB
P_RUN = retained_fixture.P_RUN
P_WORKFLOW = retained_fixture.P_WORKFLOW
P_ACTOR = retained_fixture.P_ACTOR
PRIOR_P, PRIOR_C, PRIOR_ORIGINAL, CALLBACK = P_RUN - 1, 236, 702, 237
PREPARATION_LIST = f"actions/workflows/{P_WORKFLOW}/runs?per_page=100"


class NativeRetainedPriceTests(unittest.TestCase):
    def setUp(self) -> None:
        class PriceFixture(retained_fixture.RetainedSchedulerTests):
            def install_policy(inner_self) -> None:
                raw = core.file_bytes(inner_self.case.client(), retry_prepare.EPOCH_PATH, B)
                assert raw is not None
                epoch = json.loads(raw)
                epoch["last_ordinal"] = 2
                inner_self.harness.add_files(
                    inner_self.case, B, {retry_prepare.EPOCH_PATH: retained_fixture.encode(epoch)}
                )
                super().install_policy()

            def dispatch(inner_self, request: Request) -> retained_fixture.DispatchReply:
                return self.dispatch(request)

        self.fixture = PriceFixture()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp(qualify=True)
        self.rows = self.fixture.rows
        self.wire = retained_fixture.prefix_fixture.Wire()
        self.wire.now = self.fixture.now - timedelta(seconds=1)
        self.polls = 0
        self.callback_reads = 0
        self.p_hosts: dict[int, int] = {}
        self.phases: dict[str, int | float] = {}
        self.enterContext(patch.object(engine, "_C_DISPATCHED", set()))
        provider = self.fixture.provider
        base = provider.open

        def open_request(request: Request, timeout: float) -> object:
            if request.full_url == f"{REST}/actions/runs/{CALLBACK}/attempts/1":
                self.callback_reads += 1
            if (
                P_RUN in self.p_hosts
                and request.full_url == f"{REST}/actions/runs/{P_RUN}"
                and self.polls < 4
            ):
                self.polls += 1
                if self.polls < 4:
                    row = self.rows[f"actions/runs/{P_RUN}"]
                    pending = {**row, "status": "in_progress", "conclusion": None}
                    return retained_fixture.DispatchReply(retained_fixture.encode(pending))
            if request.selector == "/graphql":
                assert isinstance(request.data, bytes)
                query = json.loads(request.data)["query"]
                if query == core._SCHEDULED_OPEN_PR_QUERY:
                    birth = self.fixture.birth
                    node = {
                        "repository": {"nameWithOwner": birth.repository},
                        "number": birth.pr,
                        "state": "OPEN",
                        "headRefOid": birth.head,
                    }
                    page = {
                        "totalCount": 1,
                        "edges": [{"cursor": "Y3Vyc29y", "node": node}],
                        "pageInfo": {"hasNextPage": False, "endCursor": "Y3Vyc29y"},
                    }
                    return retained_fixture.DispatchReply(
                        retained_fixture.encode(
                            {
                                "data": {
                                    "repository": {
                                        "nameWithOwner": birth.repository,
                                        "pullRequests": page,
                                    }
                                }
                            }
                        )
                    )
            return base(request, timeout)

        self.enterContext(patch.object(provider, "open", side_effect=open_request))

    def publish(self, run: int, intent: bytes, caller: str = B) -> None:
        host = self.fixture.case.client()
        epoch, retained_policy_present = retry_prepare._load_epoch(host, B, C, P_ACTOR, None)
        self.wire.epoch = epoch
        self.wire.registered(run, epoch.preparation, 1 if run == PRIOR_P else 2)
        row = self.wire.runs[run]
        repo = {"id": epoch.repository_id, "full_name": epoch.repository}
        row.update(
            head_sha=caller,
            repository=repo,
            head_repository=repo,
            actor={"id": P_ACTOR},
            triggering_actor={"id": P_ACTOR},
        )
        job = self.wire.jobs[run][0]
        job["head_sha"] = caller
        self.rows[f"actions/runs/{run}"] = row
        self.rows[f"actions/runs/{run}/attempts/1"] = row
        self.rows[f"actions/runs/{run}/attempts/1/jobs?per_page=100"] = {
            "total_count": 1,
            "jobs": [job],
        }
        self.rows[PREPARATION_LIST] = {
            "total_count": len(self.wire.published),
            "workflow_runs": [self.wire.runs[item] for item in reversed(self.wire.published)],
        }
        self.rows[f"actions/workflows/{P_WORKFLOW}"] = {
            "id": P_WORKFLOW,
            "path": retry_prepare.PREPARATION_PATH,
            "state": "active",
        }
        raw = prefix.prepare(
            host,
            epoch,
            run,
            intent,
            source_sha=caller,
            deadline=host.deadline,
            retained_policy_present=retained_policy_present,
        )
        self.p_hosts[run] = host.requests
        self.wire.publish(run, raw)
        artifact, content = self.wire.archives[run]
        artifact["workflow_run"].update(
            repository_id=epoch.repository_id,
            head_repository_id=epoch.repository_id,
            head_sha=caller,
        )
        self.rows[f"actions/runs/{run}/artifacts?per_page=100"] = {
            "total_count": 1,
            "artifacts": [artifact],
        }
        self.fixture.provider.archives[artifact["id"]] = content
        self.rows[f"check-runs/{job['id']}"] = {
            "id": job["id"],
            "url": job["check_run_url"],
            "html_url": job["html_url"],
            "details_url": job["html_url"],
            "name": job["name"],
            "head_sha": caller,
            "status": "completed",
            "conclusion": "success",
            "app": {"id": recovery.ACTIONS_APP, "slug": "github-actions"},
            "check_suite": {"id": row["check_suite_id"]},
        }

    def dispatch(self, request: Request) -> retained_fixture.DispatchReply:
        self.fixture.dispatches += 1
        self.assertEqual(
            request.full_url, f"{REST}/actions/workflows/dependency-retry-prepare.yml/dispatches"
        )
        assert isinstance(request.data, bytes)
        value = json.loads(request.data)
        self.publish(P_RUN, value["inputs"]["proposal"].encode())
        return retained_fixture.DispatchReply(
            retained_fixture.encode(
                {
                    "workflow_run_id": P_RUN,
                    "run_url": f"{REST}/actions/runs/{P_RUN}",
                    "html_url": f"{WEB}/actions/runs/{P_RUN}",
                }
            )
        )

    def prior_charge(self) -> dict[str, Any]:
        api = self.fixture.case.client()
        epoch = retry_prepare.load_epoch(api, B, C, dispatch_actor_id=P_ACTOR)
        self.wire.epoch = epoch
        self.wire.now = self.fixture.now - timedelta(minutes=10)
        self.wire.registered(PRIOR_C, epoch.consumer, self.fixture.first_active_ordinal + 4)
        row = self.wire.runs[PRIOR_C]
        original = self.wire.record(
            PRIOR_ORIGINAL,
            policy.CI,
            PRIOR_ORIGINAL,
            "c" * 40,
            "pull_request",
            admission_job.CALLER,
            "completed",
            "failure",
            [],
        )
        repo = {"id": epoch.repository_id, "full_name": epoch.repository}
        row.update(
            head_sha=B,
            repository=repo,
            head_repository=repo,
            name=admission_job.LISTENER_NAME,
            referenced_workflows=[{"path": f"{core.SHARED_WORKFLOW_PATH}@{C}", "sha": C}],
        )
        original.update(repository=repo, head_repository=repo)
        job = self.wire.jobs[PRIOR_C][0]
        job["head_sha"] = B
        for record in (row, original):
            self.rows[f"actions/runs/{record['id']}"] = record
            self.rows[f"actions/runs/{record['id']}/attempts/1"] = record
        self.rows[f"actions/runs/{PRIOR_C}/attempts/1/jobs?per_page=100"] = {
            "total_count": 1,
            "jobs": [job],
        }
        scope = ledger.RunScope(
            epoch.repository,
            epoch.repository_id,
            core.WORKFLOW_PATH,
            epoch.consumer.workflow_id,
            B,
            C,
            PRIOR_C,
            1,
        )
        writer = ledger.Writer(scope, job["id"])
        graph = ledger.Graph(PRIOR_ORIGINAL, original["head_sha"], "d" * 40, B)
        stamp = "2" * 64
        leaf = ledger.ReceiptBinding(graph, "3" * 40, PRIOR_C, 1, job["id"], stamp, stamp)
        digest = retry_routes.attempt_digest(original)
        binding = ledger.Binding(
            ledger.Route.ORDINARY,
            PRIOR_ORIGINAL,
            1,
            policy.CI,
            graph,
            B,
            "main",
            None,
            (leaf,),
            digest,
            stamp,
            stamp,
            stamp,
            stamp,
            None,
        )
        proof = retry_routes.RouteProof(scope, binding, stamp, digest)
        self.wire.now = self.fixture.now - timedelta(minutes=1)
        self.publish(
            PRIOR_P, prefix.encode_intent(writer, prefix.Proposal.from_proof(proof), stamp)
        )
        self.wire.terminal(PRIOR_C, "success")
        self.wire.now = self.fixture.now - timedelta(seconds=1)
        return row

    def warm_history(self, carried: dict[str, Any], prior: dict[str, Any]) -> None:
        # Prepare the real W history without running W's paid qualification twice.
        with patch.object(native, "prepared_retained_visit", return_value=None):
            api = self.fixture.case.client()
            with api.scheduled_work():
                self.fixture.visit(W, api, carried)
        listing = self.rows[self.fixture.writer_route]
        current = listing["workflow_runs"].pop()
        current["run_number"] += 1
        self.rows[f"actions/runs/{W}"]["run_number"] = current["run_number"]
        self.rows[f"actions/runs/{W}/attempts/1"]["run_number"] = current["run_number"]
        callback_time = core.utc(current["created_at"]) + timedelta(seconds=1)
        callback = {
            **current,
            "id": CALLBACK,
            "run_number": current["run_number"] + 1,
            "event": "workflow_run",
            "name": admission_job.LISTENER_NAME,
            "status": "queued",
            "conclusion": None,
            "pull_requests": [],
            "created_at": policy._utc_key(callback_time),
            "updated_at": policy._utc_key(callback_time),
            "url": f"{REST}/actions/runs/{CALLBACK}",
            "html_url": f"{WEB}/actions/runs/{CALLBACK}",
            "check_suite_id": W + 3000,
            "check_suite_url": f"{REST}/check-suites/{W + 3000}",
        }
        self.rows[f"actions/runs/{CALLBACK}/attempts/1"] = {**callback, "status": "pending"}
        listing["workflow_runs"].extend(
            (
                {**prior, "created_at": policy._utc_key(core.utc(prior["created_at"]))},
                current,
                callback,
            )
        )
        listing["total_count"] += 2
        workflow = core.workflow_file(self.fixture.birth.repository).split("/")[-1]
        self.rows[f"actions/workflows/{workflow}/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": []
        }
        self.rows[
            "actions/workflows/dependency-eligibility.yml/runs?per_page=30&status=success"
        ] = {
            "total_count": 1,
            "workflow_runs": [{"id": R}],
        }

    def longest_protected_chain(self) -> None:
        previous = P
        target = self.rows[f"git/commits/{B}"]
        protected = self.rows[f"git/trees/{target['tree']['sha']}?recursive=1"]
        for commit, tree in (("4a" * 20, "5a" * 20), ("4b" * 20, "5b" * 20)):
            self.rows[f"git/commits/{commit}"] = {
                **target,
                "sha": commit,
                "tree": {"sha": tree},
                "parents": [{"sha": previous}],
            }
            self.rows[f"git/trees/{tree}?recursive=1"] = {**deepcopy(protected), "sha": tree}
            branch = quote(f"gh-readonly-queue/main/pr-{self.fixture.birth.pr}-{commit}", safe="")
            self.rows[f"actions/runs?branch={branch}&per_page={policy.MAX_LIST}"] = {
                "total_count": 0,
                "workflow_runs": [],
            }
            previous = commit
        target["parents"] = [{"sha": previous}]

    def longest_writer_inventory(self) -> None:
        route = self.fixture.writer_route
        selected = self.rows[route]["workflow_runs"]
        current, pending = selected[-2:]
        oldest = core.utc(selected[1]["created_at"])
        total = 2 * policy.WRITER_PAGE + 1
        padding = total - len(selected)
        completed = []
        all_earlier = selected[:-2]
        for offset in range(padding):
            created = policy._utc_key(oldest + timedelta(seconds=offset + 2))
            completed.append(
                {
                    **current,
                    "id": 10000 + offset,
                    "event": "workflow_run",
                    "status": "completed",
                    "conclusion": "success",
                    "created_at": created,
                }
            )
        ordered = [*all_earlier[:2], *completed, *all_earlier[2:], current, pending]
        for index, row in enumerate(ordered, self.fixture.first_active_ordinal - 1):
            row["run_number"] = index
        for path in (f"actions/runs/{W}", f"actions/runs/{W}/attempts/1"):
            self.rows[path]["run_number"] = current["run_number"]
        self.rows[f"actions/runs/{CALLBACK}/attempts/1"]["run_number"] = pending["run_number"]
        for offset in range(0, total, policy.WRITER_PAGE):
            page = offset // policy.WRITER_PAGE + 1
            self.rows[route.removesuffix("1") + str(page)] = {
                "total_count": total,
                "workflow_runs": ordered[offset : offset + policy.WRITER_PAGE],
            }

    def execute(
        self,
        *,
        shortage: bool,
        longest_history: bool = False,
        replace_holder: bool = False,
        replace_reader_tree: bool = False,
        replace_protected_parent: bool = False,
    ) -> None:
        if longest_history:
            self.longest_protected_chain()
        carried = self.fixture.artifacts()
        self.warm_history(carried, self.prior_charge())
        if longest_history:
            self.longest_writer_inventory()
        api = self.fixture.case.client()
        engine_charge = engine.charge_and_retry

        def traced_engine(
            client: core.GitHub,
            epoch: prefix.Epoch,
            initial: retry_routes.RouteProof,
            reprove: Callable[[], retry_routes.RouteProof],
            record: Callable[[ledger.Binding], None],
            *,
            caller: str,
            deadline: float,
            authority_expires: datetime,
            reproof_cost: ledger.Cost,
            preparation_wait: ledger.Cost,
            authorize_seconds: float,
            cutoff_seconds: float,
        ) -> None:
            self.phases["initial"] = client.requests
            assert client._scheduled_work is not None
            self.assertEqual(client._scheduled_work.request_limit, 500)
            quote = reproof_cost.requests
            self.assertEqual(preparation_wait.requests, 4)
            conservative = (
                client.requests
                + engine._CONSUMER_READS * 2
                + recovery.RETRY_PREFIX_SOURCE_REQUESTS
                + 1
                + recovery.NATIVE_FINAL_SOURCE_REQUESTS
                + engine._AUTHORIZE_FIXED_READS
                + engine._AUTHORIZE_SLOT_READS * epoch.last_ordinal
                + engine._FINAL_EFFECT_REQUESTS
                + 4
                + prefix.preflight_requests(epoch)
                + quote
            )
            self.phases["reserved"] = conservative
            self.assertLessEqual(conservative, 500 - core.RECEIPT_SERVICE_REQUESTS)
            if shortage:
                client.request_limit = conservative - 1

            def priced_reprove() -> retry_routes.RouteProof:
                before, start = client.requests, time.monotonic()
                try:
                    return reprove()
                finally:
                    self.phases["final"] = client.requests - before
                    self.phases["final_seconds"] = time.monotonic() - start

            try:
                engine_charge(
                    client,
                    epoch,
                    initial,
                    priced_reprove,
                    record,
                    caller=caller,
                    deadline=deadline,
                    authority_expires=authority_expires,
                    reproof_cost=reproof_cost,
                    preparation_wait=ledger.Cost(4, 1.5),
                    authorize_seconds=authorize_seconds,
                    cutoff_seconds=cutoff_seconds,
                )
            finally:
                if not shortage:
                    after = client.requests
                    with self.assertRaisesRegex(recovery.RecoveryRefused, "already been attempted"):
                        reprove()
                    self.assertEqual(client.requests, after)

        context = replace(self.fixture.case.contexts[W], previous=carried)

        def record(binding: ledger.Binding) -> None:
            self.fixture.charges.append(binding)
            if replace_protected_parent:
                self.rows[f"git/commits/{B}"]["parents"] = [{"sha": P}]
            if replace_reader_tree:
                path = recovery._RETRY_PREFIX_READER_CLOSURE[0]
                tree = self.rows[f"git/trees/{C}?recursive=1"]["tree"]
                next(entry for entry in tree if entry["path"] == path)["sha"] = "1" * 40
            if replace_holder:
                self.rows[f"actions/runs/{R}/attempts/1"] = {
                    **self.rows[f"actions/runs/{R}/attempts/1"],
                    "check_suite_id": 92834,
                }

        started = time.monotonic()
        with (
            api.scheduled_work(),
            patch.object(engine, "charge_and_retry", side_effect=traced_engine),
        ):
            self.assertIsNotNone(core.previous_state(api, C, "main", self.fixture.now))
            self.assertEqual(core.scheduled_queue_heads(api, "main"), [])
            candidates, more = core.scheduled_pr_page(api, None, 0)
            self.assertEqual([row["number"] for _, row in candidates], [self.fixture.birth.pr])
            self.assertFalse(more)
            self.phases["scan_and_state"] = api.requests
            module, source = recovery.native_listener(api, C, B, retained=True)
            self.phases["source"] = api.requests - self.phases["scan_and_state"]
            self.assertIs(module, engine)
            if shortage:
                expected = self.assertRaisesRegex(recovery.AccountingPreclaimDeferred, "headroom")
            elif replace_reader_tree:
                expected = self.assertRaisesRegex(
                    recovery.RecoveryRefused, "retained final source identity changed"
                )
            elif replace_protected_parent:
                expected = self.assertRaisesRegex(
                    recovery.RecoveryRefused, "retained graph changed from the priced proof"
                )
            elif replace_holder:
                expected = self.assertRaisesRegex(
                    recovery.RecoveryRefused, "publisher|attempt|observation"
                )
            else:
                expected = nullcontext()
            with expected:
                module.retained_visit(
                    api,
                    context,
                    self.fixture.birth.pr,
                    C,
                    self.fixture.now,
                    self.fixture.case.state,
                    record,
                    caller=B,
                    preparation_run=None,
                    source_proof=source,
                )
            self.assertFalse(source.covers(api, C, B, ()))
        self.phases.update(total_C=api.requests, seconds=time.monotonic() - started)
        print(
            json.dumps(
                {
                    "shortage": shortage,
                    "longest_history": longest_history,
                    "polls": self.polls,
                    "P": self.p_hosts,
                    **self.phases,
                },
                sort_keys=True,
            )
        )
        early_refusal = replace_reader_tree or replace_protected_parent
        if shortage:
            self.assertEqual(
                (self.fixture.dispatches, self.fixture.effects, self.fixture.charges), (0, 0, [])
            )
        else:
            self.assertEqual(
                (self.fixture.dispatches, self.fixture.effects, len(self.fixture.charges)),
                (
                    1,
                    int(not (replace_holder or replace_reader_tree or replace_protected_parent)),
                    1,
                ),
            )
            self.assertEqual(self.polls, 4)
            self.assertEqual(self.fixture.timeline_reads.count(W), 1 if early_refusal else 2)
        self.assertEqual(self.callback_reads, 1 if shortage or early_refusal else 2)

    def test_paid_second_ordinal_with_pending_callback(self) -> None:
        self.execute(shortage=False)

    def test_maximum_protected_history_still_fits(self) -> None:
        self.execute(shortage=False, longest_history=True)

    def test_one_request_short_never_dispatches(self) -> None:
        self.execute(shortage=True, longest_history=True)

    def test_changed_historical_holder_keeps_paid_charge_and_refuses_opener(self) -> None:
        self.execute(shortage=False, replace_holder=True)

    def test_a_fresh_reader_tree_must_reconfirm_the_paid_sources(self) -> None:
        self.execute(shortage=False, replace_reader_tree=True)

    def test_final_price_retains_every_mutable_history_allowance(self) -> None:
        two, four = (P, B), (P, "4a" * 20, "4b" * 20, B)
        self.assertEqual(native._ProtectedDepth(two, 2).additional_requests(), 13)
        self.assertEqual(native._ProtectedDepth(two, 3).additional_requests(), 15)
        self.assertEqual(native._ProtectedDepth(four, 4).additional_requests(), 19)
        self.assertEqual(native._ProtectedDepth(four, 10).additional_requests(), 31)

    def test_changed_protected_parents_preserve_only_the_debit(self) -> None:
        self.execute(shortage=False, longest_history=True, replace_protected_parent=True)
