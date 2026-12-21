"""Registered schedule, durable preparation, and the stock opener on offline wire data."""

from __future__ import annotations

import base64
import json
import tempfile
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
from io import BytesIO
from pathlib import Path
from time import monotonic
from types import ModuleType
from typing import Any
from unittest.mock import patch
from urllib.parse import quote
from urllib.request import Request

import test_native_ordinary_evidence as stock_ordinary
import test_retry_native_ordinary as fixture
import test_retry_prefix as prefix_fixture
from native_cross_route_fixture import approved_files
from native_retry_fixtures import history_anchor

from boxferry_ci import dependencies, recovery, retry_prepare
from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_native_ordinary as ordinary
from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_native_service as engine
from boxferry_ci import retry_prefix as prefix

BASE, SOURCE, TESTED, READER = fixture.P, fixture.H, fixture.TESTED, fixture.READER
CURRENT, ORIGINAL, NOW = fixture.C, fixture.SOURCE_RUN, fixture.NOW
PRIOR, NEXT_CALLBACK = 221, 223
P_FIRST, P_SECOND = 8000, 8001
OLD_RUN, OLD_HEAD, OLD_TESTED = 61, "7" * 40, "8" * 40
REST = f"https://api.github.com/repos/{policy.REPO}"
WEB = f"https://github.com/{policy.REPO}"
CENSUS = f"actions/workflows/{fixture.PREPARER}/runs?per_page=100"
REPO = {"id": policy.REPO_ID, "full_name": policy.REPO}


class Accepted(BytesIO):
    status = 200


class RetryAccepted(BytesIO):
    status = 201


class NativeOrdinarySchedulerTests(unittest.TestCase):
    def setUp(self) -> None:
        case = fixture.NativeOrdinaryTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.case = case
        self.provider = case.stock.provider
        self.wire = case.wire
        self.rows = case.responses
        self.wire_extra = prefix_fixture.Wire()
        self.wire_extra.epoch = case.epoch
        self.wire_extra.now = NOW - timedelta(seconds=1)
        self.dispatches = self.effects = 0
        self.ambiguous = False
        self.archive_charges: list[dict[str, Any]] = []
        self.preparation_requests: list[int] = []
        self.on_preparer = False
        self.graphql: list[tuple[int, str]] = []
        self.topic_frames: list[int] = []
        self.trace: list[tuple[str, str]] = []
        self.phases: dict[str, list[tuple[int, int]]] = {}
        self.quotes: list[dict[str, int | float]] = []
        self.enterContext(patch.object(engine, "_C_DISPATCHED", set()))
        self.enterContext(patch.object(prefix, "_USED_CONSUMERS", set()))
        for module in (prefix, engine, core):
            self.enterContext(patch.object(module, "datetime", case.clock))
        self.install_sources()
        self.install_history()
        self.install_wire()
        self.observe("source", recovery, "native_listener")
        self.observe("proof", ordinary, "_read_proof")
        self.observe("quote", engine, "charge_and_retry")
        self.observe("preflight", prefix, "preflight")
        self.observe("authorization", prefix, "authorize")

    def observe(self, label: str, module: ModuleType, symbol: str) -> None:
        target = getattr(module, symbol)

        def counted(api: core.GitHub, *args: object, **kwargs: object) -> object:
            start = api.requests
            if label == "quote":
                self.read_quote(api, args, kwargs)
            try:
                return target(api, *args, **kwargs)
            finally:
                self.phases.setdefault(label, []).append((start, api.requests))

        self.enterContext(patch.object(module, symbol, side_effect=counted))

    def read_quote(
        self, api: core.GitHub, args: tuple[object, ...], kwargs: dict[str, object]
    ) -> None:
        epoch = args[0]
        final, poll = kwargs["reproof_cost"], kwargs["preparation_wait"]
        work = api._scheduled_work
        assert isinstance(epoch, prefix.Epoch) and work is not None
        assert isinstance(final, ledger.Cost) and isinstance(poll, ledger.Cost)
        deadline, auth_time, cutoff_time = (
            kwargs[k]
            for k in (
                "deadline",
                "authorize_seconds",
                "cutoff_seconds",
            )
        )
        assert (
            isinstance(deadline, float)
            and isinstance(auth_time, float)
            and isinstance(cutoff_time, float)
        )
        reserve = (
            engine._CONSUMER_READS * 2
            + prefix.preflight_requests(epoch)
            + recovery.RETRY_PREFIX_SOURCE_REQUESTS
            + recovery.NATIVE_FINAL_SOURCE_REQUESTS
            + 1
            + poll.requests
            + engine._AUTHORIZE_FIXED_READS
            + engine._AUTHORIZE_SLOT_READS * epoch.last_ordinal
            + final.requests
            + engine._FINAL_EFFECT_REQUESTS
        )
        self.quotes.append(
            {
                "paid": api.requests,
                "reserve": reserve,
                "final_pass": final.requests,
                "ceiling": min(
                    api.request_limit, work.request_limit - core.RECEIPT_SERVICE_REQUESTS
                ),
                "seconds_before_dispatch": min(
                    deadline, api.deadline, work.deadline - core.RECEIPT_SERVICE_SECONDS
                )
                - monotonic()
                - final.seconds
                - poll.seconds
                - auth_time
                - cutoff_time,
            }
        )

    def install_sources(self) -> None:
        files = tuple(
            dict.fromkeys(
                (
                    *recovery.READER_CLOSURE,
                    *recovery.SCOPED_READER_CLOSURE,
                    *recovery._RETRY_PREFIX_READER_CLOSURE,
                    *(
                        f"automation/src/boxferry_ci/{name}.py"
                        for name in (
                            "retry_native_ordinary",
                            "retry_native_policy",
                            "retry_native_lineage",
                            "retry_native_service",
                        )
                    ),
                )
            )
        )
        root = Path(__file__).resolve().parents[2]
        self.wire.files(READER, {path: (root / path).read_bytes() for path in files})
        self.rows[f"git/commits/{READER}"] = {
            "sha": READER,
            "committer": {"date": (fixture.STARTS - timedelta(seconds=20)).isoformat()},
        }
        self.rows[f"compare/{READER}...main"] = {"status": "ahead"}
        for workflow in (self.case.epoch.consumer, self.case.epoch.preparation):
            self.rows[f"contents/{workflow.path}?ref={BASE}"]["sha"] = workflow.blob
        self.rows[f"actions/workflows/{fixture.PREPARER}"] = {
            "id": fixture.PREPARER,
            "path": retry_prepare.PREPARATION_PATH,
            "state": "active",
        }
        self.rows[f"actions/workflows/{retry_prepare.PREPARATION_PATH.split('/')[-1]}"] = self.rows[
            f"actions/workflows/{fixture.PREPARER}"
        ]
        self.rows[stock_ordinary.stock.EVALUATION_COMPARISON] = deepcopy(
            self.rows[f"compare/{BASE}...{TESTED}"]
        )

    def canonical_listener(self, run: dict[str, Any], job: int) -> None:
        run_id = run["id"]
        run.update(
            url=f"{REST}/actions/runs/{run_id}",
            html_url=f"{WEB}/actions/runs/{run_id}",
            workflow_url=f"{REST}/actions/workflows/{policy.C}",
            check_suite_url=f"{REST}/check-suites/{run['check_suite_id']}",
            actor={"id": 80},
            triggering_actor={"id": 80},
            pull_requests=[],
        )
        self.rows[f"actions/runs/{run_id}"] = deepcopy(run)
        self.wire.runs[run_id] = self.rows[f"actions/runs/{run_id}"]
        self.rows[f"actions/runs/{run_id}/attempts/1"] = deepcopy(run)
        web = f"{WEB}/actions/runs/{run_id}/job/{job}"
        row = self.rows.get(f"actions/jobs/{job}", {})
        row.update(
            id=job,
            run_id=run_id,
            run_attempt=1,
            name=fixture.fresh_binding.LISTENER_JOB,
            head_sha=run["head_sha"],
            workflow_name=run["name"],
            status=run["status"],
            conclusion=run["conclusion"],
            url=f"{REST}/actions/jobs/{job}",
            html_url=web,
            run_url=run["url"],
            check_run_url=f"{REST}/check-runs/{job}",
        )
        self.rows[f"actions/runs/{run_id}/attempts/1/jobs?per_page=100"] = {
            "total_count": 1,
            "jobs": [row],
        }

    def install_history(self) -> None:
        # Reuse the portable checked 1769 anchor. Carry its exact unresolved IDs
        # and denies into the synthetic predecessor's observation-only frontier.
        old = json.loads(history_anchor())
        anchor = old["recovery_frontier"]
        run = self.provider.actor(
            PRIOR, fixture.ACTIVE_ORDINAL - 1, NOW - timedelta(seconds=1), BASE
        )
        run["event"] = "workflow_run"
        seed = self.wire.runs[stock_ordinary.PUBLISHER]
        state = core.decode_artifact(self.wire.archives[seed["id"] + 10000])
        self.provider.complete(run, {})
        run = self.wire.runs[PRIOR]
        observed = run["updated_at"]
        queue_report = {
            **self.case.stock.receipt.report,
            "candidate_sha": OLD_TESTED,
            "source_head_sha": OLD_HEAD,
            "pull_request": 18,
            "scope": "merge_group",
            core.ADMISSION_RECEIPT_CONTEXT: core.admission_status_name(READER, "merge_group"),
        }
        state.update(
            run_id=PRIOR,
            observed_at=observed,
            reports={OLD_TESTED: queue_report},
            recovery_frontier={
                **anchor,
                "service_created_at": observed,
                "floor": policy._utc_key(fixture.STARTS),
                "observation_metadata_coverage": {
                    "since": policy._utc_key(fixture.STARTS),
                    "through": observed,
                },
            },
        )
        self.unresolved_gaps = set(anchor["observation_gaps"])
        self.unresolved_pairs = {(row["run_id"], row["run_attempt"]) for row in anchor["pending"]}
        self.wire.add(run, state)
        stock_ordinary.admission.complete_enrolled_publisher(self.wire, PRIOR)
        self.wire.add(self.case.rehearsal)
        self.rows[f"actions/runs/{fixture.REHEARSAL}/attempts/1"] = deepcopy(self.case.rehearsal)
        self.canonical_listener(self.wire.runs[CURRENT], stock_ordinary.C_JOB)
        self.refresh_writers()
        self.rows["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "total_count": 1,
            "workflow_runs": [
                {
                    **self.rows[stock_ordinary.O_RUN],
                    "id": 55,
                    "event": "merge_group",
                    "head_sha": OLD_TESTED,
                    "head_branch": f"gh-readonly-queue/main/pr-18-{BASE}",
                }
            ],
        }
        self.wire.queue_nodes = []

    def refresh_writers(self) -> None:
        scope = self.case.writers
        self.rows[scope] = {"total_count": 1, "workflow_runs": [deepcopy(self.case.rehearsal)]}
        for run in (stock_ordinary.PUBLISHER, 219, 220, PRIOR, CURRENT, NEXT_CALLBACK):
            if run in self.wire.runs:
                row = self.wire.runs[run]
                self.rows[scope]["workflow_runs"].append(
                    {
                        **row,
                        "created_at": policy._utc_key(core.utc(row["created_at"])),
                        "updated_at": policy._utc_key(core.utc(row["updated_at"])),
                    }
                )
        self.rows[scope]["total_count"] = len(self.rows[scope]["workflow_runs"])

    def register_preparation(self, run_id: int, ordinal: int, *, source: str = BASE) -> None:
        wire = self.wire_extra
        wire.registered(run_id, self.case.epoch.preparation, ordinal)
        run = wire.runs[run_id]
        run.update(
            head_sha=source,
            repository=REPO,
            head_repository=REPO,
            actor={"id": 80},
            triggering_actor={"id": 80},
        )
        job = wire.jobs[run_id][0]
        job["head_sha"] = source
        self.rows[f"actions/runs/{run_id}"] = run
        self.rows[f"actions/runs/{run_id}/attempts/1"] = run
        self.rows[f"actions/runs/{run_id}/attempts/1/jobs?per_page=100"] = {
            "total_count": 1,
            "jobs": [job],
        }
        runs = self.rows.setdefault(CENSUS, {"total_count": 0, "workflow_runs": []})
        runs["workflow_runs"].insert(0, run)
        runs["total_count"] += 1

    def publish_preparation(self, run_id: int, intent: bytes, *, source: str = BASE) -> None:
        host = core.GitHub(policy.REPO, "offline-preparation-transport")
        self.on_preparer = True
        try:
            epoch = retry_prepare.load_epoch(host, source, READER, dispatch_actor_id=80)
            self.assertEqual(epoch, self.case.epoch)
            raw = prefix.prepare(
                host, epoch, run_id, intent, source_sha=source, deadline=host.deadline
            )
        finally:
            self.on_preparer = False
        self.preparation_requests.append(host.requests)
        record = json.loads(raw)
        self.assertTrue(record["charged"])
        self.archive_charges.append(record)
        wire = self.wire_extra
        wire.publish(run_id, raw)
        archive, body = wire.archives[run_id]
        archive["workflow_run"].update(
            repository_id=policy.REPO_ID,
            head_repository_id=policy.REPO_ID,
            head_sha=source,
        )
        self.wire.archives[archive["id"]] = body
        self.rows[f"actions/runs/{run_id}/artifacts?per_page=100"] = {
            "total_count": 1,
            "artifacts": [archive],
        }
        job = wire.jobs[run_id][0]
        self.rows[f"check-runs/{job['id']}"] = {
            "id": job["id"],
            "url": job["check_run_url"],
            "html_url": job["html_url"],
            "details_url": job["html_url"],
            "name": job["name"],
            "head_sha": source,
            "status": job["status"],
            "conclusion": job["conclusion"],
            "app": {"id": recovery.ACTIONS_APP, "slug": "github-actions"},
            "check_suite": {"id": wire.runs[run_id]["check_suite_id"]},
        }

    def previous_charge(self) -> None:
        run = self.wire.runs[220]
        old_original = {
            **self.rows[stock_ordinary.O_RUN],
            "id": OLD_RUN,
            "head_sha": OLD_HEAD,
            "head_branch": "renovate/disjoint-lockfile-maintenance",
            "pull_requests": [
                {
                    "number": 18,
                    "head": {"sha": OLD_HEAD, "repo": REPO},
                    "base": {"sha": BASE, "repo": REPO},
                }
            ],
        }
        self.rows[f"actions/runs/{OLD_RUN}"] = old_original
        self.rows[f"actions/runs/{OLD_RUN}/attempts/1"] = deepcopy(old_original)
        job = 1220
        run.update(status="in_progress", conclusion=None)
        self.canonical_listener(run, job)
        writer = ledger.Writer(
            ledger.RunScope(
                policy.REPO,
                policy.REPO_ID,
                core.WORKFLOW_PATH,
                policy.C,
                BASE,
                READER,
                run["id"],
                1,
            ),
            job,
        )
        # The synthetic prior intent is disjoint. Its archive is generated by
        # the same real preparer that independently reads its failed original.
        opaque = "a" * 64
        proposal = prefix.Proposal(
            ledger.Route.ORDINARY,
            OLD_RUN,
            policy.CI,
            ledger.Graph(18, OLD_HEAD, OLD_TESTED, BASE),
            BASE,
            None,
            (READER,),
            opaque,
            opaque,
            opaque,
            None,
        )
        self.register_preparation(P_FIRST, 1)
        self.publish_preparation(P_FIRST, prefix.encode_intent(writer, proposal, "b" * 64))
        run.update(status="completed", conclusion="success")
        self.canonical_listener(run, job)
        self.refresh_writers()
        self.trace.clear()

    def install_earlier_topic(self) -> None:
        """Seal an earlier real P debit, then expose its terminal provider history."""
        prior_pr, prior_id = 16, 16000
        before = fixture.ACTIVATION
        opened = fixture.OPENED - timedelta(days=7)
        charged = opened + timedelta(hours=75)
        closed = charged + timedelta(hours=1)
        old_first = opened + timedelta(minutes=5)
        old_pull = deepcopy(self.rows[f"pulls/{self.case.pr}"])
        old_pull.update(
            number=prior_pr,
            id=prior_id,
            node_id="PR_Earlier_Native_Cargo",
            state="closed",
            created_at=policy._utc_key(opened),
            closed_at=policy._utc_key(closed),
            merged_at=policy._utc_key(closed),
            merge_commit_sha=BASE,
        )
        old_pull["head"]["sha"] = OLD_HEAD
        old_pull["base"]["sha"] = before
        self.rows[f"pulls/{prior_pr}"] = old_pull
        self.rows[fixture.TOPIC_PATH].append(old_pull)

        old_graphql = deepcopy(self.case.topic_timelines[self.case.pr])
        old_timeline = old_graphql["data"]["repository"]["pullRequest"]
        old_timeline.update(
            number=prior_pr,
            id=old_pull["node_id"],
            state="MERGED",
            createdAt=old_pull["created_at"],
            headRefOid=OLD_HEAD,
            baseRefOid=before,
        )
        old_timeline["commits"]["nodes"][0]["commit"].update(
            oid=OLD_HEAD, parents={"totalCount": 1, "nodes": [{"oid": before}]}
        )
        events = [
            {"__typename": "PullRequestCommit", "commit": {"oid": OLD_HEAD}},
            {"__typename": "AddedToMergeQueueEvent"},
            {"__typename": "MergedEvent"},
            {"__typename": "RemovedFromMergeQueueEvent"},
        ]
        old_timeline["timelineItems"].update(nodes=events, totalCount=len(events))
        self.case.topic_timelines[prior_pr] = old_graphql

        previous_original = deepcopy(self.rows[stock_ordinary.O_RUN])
        previous_original.update(
            id=OLD_RUN,
            check_suite_id=OLD_RUN + 500,
            head_sha=OLD_HEAD,
            created_at=policy._utc_key(old_first),
            updated_at=policy._utc_key(old_first),
            head_branch=policy.TOPIC,
            pull_requests=[
                {
                    "id": prior_id,
                    "number": prior_pr,
                    "head": {
                        "ref": policy.TOPIC,
                        "sha": OLD_HEAD,
                        "repo": {"id": policy.REPO_ID, "url": REST},
                    },
                    "base": {
                        "ref": "main",
                        "sha": before,
                        "repo": {"id": policy.REPO_ID, "url": REST},
                    },
                }
            ],
        )
        self.rows[f"actions/runs/{OLD_RUN}"] = previous_original
        self.rows[f"actions/runs/{OLD_RUN}/attempts/1"] = deepcopy(previous_original)

        old_c = self.wire.runs[220]
        old_c.update(
            run_number=fixture.FIRST_ORDINAL + 1,
            head_sha=before,
            status="in_progress",
            conclusion=None,
            created_at=policy._utc_key(charged - timedelta(seconds=10)),
            run_started_at=policy._utc_key(charged - timedelta(seconds=10)),
            updated_at=policy._utc_key(charged - timedelta(seconds=10)),
        )
        self.canonical_listener(old_c, 1220)
        # Keep the writer registration ordinals chronological after placing the
        # first charge a week before the new original.
        for run, ordinal in (
            (stock_ordinary.PUBLISHER, fixture.FIRST_ORDINAL + 2),
            (219, fixture.FIRST_ORDINAL + 3),
        ):
            self.wire.runs[run]["run_number"] = ordinal
            self.rows[f"actions/runs/{run}/attempts/1"]["run_number"] = ordinal

        for path in (core.WORKFLOW_PATH, policy.PREPARE, retry_prepare.EPOCH_PATH):
            self.rows[f"contents/{path}?ref={before}"] = deepcopy(
                self.rows[f"contents/{path}?ref={BASE}"]
            )
        self.rows[f"compare/{before}...main"] = {"status": "identical"}
        writer = ledger.Writer(
            ledger.RunScope(
                policy.REPO, policy.REPO_ID, core.WORKFLOW_PATH, policy.C, before, READER, 220, 1
            ),
            1220,
        )
        identity = "c" * 64
        proposal = prefix.Proposal(
            ledger.Route.ORDINARY,
            OLD_RUN,
            policy.CI,
            ledger.Graph(prior_pr, OLD_HEAD, OLD_TESTED, before),
            before,
            None,
            (READER,),
            identity,
            identity,
            identity,
            None,
        )
        self.wire_extra.now = charged
        self.case.now = charged
        live = self.rows["branches/main"]["commit"]
        self.rows["branches/main"]["commit"] = {"sha": before}
        try:
            self.register_preparation(P_FIRST, 1, source=before)
            self.publish_preparation(
                P_FIRST, prefix.encode_intent(writer, proposal, "b" * 64), source=before
            )
        finally:
            self.rows["branches/main"]["commit"] = live
            self.case.now = NOW
            self.wire_extra.now = NOW - timedelta(seconds=1)
        archive = self.rows[f"actions/runs/{P_FIRST}/artifacts?per_page=100"]["artifacts"][0]
        archive["expires_at"] = policy._utc_key(charged + timedelta(days=14))
        old_c.update(status="completed", conclusion="success")
        self.canonical_listener(old_c, 1220)

        passed = {
            **previous_original,
            "run_attempt": 2,
            "conclusion": "success",
            "updated_at": policy._utc_key(charged + timedelta(minutes=10)),
        }
        self.rows[f"actions/runs/{OLD_RUN}"] = passed
        self.rows[f"actions/runs?head_sha={OLD_HEAD}&per_page=50"] = {
            "total_count": 1,
            "workflow_runs": [passed],
        }
        self.rows[f"actions/runs?head_sha={OLD_TESTED}&per_page=50"] = {
            "total_count": 0,
            "workflow_runs": [],
        }
        self.rows[f"git/commits/{OLD_TESTED}"] = {
            "sha": OLD_TESTED,
            "parents": [{"sha": before}, {"sha": OLD_HEAD}],
        }
        queued = f"gh-readonly-queue/main/pr-{prior_pr}-{before}"
        group = {
            **previous_original,
            "id": OLD_RUN + 1,
            "check_suite_id": OLD_RUN + 501,
            "event": "merge_group",
            "head_sha": BASE,
            "head_branch": queued,
            "conclusion": "success",
            "pull_requests": [],
            "created_at": policy._utc_key(closed - timedelta(minutes=10)),
        }
        self.rows[f"actions/runs?branch={quote(queued, safe='')}&per_page=50"] = {
            "total_count": 1,
            "workflow_runs": [group],
        }

        # This is the completed, authenticated predecessor publication read by
        # the stock scheduler. It mirrors the exact P1 record above.
        publisher = self.wire.runs[PRIOR]
        state = core.decode_artifact(self.wire.archives[PRIOR + 10000])
        state["reruns"][OLD_TESTED] = OLD_RUN
        state.setdefault("ordinary_subjects", {})[recovery.ordinary_subject(prior_pr, OLD_HEAD)] = (
            OLD_RUN
        )
        self.wire.add(publisher, state)
        stock_ordinary.admission.complete_enrolled_publisher(self.wire, PRIOR)
        self.refresh_writers()
        self.trace.clear()

    def dispatch(self, request: Request) -> BytesIO:
        self.dispatches += 1
        self.assertEqual(self.dispatches, 1)
        self.assertEqual(
            request.selector,
            f"/repos/{policy.REPO}/actions/workflows/dependency-retry-prepare.yml/dispatches",
        )
        assert isinstance(request.data, bytes)
        self.register_preparation(P_SECOND, 2)
        self.publish_preparation(P_SECOND, json.loads(request.data)["inputs"]["proposal"].encode())
        callback = self.provider.actor(
            NEXT_CALLBACK, fixture.ACTIVE_ORDINAL + 1, NOW + timedelta(seconds=1), BASE
        )
        callback.update(event="workflow_run", status="queued", conclusion=None)
        for field in ("created_at", "updated_at", "run_started_at"):
            callback[field] = policy._utc_key(core.utc(callback[field]))
        self.wire.add(callback)
        self.canonical_listener(callback, 1223)
        self.refresh_writers()
        self.case.now = NOW + timedelta(seconds=2)
        return Accepted(
            json.dumps(
                {
                    "workflow_run_id": P_SECOND,
                    "run_url": f"{REST}/actions/runs/{P_SECOND}",
                    "html_url": f"{WEB}/actions/runs/{P_SECOND}",
                }
            ).encode()
        )

    def install_wire(self) -> None:
        native_open = self.wire.open
        metadata = stock_ordinary.stock.cargo_metadata(
            "serde", "1.0.228", fixture.CREATED.isoformat()
        )

        def open_request(request: Request, timeout: float) -> object:
            if not self.on_preparer:
                self.trace.append((request.get_method(), request.selector))
            if request.full_url == "https://crates.io/api/v1/crates/serde/1.0.228":
                self.assertIsNone(request.get_header("Authorization"))
                return BytesIO(metadata)
            if request.selector == "/graphql":
                assert isinstance(request.data, bytes)
                query = json.loads(request.data)
                self.graphql.append((len(self.trace), query["query"]))
                if query["query"] == core._NATIVE_TIMELINE_QUERY:
                    self.topic_frames.append(query["variables"]["number"])
                if query["query"] == core._SCHEDULED_OPEN_PR_QUERY:
                    self.assertIsNone(query["variables"]["after"])
                    return BytesIO(
                        json.dumps(
                            {
                                "data": {
                                    "repository": {
                                        "nameWithOwner": policy.REPO,
                                        "pullRequests": {
                                            "totalCount": 1,
                                            "edges": [
                                                {
                                                    "cursor": "Y3Vyc29y",
                                                    "node": {
                                                        "number": self.case.pr,
                                                        "state": "OPEN",
                                                        "headRefOid": SOURCE,
                                                        "headRefName": self.case.stock.provider.pr[
                                                            "head"
                                                        ]["ref"],
                                                        "repository": {
                                                            "nameWithOwner": policy.REPO
                                                        },
                                                    },
                                                }
                                            ],
                                            "pageInfo": {
                                                "hasNextPage": False,
                                                "endCursor": "Y3Vyc29y",
                                            },
                                        },
                                    }
                                }
                            }
                        ).encode()
                    )
            if request.get_method() == "POST" and request.selector.endswith("/dispatches"):
                return self.dispatch(request)
            if request.get_method() == "POST" and request.selector.endswith("/rerun-failed-jobs"):
                self.assertEqual(
                    request.selector,
                    f"/repos/{policy.REPO}/actions/runs/{ORIGINAL}/rerun-failed-jobs",
                )
                self.assertEqual(request.data, b"{}")
                self.assertEqual(len(self.archive_charges), 2)
                self.assertIn(f"run:{ORIGINAL}", self.archive_charges[-1]["aliases"])
                self.effects += 1
                if self.ambiguous:
                    raise TimeoutError("offline lost response after accepted effect")
                return RetryAccepted(b"")
            return native_open(request, timeout)

        self.enterContext(patch.object(self.wire, "open", side_effect=open_request))
        # The registry and Actions both enter the real download wrappers. Only
        # the underlying socket opener is replaced with this local transport.
        self.enterContext(
            patch.object(dependencies.urllib.request, "build_opener", return_value=self.wire)
        )

    def visit(
        self,
        run_id: int = CURRENT,
        *,
        diagnostics: core.OperatorObservations | None = None,
        request_limit: int = 500,
    ) -> tuple[dict[str, Any], int]:
        if not self.archive_charges:
            self.previous_charge()
        client = core.GitHub(policy.REPO, "offline-native-listener-transport")
        client.request_limit = request_limit
        with tempfile.TemporaryDirectory() as path:
            output = Path(path) / "state.json"
            result = core.service(
                client,
                event_name="schedule",
                event={},
                implementation=READER,
                run_id=run_id,
                run_attempt=self.wire.runs[run_id]["run_attempt"],
                output=output,
                now=NOW,
                diagnostics=diagnostics,
            )
            self.assertEqual(json.loads(output.read_text()), result)
        return result, client.requests

    def assert_scan_and_observation(self, result: dict[str, Any]) -> None:
        frontier = result["recovery_frontier"]
        self.assertFalse(frontier["authority"])
        self.assertTrue(frontier["observation_only"])
        gaps = set(frontier["observation_gaps"])
        self.assertLessEqual(self.unresolved_gaps, gaps)
        self.assertLessEqual(gaps - self.unresolved_gaps, {stock_ordinary.PUBLISHER, 219, 220})
        self.assertEqual(
            {(row["run_id"], row["run_attempt"]) for row in frontier["pending"]},
            self.unresolved_pairs,
        )
        self.assertEqual(result["scan_cursor"], self.case.pr)
        self.assertIsNone(result["scan_after"])
        self.assertFalse(result["scan_ordinary_next"])
        queries = [query for _, query in self.graphql]
        self.assertLess(
            queries.index(core._QUEUE_ENTRIES_QUERY), queries.index(core._SCHEDULED_OPEN_PR_QUERY)
        )

    def assert_one_charged_opener(self, result: dict[str, Any], paid: int) -> None:
        self.assertEqual(
            (self.dispatches, self.effects),
            (1, 1),
            (
                result["infrastructure_errors"],
                self.phases,
                self.quotes,
                paid,
            ),
        )
        self.assertEqual(result["reruns"][TESTED], ORIGINAL)
        report = result["reports"][TESTED]
        self.assertEqual(report["status"], "pass")
        self.assertEqual(
            report[core.ADMISSION_RECEIPT_CONTEXT],
            core.admission_status_name(READER, "pull_request", self.case.pr),
        )
        self.assert_scan_and_observation(result)
        self.assertEqual(len(self.trace), paid)
        opener = (
            self.trace.index(
                ("POST", f"/repos/{policy.REPO}/actions/runs/{ORIGINAL}/rerun-failed-jobs")
            )
            + 1
        )
        self.assertEqual(opener, self.phases["quote"][0][1])
        self.assertLessEqual(paid, 468)
        self.assertEqual([charge["slot"][1] for charge in self.archive_charges], [1, 2])
        self.assertTrue(
            set(self.archive_charges[0]["aliases"]).isdisjoint(self.archive_charges[1]["aliases"])
        )
        self.assertEqual(len(self.phases["preflight"]), 1)
        self.assertEqual(len(self.phases["proof"]), 2)
        self.assertEqual(len(self.quotes), 1)
        quote = self.quotes[0]
        self.assertLessEqual(quote["paid"] + quote["reserve"], quote["ceiling"])
        self.assertGreater(quote["seconds_before_dispatch"], 0)
        paid_batches = [
            q for q, query in self.graphql if query.lstrip().startswith("query ImmutableBlobs")
        ]
        initial_start = self.phases["proof"][0][0]
        startup_batches = [q for q in paid_batches if q <= initial_start]
        proof_batches = [
            [q for q in paid_batches if start < q <= end] for start, end in self.phases["proof"]
        ]
        self.assertEqual([len(batch) for batch in proof_batches], [1, 1])
        self.assertEqual(len(startup_batches), 2)
        self.assertEqual(len(paid_batches), 4)
        self.assertEqual(
            sum(
                path.endswith(f"/actions/runs/{NEXT_CALLBACK}/attempts/1") for _, path in self.trace
            ),
            1,
        )
        print(
            json.dumps(
                {
                    "service_requests": paid,
                    "opener": opener,
                    "phases": self.phases,
                    "quotes": self.quotes,
                    "startup_batches": startup_batches,
                    "proof_batches": proof_batches,
                    "preparation_requests": self.preparation_requests,
                },
                sort_keys=True,
            )
        )

    def test_second_same_topic_opening_keeps_earlier_dated_charge(self) -> None:
        self.install_earlier_topic()
        result, paid = self.visit()
        self.assert_one_charged_opener(result, paid)
        self.assertEqual(self.case.epoch.expires_at - self.case.epoch.opens_at, timedelta(days=12))
        self.assertEqual(result["reruns"][OLD_TESTED], OLD_RUN)
        self.assertEqual(
            result["ordinary_subjects"][recovery.ordinary_subject(16, OLD_HEAD)], OLD_RUN
        )
        self.assertEqual(
            [charge["slot"][4] for charge in self.archive_charges], [fixture.ACTIVATION, BASE]
        )
        early = core.utc(self.rows[f"actions/runs/{P_FIRST}"]["created_at"])
        late = core.utc(self.rows[f"actions/runs/{P_SECOND}"]["created_at"])
        self.assertGreater(late - early, timedelta(days=6))
        landed = core.utc(self.rows["pulls/16"]["merged_at"])
        self.assertLess(early, landed)
        self.assertLess(landed, fixture.OPENED)
        signed_landing = self.rows[f"git/commits/{BASE}"]
        self.assertEqual(signed_landing["parents"], [{"sha": fixture.ACTIVATION}])
        self.assertEqual(signed_landing["verification"], {"verified": True, "reason": "valid"})
        prior_queue = quote(f"gh-readonly-queue/main/pr-16-{fixture.ACTIVATION}", safe="")
        queue_read = (
            "GET",
            f"{REST.removeprefix('https://api.github.com')}/actions/runs?branch={prior_queue}&per_page=50",
        )
        for start, end in self.phases["proof"]:
            self.assertIn(queue_read, self.trace[start:end])
            self.assertTrue(any(path.endswith("/pulls/16") for _, path in self.trace[start:end]))
        self.assertEqual(self.topic_frames, [self.case.pr, 16, self.case.pr, 16])
        print(json.dumps({"same_topic_quote": self.quotes[0], "same_topic_paid": paid}))

    def test_subsequent_c_denies_both_same_topic_charges_with_one_slot_left(self) -> None:
        self.allow_third_slot_before_issuance()
        self.install_earlier_topic()
        result, paid = self.visit()
        self.assert_one_charged_opener(result, paid)
        self.assertEqual(self.quotes[0]["paid"] + self.quotes[0]["reserve"], 446)
        prior = self.wire.runs[CURRENT]
        prior.update(status="completed", conclusion="success")
        self.canonical_listener(prior, stock_ordinary.C_JOB)
        next_run, next_job = 224, 1224
        self.case.now = NOW + timedelta(minutes=1)
        later = self.provider.actor(next_run, fixture.ACTIVE_ORDINAL + 2, self.case.now, BASE)
        self.wire.add(later)
        self.canonical_listener(self.wire.runs[next_run], next_job)
        independent = core.GitHub(policy.REPO, "offline-independent-december-c")
        epoch = self.case.epoch
        self.assertEqual(epoch.last_ordinal, 3)
        with independent.scheduled_work():
            for record in self.archive_charges:
                old_writer, proposal, _nonce = prefix._intent(record["intent"])
                scope = replace(old_writer.scope, run=next_run, caller_sha=BASE)
                later_writer = prefix.bind_consumer(
                    independent, epoch, scope, deadline=independent.deadline
                )
                self.assertEqual((later_writer.scope.run, later_writer.job), (next_run, next_job))
                before = independent.requests
                with self.assertRaisesRegex(
                    ledger.Refused, "preparation prefix already charged or used"
                ):
                    prefix.preflight(
                        independent, epoch, later_writer, proposal, deadline=independent.deadline
                    )
                self.assertEqual(independent.requests - before, prefix.preflight_requests(epoch))
        self.assertEqual((self.dispatches, self.effects, len(self.archive_charges)), (1, 1, 2))

    def test_rehearsal_substitution_denies_before_any_new_charge(self) -> None:
        self.previous_charge()
        rehearsal = self.rows[self.case.writers]["workflow_runs"][0]
        self.assertEqual(rehearsal["id"], fixture.REHEARSAL)
        self.assertEqual(self.case.protected_denial["bridge"], [])
        self.assertEqual(
            json.loads(history_anchor())["run_id"], policy._PREACTIVATION_CHECKPOINT_RUN
        )
        self.assertEqual(rehearsal["run_number"], policy._PREACTIVATION_CHECKPOINT_ORDINAL + 1)
        self.assertLess(core.utc(rehearsal["updated_at"]), fixture.STARTS)
        self.assertEqual(rehearsal["conclusion"], "cancelled")
        rehearsal["conclusion"] = "failure"
        result, paid = self.visit()
        self.assertEqual((self.dispatches, self.effects, len(self.archive_charges)), (0, 0, 1))
        self.assertFalse(self.quotes)
        self.assertTrue(
            any(
                "lacks the exact cancelled rehearsal" in error
                for error in result["infrastructure_errors"]
            )
        )
        print(json.dumps({"substituted_rehearsal_paid": paid}))

    def test_second_same_topic_cannot_infer_a_missing_prior_spend_mirror(self) -> None:
        self.install_earlier_topic()
        publisher = self.wire.runs[PRIOR]
        state = core.decode_artifact(self.wire.archives[PRIOR + 10000])
        del state["ordinary_subjects"][recovery.ordinary_subject(16, OLD_HEAD)]
        self.wire.add(publisher, state)
        stock_ordinary.admission.complete_enrolled_publisher(self.wire, PRIOR)
        result, _ = self.visit()
        self.assertEqual((self.dispatches, self.effects, len(self.archive_charges)), (0, 0, 1))
        self.assertFalse(self.quotes)
        self.assertTrue(
            any(
                "previous topic lacks one exact charged original" in error
                for error in result["infrastructure_errors"]
            )
        )

    def test_second_same_topic_refuses_one_request_short(self) -> None:
        self.install_earlier_topic()
        result, paid = self.visit(request_limit=425 + core.RECEIPT_SERVICE_REQUESTS)
        self.assertEqual((self.dispatches, self.effects), (0, 0))
        self.assertEqual(len(self.archive_charges), 1)
        (quote,) = self.quotes
        self.assertEqual(
            (paid, quote["paid"], quote["reserve"], quote["ceiling"]), (226, 226, 200, 425)
        )
        root_lookup = f"/contents/{recovery._NATIVE_OBSERVATION_PATH}?ref={BASE}"
        self.assertEqual(
            sum(method == "GET" and path.endswith(root_lookup) for method, path in self.trace), 1
        )
        self.assertTrue(
            any(
                "lacks complete preparation and final headroom" in error
                for error in result["infrastructure_errors"]
            )
        )
        print(json.dumps({"one_short_quote": quote, "paid": paid}))

    def install_full_writer_inventory(self) -> tuple[str, int]:
        self.install_earlier_topic()
        self.case.install_writer_chain(policy.MAX_WRITER_BASES)
        rows = self.rows[self.case.writers]["workflow_runs"]
        current = next(row for row in rows if row["id"] == CURRENT)
        limit = policy.MAX_WRITER_PAGES * policy.WRITER_PAGE - 1
        followers = [
            {
                **current,
                "id": 40_000 + i,
                "run_number": current["run_number"] + i + 1,
                "event": "workflow_run",
                "status": "completed",
                "conclusion": "success",
            }
            for i in range(limit - len(rows))
        ]
        rows = [*rows, *followers]
        base = self.case.writers.removesuffix("page=1")
        for index in range(policy.MAX_WRITER_PAGES):
            offset = index * policy.WRITER_PAGE
            self.rows[f"{base}page={index + 1}"] = {
                "total_count": len(rows),
                "workflow_runs": rows[offset : offset + policy.WRITER_PAGE],
            }
        return base, len(rows)

    def test_second_same_topic_full_writer_history_fits_stock_ceiling(self) -> None:
        base, rows = self.install_full_writer_inventory()
        result, paid = self.visit()

        self.assert_one_charged_opener(result, paid)
        (quote,) = self.quotes
        self.assertEqual((quote["paid"], quote["reserve"], quote["ceiling"]), (251, 216, 468))
        self.assertEqual((paid, rows), (451, 999))
        self.assertTrue(any(path.endswith(f"{base}page=10") for _, path in self.trace))

    def test_second_same_topic_full_writer_ceiling_defers_before_preparation(self) -> None:
        base, rows = self.install_full_writer_inventory()
        result, paid = self.visit(request_limit=466 + core.RECEIPT_SERVICE_REQUESTS)
        self.assertEqual((self.dispatches, self.effects, len(self.archive_charges)), (0, 0, 1))
        self.assertEqual(len(self.quotes), 1, (result["infrastructure_errors"], self.phases))
        (quote,) = self.quotes
        self.assertEqual((quote["final_pass"], quote["reserve"], quote["ceiling"]), (152, 216, 466))
        self.assertEqual((quote["paid"], paid), (251, 251))
        self.assertEqual(quote["paid"] + quote["reserve"], quote["ceiling"] + 1)
        self.assertTrue(any(path.endswith(f"{base}page=10") for _, path in self.trace))
        self.assertTrue(
            any(
                "lacks complete preparation and final headroom" in error
                for error in result["infrastructure_errors"]
            )
        )
        print(json.dumps({"maximum_registered_quote": quote, "writer_rows": rows}))

    def test_ordinary_only_ignores_carried_retained_locator_and_never_probes(self) -> None:
        run = self.wire.runs[PRIOR]
        state = core.decode_artifact(self.wire.archives[PRIOR + 10_000])
        locator = {
            "implementation": READER,
            "run": PRIOR - 1,
            "attempt": 1,
            "pr": self.case.pr,
            "original": OLD_RUN,
            "target": BASE,
        }
        state[core.NATIVE_RETAINED_PREPARATION_LOCATOR] = locator
        self.wire.add(run, state)
        stock_ordinary.admission.complete_enrolled_publisher(self.wire, PRIOR)

        with patch.object(recovery, "probe_retained", wraps=recovery.probe_retained) as probe:
            result, paid = self.visit()

        probe.assert_not_called()
        self.assert_one_charged_opener(result, paid)
        self.assertEqual(len(self.phases["source"]), 1)
        self.assertEqual(result[core.NATIVE_RETAINED_PREPARATION_LOCATOR], locator)
        self.assertNotIn("native_retained_preparation_run", result)
        self.assertFalse(any("retained-original" in row for row in result["infrastructure_errors"]))

    def test_schedule_charges_ordinal_two_and_opens_once(self) -> None:
        observed = core.OperatorObservations()
        result, paid = self.visit(diagnostics=observed)
        self.assert_one_charged_opener(result, paid)
        text = core.service_operator_summary(result, observed)
        self.assertIn("general retry and recovery authority remains fenced", text)
        self.assertIn("Preparation run `8001` was identified", text)
        self.assertIn("The native allowance was charged", text)
        self.assertIn("GitHub accepted the failed-jobs request. The CI outcome is unknown", text)
        self.assertIn("retained budget records a spent allowance", text)
        self.assertNotIn("native_retries", result)

    def test_ambiguous_retry_keeps_charge_and_blocks_duplicate(self) -> None:
        self.ambiguous = True
        observed = core.OperatorObservations()
        result, paid = self.visit(diagnostics=observed)
        self.assert_one_charged_opener(result, paid)
        text = core.service_operator_summary(result, observed)
        self.assertIn("The native allowance was charged", text)
        self.assertIn("request opened without confirmed acceptance", text)
        self.assertNotIn("GitHub accepted the failed-jobs request", text)
        self.assertNotIn("offline lost response", text)
        self.visit()
        self.assertEqual((self.dispatches, self.effects), (1, 1))
        self.assertEqual(len(self.archive_charges), 2)

    def test_summary_keeps_charge_when_post_preparation_subject_is_substituted(self) -> None:
        dispatch = self.dispatch

        def substitute(request: Request) -> BytesIO:
            response = dispatch(request)
            self.rows[f"pulls/{self.case.pr}"]["head"]["sha"] = "1" * 40
            return response

        observed = core.OperatorObservations()
        with patch.object(self, "dispatch", side_effect=substitute):
            result, _ = self.visit(diagnostics=observed)
        self.assertEqual((self.dispatches, self.effects), (1, 0))
        self.assertEqual(result["reruns"][TESTED], ORIGINAL)
        text = core.service_operator_summary(result, observed)
        self.assertIn("The native allowance was charged", text)
        self.assertIn("The failed-jobs request did not open", text)
        self.assertNotIn("GitHub accepted the failed-jobs request", text)

    def test_summary_does_not_infer_a_charge_when_preparation_reply_is_lost(self) -> None:
        dispatch = self.dispatch

        def lose(request: Request) -> BytesIO:
            dispatch(request)
            raise TimeoutError("offline lost preparation reply")

        observed = core.OperatorObservations()
        with patch.object(self, "dispatch", side_effect=lose):
            result, _ = self.visit(diagnostics=observed)
        self.assertEqual((self.dispatches, self.effects), (1, 0))
        self.assertEqual(len(self.archive_charges), 2)
        text = core.service_operator_summary(result, observed)
        self.assertIn("Preparation dispatch opened without a verified run reply", text)
        self.assertNotIn("was charged", text)
        self.assertNotIn("offline lost preparation reply", text)

    def test_summary_reports_the_real_budget_deferral(self) -> None:
        observed = core.OperatorObservations()
        result, _ = self.visit(diagnostics=observed, request_limit=395)
        self.assertEqual((self.dispatches, self.effects), (0, 0))
        text = core.service_operator_summary(result, observed)
        self.assertIn("insufficient time or requests for preparation and final proof", text)
        self.assertNotIn("was charged", text)

    def allow_third_slot_before_issuance(self) -> None:
        self.assertFalse(self.archive_charges)
        legacy = self.rows[f"git/blobs/{self.case.policy_blob}"]
        shared = json.loads(base64.b64decode(legacy["content"]))
        epoch = {**shared["epoch"], "last_ordinal": 3}
        records = approved_files(shared, epoch, ordinary_protection=shared["protection"])
        for path, data in records.items():
            oid = core._git_blob_id(data)
            entry = {
                "sha": oid,
                "size": len(data),
                "encoding": "base64",
                "content": base64.b64encode(data).decode(),
            }
            for head in (BASE, SOURCE, TESTED):
                row = next(
                    item
                    for item in self.rows[f"git/trees/{head}?recursive=1"]["tree"]
                    if item["path"] == path
                )
                row["sha"] = oid
            self.rows[f"contents/{path}?ref={BASE}"] = {"type": "file", **entry}
            self.rows[f"git/blobs/{oid}"] = entry
        self.case.policy_blob = core._git_blob_id(records[policy.PATH])
        approval = json.loads(records[policy._APPROVAL_PATH])
        self.case.approval = policy.PolicyApproval(
            approval["owner_evidence"],
            approval["source_inventory"],
            approval["record"],
        )
        self.case.install_writer_chain(fixture.REGISTERED_WRITER_DEPTH)
        self.case.epoch = replace(self.case.epoch, last_ordinal=3)
        self.wire_extra.epoch = self.case.epoch

    def lose_reply_after_charge(self, api: core.GitHub, ready: ordinary.PreparedOrdinary) -> None:
        first = ready.initial
        epoch = ready.epoch
        writer = prefix.bind_consumer(api, epoch, first.scope, deadline=api.deadline)
        nonce = "d" * 64
        proposal = prefix.Proposal.from_proof(first)
        prefix.preflight(api, epoch, writer, proposal, deadline=api.deadline)
        self.register_preparation(P_SECOND, 2)
        self.publish_preparation(P_SECOND, prefix.encode_intent(writer, proposal, nonce))
        permit = prefix.authorize(
            api, epoch, P_SECOND, writer, first, nonce=nonce, deadline=api.deadline
        )
        final = ready.reprove()
        latest = api.get(f"actions/runs/{ORIGINAL}")
        self.ambiguous = True
        with core._native_effect_request(api, api.deadline, original_run=ORIGINAL):
            post = api.scoped_retry_post(ORIGINAL, lambda: permit.consume(api, final, latest))
            with self.assertRaises(core.EligibilityError):
                post(permit.expires_at)

    def test_lost_reply_and_mirror_block_independent_c_with_headroom(self) -> None:
        self.allow_third_slot_before_issuance()
        self.previous_charge()
        first_api = self.case.api
        ready = ordinary.prepare_ordinary(
            first_api,
            self.case.stock.context,
            self.case.stock.original,
            self.case.stock.receipt,
            self.case.epoch,
            approval=self.case.approval,
            history=self.case.history,
            deadline=first_api.deadline,
        )
        self.lose_reply_after_charge(first_api, ready)
        self.assertEqual(self.effects, 1)
        mirror_location = f"actions/runs/{CURRENT}/artifacts?per_page=100"
        self.assertNotIn(mirror_location, self.rows)
        self.wire.runs[CURRENT].update(status="completed", conclusion="cancelled")
        self.canonical_listener(self.wire.runs[CURRENT], stock_ordinary.C_JOB)
        self.case.now = NOW + timedelta(seconds=2)
        successor = self.provider.actor(
            224, fixture.ACTIVE_ORDINAL + 1, NOW + timedelta(seconds=1), BASE
        )
        self.wire.add(successor)
        self.canonical_listener(successor, 1224)
        verifier = core.GitHub(policy.REPO, "offline-independent-c-successor")
        epoch = ready.epoch
        proposal = prefix.Proposal.from_proof(ready.initial)
        with (
            verifier.scheduled_work(),
            patch.object(prefix, "_USED_CONSUMERS", set()),
            patch.object(engine, "_C_DISPATCHED", set()),
        ):
            scope = replace(ready.initial.scope, run=224)
            writer = prefix.bind_consumer(verifier, epoch, scope, deadline=verifier.deadline)
            self.assertEqual((writer.scope.run, writer.job), (224, 1224))
            start = verifier.requests
            with self.assertRaisesRegex(
                ledger.Refused, "preparation prefix already charged or used"
            ):
                prefix.preflight(verifier, epoch, writer, proposal, deadline=verifier.deadline)
            same_subject_reads = verifier.requests - start
            self.assertEqual(same_subject_reads, prefix.preflight_requests(epoch))
            self.assertEqual(self.rows[CENSUS]["total_count"], 2)
            self.assertNotIn(NEXT_CALLBACK, self.wire.runs)
            self.assertEqual(self.dispatches, 0)

            # A different original may still reserve P3 on the same live C2.
            unrelated_run, unrelated_head, unrelated_tested = 62, "6" * 40, "9" * 40
            prior = {
                **self.rows[stock_ordinary.O_RUN],
                "id": unrelated_run,
                "head_sha": unrelated_head,
            }
            self.rows[f"actions/runs/{unrelated_run}"] = prior
            self.rows[f"actions/runs/{unrelated_run}/attempts/1"] = deepcopy(prior)
            disjoint = replace(
                proposal,
                original_run=unrelated_run,
                original=ledger.Graph(19, unrelated_head, unrelated_tested, BASE),
            )
            initial = verifier.requests
            prefix.preflight(verifier, epoch, writer, disjoint, deadline=verifier.deadline)
            disjoint_reads = verifier.requests - initial
            self.assertEqual(disjoint_reads, prefix.preflight_requests(epoch))
            self.register_preparation(8002, 3)
            self.publish_preparation(8002, prefix.encode_intent(writer, disjoint, "e" * 64))
        self.assertEqual([charge["slot"][1] for charge in self.archive_charges], [1, 2, 3])
        self.assertEqual(self.effects, 1)
        self.assertNotIn(mirror_location, self.rows)
        print(
            json.dumps(
                {
                    "independent_c": writer.scope.run,
                    "job": writer.job,
                    "charged_subject_preflight_requests": same_subject_reads,
                    "disjoint_preflight_requests": disjoint_reads,
                    "disjoint_preparation_ordinal": 3,
                    "opener_count": self.effects,
                    "output_mirror_uploaded": False,
                },
                sort_keys=True,
            )
        )

    def test_stale_receipt_cannot_dispatch(self) -> None:
        receipt = self.rows[f"actions/runs/{stock_ordinary.PUBLISHER}/artifacts?per_page=100"]
        receipt["artifacts"][0]["expired"] = True
        result, _ = self.visit()
        self.assert_scan_and_observation(result)
        self.assertNotIn(TESTED, result["reruns"])
        self.assertNotIn("proof", self.phases)
        self.assertEqual((self.dispatches, self.effects), (0, 0))

    def test_repeated_sender_cannot_dispatch(self) -> None:
        self.wire.runs[CURRENT]["run_attempt"] = 2
        result, _ = self.visit()
        self.assertEqual(result["run_attempt"], 2)
        self.assertNotIn(TESTED, result["reruns"])
        self.assertNotIn("proof", self.phases)
        self.assertEqual((self.dispatches, self.effects), (0, 0))

    def test_closed_older_sender_cannot_dispatch(self) -> None:
        result, _ = self.visit(run_id=220)
        self.assertEqual(result["run_id"], 220)
        self.assertNotIn(TESTED, result["reruns"])
        self.assertNotIn("proof", self.phases)
        self.assertEqual((self.dispatches, self.effects), (0, 0))

    def test_overlapping_queue_history_cannot_enter_preflight(self) -> None:
        q = {**self.rows[stock_ordinary.O_RUN], "id": 71, "event": "merge_group"}
        self.case.run_list(self.case.queue_list, q)
        observed = core.OperatorObservations()
        result, _ = self.visit(diagnostics=observed)
        text = core.service_operator_summary(result, observed)
        self.assertIn("native subject or history proof was refused", text)
        self.assertNotIn("a selectable queue workflow exists", text)
        self.assertIn(
            "a selectable queue workflow exists", "\n".join(result["infrastructure_errors"])
        )
        self.assertNotIn(TESTED, result["reruns"])
        self.assertNotIn("preflight", self.phases)
        self.assertEqual((self.dispatches, self.effects), (0, 0))

    def test_prior_authenticated_spend_prevents_duplicate_before_preflight(self) -> None:
        run = self.wire.runs[PRIOR]
        state = core.decode_artifact(self.wire.archives[PRIOR + 10000])
        state["reruns"][TESTED] = ORIGINAL
        subject_key = recovery.ordinary_subject(self.case.pr, SOURCE)
        state.setdefault("ordinary_subjects", {})[subject_key] = ORIGINAL
        self.wire.add(run, state)
        stock_ordinary.admission.complete_enrolled_publisher(self.wire, PRIOR)
        result, _ = self.visit()
        self.assertEqual(result["reruns"][TESTED], ORIGINAL)
        self.assertIn("an inherited denial", "\n".join(result["infrastructure_errors"]))
        self.assertNotIn("preflight", self.phases)
        self.assertEqual((self.dispatches, self.effects), (0, 0))
