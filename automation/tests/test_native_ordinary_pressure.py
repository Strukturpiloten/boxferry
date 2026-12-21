"""Registered ordinary C under a full hosted-shaped discovery and receipt workload."""

from __future__ import annotations

import base64
import hashlib
import json
import time
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
from email.message import Message
from io import BytesIO
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request

import test_native_ordinary_scheduler as scheduled
from native_retry_fixtures import history_anchor

from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_cutover, retry_prepare
from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_native_service as engine
from boxferry_ci import retry_prefix as prefix

HOP_SECONDS = 0.15
RECENT_GROUPS = 20
WRITER_ROWS = 526
PRIOR = 50800000530
CONTINUING = 50800000531
CURRENT = 50800000535
CURRENT_CALLBACK = 50800000537
RECENT_GAP = 50800000532
LANDING = "4" * 40
FIRST_ADDITIONAL = 50800000000
OBSERVATION_ROOT = "automation/data/retry-native-observations.json"


class OrdinaryPressureTests(unittest.TestCase):
    def prepare_pressure(self, *, extra_slot: bool = False) -> None:
        self.lane = scheduled.NativeOrdinarySchedulerTests()
        self.addCleanup(self.lane.doCleanups)
        self.lane.setUp()
        if extra_slot:
            self.lane.allow_third_slot_before_issuance()
        self.lane.install_earlier_topic()
        self.elapsed = 0.0
        self.sleeps: list[float] = []
        self.polls: list[tuple[float, str]] = []
        self.step_redirects: dict[str, bytes] = {}
        self.latency = HOP_SECONDS
        self.dispatch_time: float | None = None
        self.completion_delay = 40.0
        self.pending_intent: bytes | None = None
        self.rebind_successor()
        self.install_writer_window()
        self.install_queue_page()
        self.install_open_prs()
        self.install_timed_transport()

    def rebind_successor(self) -> None:
        lane = self.lane
        old_prior = lane.wire.runs.pop(scheduled.PRIOR)
        state = core.decode_artifact(lane.wire.archives[scheduled.PRIOR + 10000])
        held = json.loads(history_anchor())
        for field in ("reruns", "ordinary_subjects", "recoveries"):
            state.setdefault(field, {}).update(held[field])
        state["dependency_state"]["first_seen"] = deepcopy(held["dependency_state"]["first_seen"])
        closed = lane.rows["pulls/16"]
        closed["merge_commit_sha"] = LANDING
        old_group = next(
            page["workflow_runs"][0]
            for path, page in lane.rows.items()
            if path.startswith("actions/runs?branch=gh-readonly-queue%2Fmain%2Fpr-16-")
        )
        old_group["head_sha"] = LANDING
        landed = core.utc(closed["merged_at"])
        adopted = scheduled.fixture.OPENED - timedelta(days=1)
        now = adopted - timedelta(hours=1)
        live_commit = lane.rows[f"git/commits/{scheduled.BASE}"]
        lane.rows[f"git/commits/{LANDING}"] = {
            **deepcopy(live_commit),
            "sha": LANDING,
            "tree": {"sha": LANDING},
            "committer": {"date": policy._utc_key(landed)},
        }
        lane.rows[f"git/trees/{LANDING}?recursive=1"] = {
            **deepcopy(lane.rows[f"git/trees/{scheduled.BASE}?recursive=1"]),
            "sha": LANDING,
        }
        live_commit.update(parents=[{"sha": LANDING}], committer={"date": policy._utc_key(adopted)})
        lane.rows[f"compare/{LANDING}...{scheduled.BASE}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": LANDING},
        }
        lane.rows[f"compare/{LANDING}...main"] = {"status": "ahead"}
        old_prior.update(
            id=PRIOR,
            check_suite_id=PRIOR + 500,
            head_sha=LANDING,
            created_at=policy._utc_key(now),
            run_started_at=policy._utc_key(now),
            updated_at=policy._utc_key(now + timedelta(seconds=1)),
        )
        state.update(
            run_id=PRIOR,
            observed_at=old_prior["updated_at"],
            run_created_at=old_prior["created_at"],
        )
        state["recovery_frontier"].update(service_created_at=old_prior["created_at"])
        state["recovery_frontier"]["observation_metadata_coverage"]["through"] = old_prior[
            "created_at"
        ]
        lane.canonical_listener(old_prior, 1221)
        lane.wire.add(lane.wire.runs[PRIOR], state)
        scheduled.stock_ordinary.admission.complete_enrolled_publisher(lane.wire, PRIOR)
        old_current = lane.wire.runs.pop(scheduled.CURRENT)
        old_current.update(id=CURRENT, check_suite_id=CURRENT + 500)
        job_id = scheduled.stock_ordinary.C_JOB
        lane.canonical_listener(old_current, job_id)
        (job,) = lane.rows[f"actions/runs/{CURRENT}/attempts/1/jobs?per_page=100"]["jobs"]
        lane.rows[f"actions/jobs/{job_id}"] = deepcopy(job)
        lane.rows[f"check-runs/{job_id}"].update(
            details_url=job["html_url"], check_suite={"id": old_current["check_suite_id"]}
        )
        row = lane.provider.actor(
            RECENT_GAP,
            old_prior["run_number"] + 1,
            scheduled.NOW - timedelta(seconds=2),
            scheduled.BASE,
        )
        row.update(event="workflow_run", status="completed", conclusion="cancelled")
        lane.canonical_listener(row, 1252)
        continuing_at = scheduled.NOW - timedelta(seconds=4)
        continuation = lane.provider.actor(
            CONTINUING, old_prior["run_number"] + 1, continuing_at, scheduled.BASE
        )
        continuation.update(event="workflow_run", status="completed", conclusion="success")
        lane.canonical_listener(continuation, 1251)
        self.continuation_state = deepcopy(state)
        self.continuation_state.update(
            run_id=CONTINUING,
            observed_at=policy._utc_key(continuing_at + timedelta(seconds=1)),
            run_created_at=policy._utc_key(continuing_at),
        )
        frontier = self.continuation_state["recovery_frontier"]
        frontier["service_created_at"] = policy._utc_key(continuing_at)
        frontier["observation_metadata_coverage"]["through"] = frontier["service_created_at"]
        lane.wire.runs[CONTINUING]["updated_at"] = self.continuation_state["observed_at"]
        self.publish_current_observations()

    def publish_current_observations(self) -> None:
        lane = self.lane
        self.publish_snapshot(CONTINUING, self.continuation_state)
        for identifier in (scheduled.stock_ordinary.PUBLISHER, 219):
            state = core.decode_artifact(lane.wire.archives[identifier + 10000])
            for field in ("reruns", "ordinary_subjects", "recoveries"):
                state.setdefault(field, {}).update(self.continuation_state[field])
            state["dependency_state"]["first_seen"].update(
                self.continuation_state["dependency_state"]["first_seen"]
            )
            if identifier == 219:
                # This related terminal callback carries the earlier queue receipt.
                state["reports"] = deepcopy(self.continuation_state["reports"])
            row = lane.wire.runs[identifier]
            frontier = deepcopy(self.continuation_state["recovery_frontier"])
            frontier["service_created_at"] = policy._utc_key(core.utc(row["created_at"]))
            frontier["observation_metadata_coverage"]["through"] = frontier["service_created_at"]
            state["recovery_frontier"] = frontier
            self.publish_snapshot(identifier, state)

    def publish_snapshot(self, identifier: int, state: dict) -> None:
        lane = self.lane
        lane.wire.add(lane.wire.runs[identifier], state)
        scheduled.stock_ordinary.admission.complete_enrolled_publisher(lane.wire, identifier)

    def install_observation_root(self) -> None:
        lane = self.lane
        active = (scheduled.fixture.ACTIVATION, LANDING, scheduled.BASE)
        introduction = active[0]
        intro = lane.rows[f"git/commits/{introduction}"]
        rehearsal = intro["parents"][0]["sha"]
        rehearsal_row = next(row for row in lane.wire.runs.values() if row["head_sha"] == rehearsal)
        number = rehearsal_row["run_number"] + 1
        instant = core.utc(rehearsal_row["updated_at"]) + timedelta(seconds=1)
        run_id = policy._PREACTIVATION_CHECKPOINT_RUN + 100
        for row in lane.wire.runs.values():
            if row["run_number"] >= number:
                row["run_number"] += 1
                lane.rows[f"actions/runs/{row['id']}/attempts/1"]["run_number"] = row["run_number"]
        row = lane.provider.actor(run_id, number, instant, rehearsal)
        row.update(event="workflow_run", status="completed", conclusion="success")
        row["updated_at"] = policy._utc_key(instant + timedelta(seconds=2))
        lane.canonical_listener(row, 1253)
        snapshot = json.loads(history_anchor())
        snapshot.update(
            run_id=run_id,
            implementation_revision=scheduled.READER,
            reports={},
            observed_at=policy._utc_key(instant + timedelta(seconds=1)),
        )
        snapshot["recovery_frontier"]["service_created_at"] = row["created_at"]
        self.publish_snapshot(run_id, snapshot)

        files = {
            row["path"]: row["sha"]
            for row in lane.rows[f"git/trees/{scheduled.BASE}?recursive=1"]["tree"]
        }
        state_zip = lane.wire.archives[run_id + 10000]
        root = json.dumps(
            {
                "schema": "boxferry.native-observations.v1",
                "reader": scheduled.READER,
                "approval": files[engine._APPROVAL_PATH],
                "epoch": files[retry_prepare.EPOCH_PATH],
                "workflow": files[core.WORKFLOW_PATH],
                "custody": hashlib.sha256(b"offline authenticated checkpoint custody").hexdigest(),
                "anchor": base64.b64encode(history_anchor()).decode(),
                "checkpoint": {
                    "run": run_id,
                    "ordinal": number,
                    "caller": rehearsal,
                    "reader": scheduled.READER,
                    "archive": hashlib.sha256(state_zip).hexdigest(),
                },
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        blob = core._git_blob_id(root)
        for head in (*active, scheduled.SOURCE, scheduled.TESTED):
            commit = lane.rows.get(f"git/commits/{head}", {})
            for oid in {head, commit.get("tree", {}).get("sha")} - {None}:
                tree = lane.rows.get(f"git/trees/{oid}?recursive=1")
                if tree is not None and not any(
                    row["path"] == OBSERVATION_ROOT for row in tree["tree"]
                ):
                    tree["tree"].append(
                        {"path": OBSERVATION_ROOT, "mode": "100644", "type": "blob", "sha": blob}
                    )
            lane.rows[f"contents/{OBSERVATION_ROOT}?ref={head}"] = {
                "type": "file",
                "encoding": "base64",
                "content": base64.b64encode(root).decode(),
                "size": len(root),
                "sha": blob,
            }
        merged_at = policy._utc_key(instant + timedelta(seconds=3))
        lane.rows[f"git/commits/{rehearsal}"]["committer"] = {"date": rehearsal_row["created_at"]}
        intro["committer"] = {"date": merged_at}
        association = {
            "number": 803,
            "state": "closed",
            "merge_commit_sha": introduction,
            "merged_at": merged_at,
            "base": {"ref": "main", "repo": {"id": policy.REPO_ID, "full_name": policy.REPO}},
        }
        lane.rows[f"commits/{introduction}/pulls?per_page=100"] = [association]
        lane.rows["pulls/803"] = {**association, "merged": True}
        self.continuation_state[core.NATIVE_OBSERVATION_ROOT] = hashlib.sha256(root).hexdigest()
        self.publish_snapshot(CONTINUING, self.continuation_state)
        self.publish_writer_pages()

    def install_writer_window(self) -> None:
        lane = self.lane
        current = lane.wire.runs[CURRENT]
        state = core.decode_artifact(lane.wire.archives[PRIOR + 10000])
        anchor = json.loads(history_anchor())["recovery_frontier"]
        self.assertEqual(len(anchor["observation_gaps"]), 58)
        self.assertEqual(len(anchor["pending"]), 7)
        # Thirty exact successes, including the newest queue checkpoint. All
        # thirty retain the anchor's unresolved frontier and the earlier debit.
        first = scheduled.fixture.STARTS + timedelta(seconds=1)
        latest_success = core.utc(lane.wire.runs[PRIOR]["created_at"])
        adoption = core.utc(lane.rows[f"git/commits/{scheduled.BASE}"]["committer"]["date"])
        last = core.utc(current["created_at"]) - timedelta(minutes=3)
        step = (latest_success - first) / (WRITER_ROWS - 12)
        self.additional = []
        for index in range(WRITER_ROWS):
            instant = first + step * (index + 1)
            if WRITER_ROWS - 41 <= index < WRITER_ROWS - 29:
                instant = adoption + (last - adoption) * (index - WRITER_ROWS + 42) / 13
            elif index >= WRITER_ROWS - 29:
                instant = latest_success - timedelta(minutes=(WRITER_ROWS - index) * 5)
            caller = (
                scheduled.fixture.ACTIVATION
                if instant < core.utc(lane.rows["pulls/16"]["merged_at"])
                else scheduled.BASE
            )
            if caller == scheduled.BASE and instant < adoption:
                caller = LANDING
            number = FIRST_ADDITIONAL + index
            row = lane.provider.actor(number, 1, instant, caller)
            row.update(
                event="workflow_run",
                status="completed",
                conclusion="skipped",
                created_at=policy._utc_key(instant),
                run_started_at=policy._utc_key(instant),
                updated_at=policy._utc_key(instant + timedelta(seconds=1)),
            )
            self.additional.append(number)
            lane.wire.add(row)
        added = set(self.additional)
        writers = sorted(
            lane.wire.runs.values(),
            key=lambda row: (core.utc(row["created_at"]), row["run_number"]),
        )
        for offset, row in enumerate(writers):
            run = row["id"]
            row["run_number"] = scheduled.fixture.FIRST_ORDINAL + offset
            # Stock metadata counts failed/skip rows too. Each listed row has an
            # independent latest and exact attempt provider view.
            if run in added:
                if run in self.additional[-29:]:
                    row["conclusion"] = "success"
                    snapshot = deepcopy(state)
                    snapshot.update(run_id=run, observed_at=row["updated_at"], reports={})
                    snapshot["recovery_frontier"]["service_created_at"] = row["created_at"]
                    snapshot["recovery_frontier"]["observation_metadata_coverage"]["through"] = row[
                        "created_at"
                    ]
                    lane.wire.add(row, snapshot)
                    scheduled.stock_ordinary.admission.complete_enrolled_publisher(lane.wire, run)
                else:
                    lane.rows[f"actions/runs/{run}/attempts/1"] = deepcopy(row)
            else:
                lane.rows[f"actions/runs/{run}/attempts/1"]["run_number"] = row["run_number"]
        self.publish_writer_pages()
        window = lane.wire.get(retry_cutover.WORKFLOW_RUNS)["workflow_runs"]
        self.assertEqual(len(window), 30)
        self.success_ids = {row["id"] for row in window}

    def publish_writer_pages(self) -> None:
        lane = self.lane
        rows = sorted(lane.wire.runs.values(), key=lambda row: row["run_number"], reverse=True)
        for first in range(0, len(rows), policy.WRITER_PAGE):
            page = first // policy.WRITER_PAGE + 1
            lane.rows[f"{lane.case.writers.removesuffix('page=1')}page={page}"] = {
                "total_count": len(rows),
                "workflow_runs": [
                    {
                        **row,
                        "created_at": policy._utc_key(core.utc(row["created_at"])),
                        "updated_at": policy._utc_key(core.utc(row["updated_at"])),
                    }
                    for row in rows[first : first + policy.WRITER_PAGE]
                ],
            }

    def install_queue_page(self) -> None:
        lane = self.lane
        route = "actions/workflows/ci.yml/runs?event=merge_group&per_page=20"
        (example,) = lane.rows[route]["workflow_runs"]
        lane.rows[route] = {
            "total_count": RECENT_GROUPS,
            "workflow_runs": [
                {
                    **example,
                    "id": 66_000 + i,
                    "head_sha": f"{66000 + i:040x}",
                    "head_branch": f"gh-readonly-queue/main/pr-{100 + i}-{scheduled.BASE}",
                }
                for i in range(RECENT_GROUPS)
            ],
        }
        self.assertEqual(lane.wire.queue_nodes, [])

    def install_open_prs(self) -> None:
        lane = self.lane
        self.open_edges = []
        pull = lane.rows[f"pulls/{lane.case.pr}"]
        numbers = (14, 15, *range(lane.case.pr, lane.case.pr + 9))
        for number in numbers:
            head = scheduled.SOURCE if number == lane.case.pr else f"{number:040x}"
            if number != lane.case.pr:
                lane.rows[f"pulls/{number}"] = {
                    **deepcopy(pull),
                    "id": 71_000 + number,
                    "number": number,
                    "head": {**pull["head"], "sha": head, "ref": f"work/topic-{number}"},
                    "mergeable": False,
                    "merge_commit_sha": None,
                }
            self.open_edges.append(
                {
                    "cursor": base64.b64encode(f"pull-{number}".encode()).decode(),
                    "node": {
                        "number": number,
                        "state": "OPEN",
                        "headRefOid": head,
                        "headRefName": lane.rows[f"pulls/{number}"]["head"]["ref"],
                        "repository": {"nameWithOwner": policy.REPO},
                    },
                }
            )

    def advance(self, seconds: float) -> None:
        self.elapsed += seconds
        self.lane.case.now = scheduled.NOW + timedelta(seconds=self.elapsed)

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.advance(seconds)

    def dispatch_preparation(self, request: Request) -> BytesIO:
        lane = self.lane
        self.assertEqual(
            request.selector,
            f"/repos/{policy.REPO}/actions/workflows/dependency-retry-prepare.yml/dispatches",
        )
        self.assertEqual(lane.dispatches, 0)
        lane.dispatches += 1
        self.dispatch_time = self.elapsed
        assert isinstance(request.data, bytes)
        self.pending_intent = json.loads(request.data)["inputs"]["proposal"].encode()
        lane.wire_extra.now = lane.case.now
        lane.register_preparation(scheduled.P_SECOND, 2)
        callback = lane.provider.actor(
            CURRENT_CALLBACK,
            lane.wire.runs[CURRENT]["run_number"] + 2,
            lane.case.now + timedelta(seconds=1),
            scheduled.BASE,
        )
        between = lane.provider.actor(
            CURRENT_CALLBACK - 1,
            callback["run_number"] - 1,
            lane.case.now,
            scheduled.BASE,
        )
        for row, job, status, conclusion in (
            (between, 61550, "completed", "skipped"),
            (callback, 1223, "queued", None),
        ):
            row.update(event="workflow_run", status=status, conclusion=conclusion)
            for field in ("created_at", "updated_at", "run_started_at"):
                row[field] = policy._utc_key(core.utc(row[field]))
            lane.wire.add(row)
            lane.canonical_listener(row, job)
        self.publish_writer_pages()
        return scheduled.Accepted(
            json.dumps(
                {
                    "workflow_run_id": scheduled.P_SECOND,
                    "run_url": f"{scheduled.REST}/actions/runs/{scheduled.P_SECOND}",
                    "html_url": f"{scheduled.WEB}/actions/runs/{scheduled.P_SECOND}",
                }
            ).encode()
        )

    def complete_preparation(self) -> None:
        assert self.pending_intent is not None
        lane = self.lane
        lane.wire_extra.now = lane.case.now.replace(microsecond=0)
        lane.wire_extra.runs[scheduled.P_SECOND]["updated_at"] = policy._utc_key(
            lane.wire_extra.now
        )
        lane.publish_preparation(scheduled.P_SECOND, self.pending_intent)
        self.pending_intent = None

    def install_timed_transport(self) -> None:
        lane = self.lane
        launch = lane.wire.open
        self.enterContext(patch.object(time, "monotonic", side_effect=lambda: self.elapsed))
        self.enterContext(patch.object(time, "sleep", side_effect=self.sleep))
        self.enterContext(patch.object(scheduled, "monotonic", side_effect=lambda: self.elapsed))

        def open_request(request: Request, timeout: float) -> object:
            self.advance(self.latency)
            if (
                not lane.on_preparer
                and self.pending_intent is not None
                and request.selector.endswith(f"/actions/runs/{scheduled.P_SECOND}")
                and request.get_method() == "GET"
            ):
                assert self.dispatch_time is not None
                since = self.elapsed - self.dispatch_time
                if since >= self.completion_delay:
                    self.complete_preparation()
                row = lane.rows[f"actions/runs/{scheduled.P_SECOND}"]
                self.polls.append((since, row["status"]))
            if request.selector == "/graphql" and isinstance(request.data, bytes):
                payload = json.loads(request.data)
                if payload["query"] == core._SCHEDULED_OPEN_PR_QUERY:
                    lane.trace.append((request.get_method(), request.selector))
                    lane.graphql.append((len(lane.trace), payload["query"]))
                    self.assertIsNone(payload["variables"]["after"])
                    return BytesIO(
                        json.dumps(
                            {
                                "data": {
                                    "repository": {
                                        "nameWithOwner": policy.REPO,
                                        "pullRequests": {
                                            "totalCount": len(self.open_edges),
                                            "edges": self.open_edges,
                                            "pageInfo": {
                                                "hasNextPage": False,
                                                "endCursor": self.open_edges[-1]["cursor"],
                                            },
                                        },
                                    }
                                }
                            }
                        ).encode()
                    )
            selector = request.selector
            if selector in self.step_redirects:
                self.assertIsNone(request.get_header("Authorization"))
                lane.trace.append((request.get_method(), selector))
                return BytesIO(self.step_redirects[selector])
            response = launch(request, timeout)
            if "/steps/" in selector and selector.endswith("/logs"):
                assert isinstance(response, BytesIO)
                path = f"/signed-step/{len(self.step_redirects)}"
                self.step_redirects[path] = response.read()
                response.close()
                headers = Message()
                headers["Location"] = f"https://boxferry-test.invalid{path}"
                raise HTTPError(request.full_url, 302, "offline signed step", headers, None)
            return response

        self.enterContext(patch.object(lane.wire, "open", side_effect=open_request))
        self.enterContext(patch.object(lane, "dispatch", side_effect=self.dispatch_preparation))

    def snapshots_read(self) -> set[int]:
        return {
            int(path.rsplit("/", 1)[-1]) - 10000
            for method, path in self.lane.trace
            if method == "GET"
            and path.startswith("/archive/")
            and path.rsplit("/", 1)[-1].isdecimal()
            and int(path.rsplit("/", 1)[-1]) >= 10000
        }

    def assert_late_charge_blocks_a_later_consumer(self) -> None:
        lane = self.lane
        record = lane.archive_charges[-1]
        old, proposal, _nonce = prefix._intent(record["intent"])
        next_run, next_job = CURRENT_CALLBACK + 1, 1224
        previous = lane.wire.runs[CURRENT]
        previous.update(status="completed", conclusion="cancelled")
        lane.canonical_listener(previous, scheduled.stock_ordinary.C_JOB)
        instant = lane.case.now + timedelta(minutes=2)
        row = lane.provider.actor(next_run, previous["run_number"] + 3, instant, scheduled.BASE)
        lane.wire.add(row)
        lane.canonical_listener(row, next_job)
        self.advance(120.0)
        api = core.GitHub(policy.REPO, "offline-post-timeout-consumer")
        with api.scheduled_work():
            writer = prefix.bind_consumer(
                api, lane.case.epoch, replace(old.scope, run=next_run), deadline=api.deadline
            )
            self.assertEqual(writer.job, next_job)
            before = api.requests
            with self.assertRaisesRegex(
                ledger.Refused, "preparation prefix already charged or used"
            ):
                prefix.preflight(api, lane.case.epoch, writer, proposal, deadline=api.deadline)
            preflight_paid = api.requests - before
            self.assertEqual(preflight_paid, prefix.preflight_requests(lane.case.epoch))
        print(
            json.dumps(
                {
                    "late_charge": record["slot"][0],
                    "later_consumer": next_run,
                    "later_prefix_reads": preflight_paid,
                }
            )
        )

    def log_visit(self, result: dict, paid: int) -> None:
        print(
            json.dumps(
                {
                    "paid": paid,
                    "seconds": self.elapsed,
                    "quotes": self.lane.quotes,
                    "phases": self.lane.phases,
                    "errors": result["infrastructure_errors"],
                    "polls": self.polls,
                    "sleeps": self.sleeps,
                    "snapshots": sorted(self.snapshots_read()),
                },
                sort_keys=True,
            )
        )

    def test_stock_success_window_spends_the_budget_before_preparation(self) -> None:
        self.prepare_pressure()
        lane = self.lane
        result, paid = lane.visit(run_id=CURRENT)
        self.log_visit(result, paid)
        self.assertEqual((lane.dispatches, lane.effects, len(lane.archive_charges)), (0, 0, 1))
        self.assertEqual(self.snapshots_read() & self.success_ids, self.success_ids)
        self.assertIn(PRIOR, self.snapshots_read())
        self.assertIn(core._QUEUE_ENTRIES_QUERY, [query for _, query in lane.graphql])
        self.assertEqual(result["reruns"][scheduled.OLD_TESTED], scheduled.OLD_RUN)

    def test_bounded_second_opening_waits_for_a_later_poll(self) -> None:
        self.prepare_pressure()
        self.install_observation_root()
        lane = self.lane
        result, paid = lane.visit(run_id=CURRENT)
        self.log_visit(result, paid)
        self.assertEqual((lane.dispatches, lane.effects), (1, 1))
        self.assertLessEqual(paid, 468)
        self.assertEqual(len(lane.trace), paid)
        self.assertEqual(len(lane.phases["proof"]), 2)
        for start, end in lane.phases["proof"]:
            paths = [path for _, path in lane.trace[start:end]]
            self.assertEqual(sum("/signed-step/" in path for path in paths), 3)
            for page in range(1, 7):
                self.assertTrue(
                    any(
                        path.endswith(lane.case.writers.removesuffix("1") + str(page))
                        for path in paths
                    )
                )
        for number in (14, 15):
            self.assertTrue(any(path.endswith(f"/pulls/{number}") for _, path in lane.trace))
        self.assertEqual(
            [status for _, status in self.polls], ["in_progress", "in_progress", "completed"]
        )
        self.assertEqual(result["reruns"][scheduled.OLD_TESTED], scheduled.OLD_RUN)
        self.assertEqual(result["reruns"][scheduled.TESTED], scheduled.ORIGINAL)
        self.assertIn(RECENT_GAP, result["recovery_frontier"]["observation_gaps"])
        self.assertEqual(self.snapshots_read() & set(self.additional[-29:]), set())
        self.assertIn(CONTINUING, self.snapshots_read())
        proved_original = lane.rows[
            f"actions/runs/{scheduled.ORIGINAL}/attempts/1/jobs?per_page=100"
        ]
        self.assertEqual(proved_original["total_count"], 32)
        pass_receipt = scheduled.stock_ordinary.PUBLISHER + 10_000
        hold_receipt = scheduled.ORIGINAL + 2_000_000
        for artifact in (pass_receipt, hold_receipt):
            signed = ("GET", f"/archive/{artifact}")
            self.assertTrue(
                all(signed in lane.trace[start:end] for start, end in lane.phases["proof"])
            )
        self.assertEqual([charge["slot"][1] for charge in lane.archive_charges], [1, 2])

    def test_late_preparation_can_charge_but_later_consumer_cannot_open(self) -> None:
        self.prepare_pressure(extra_slot=True)
        self.install_observation_root()
        self.completion_delay = 82
        lane = self.lane
        result, paid = lane.visit(run_id=CURRENT)
        self.log_visit(result, paid)
        self.assertEqual((lane.dispatches, lane.effects), (1, 0))
        self.assertEqual(len(self.polls), 4)
        self.assertTrue(all(status == "in_progress" for _, status in self.polls))
        self.assertTrue(
            any(
                "did not complete inside its paid window" in error
                for error in result["infrastructure_errors"]
            )
        )
        self.assertEqual(len(lane.archive_charges), 1)
        self.assertEqual(lane.case.epoch.last_ordinal, 3)
        self.assertNotIn(scheduled.TESTED, result["reruns"])
        assert self.dispatch_time is not None
        self.advance(max(0, self.dispatch_time + self.completion_delay - self.elapsed))
        self.complete_preparation()
        self.assertEqual([charge["slot"][1] for charge in lane.archive_charges], [1, 2])
        self.assert_late_charge_blocks_a_later_consumer()
        self.assertEqual((lane.dispatches, lane.effects), (1, 0))

    def test_complete_quote_refuses_one_request_short(self) -> None:
        self.prepare_pressure()
        self.install_observation_root()
        lane = self.lane
        result, paid = lane.visit(run_id=CURRENT, request_limit=421 + core.RECEIPT_SERVICE_REQUESTS)
        self.log_visit(result, paid)
        (quote,) = lane.quotes
        self.assertEqual((quote["paid"], quote["reserve"], quote["ceiling"]), (220, 202, 421))
        self.assertEqual((lane.dispatches, lane.effects, len(lane.archive_charges)), (0, 0, 1))
        self.assertFalse(self.polls)

    def test_physical_latency_exhausts_dispatch_clock_with_requests_available(self) -> None:
        self.prepare_pressure()
        self.install_observation_root()
        self.latency = 0.8
        lane = self.lane
        result, paid = lane.visit(run_id=CURRENT)
        self.log_visit(result, paid)
        self.assertLess(paid, 468)
        self.assertGreater(self.elapsed, 165)
        self.assertTrue(
            any(
                "request/time budget exhausted" in error
                for error in result["infrastructure_errors"]
            )
        )
        self.assertEqual((lane.dispatches, lane.effects, len(lane.archive_charges)), (0, 0, 1))
        self.assertFalse(self.polls)

    def test_incomplete_continuation_does_not_expose_a_charge(self) -> None:
        self.prepare_pressure()
        self.install_observation_root()
        lane = self.lane
        lane.wire.extra_total = 100
        result, paid = lane.visit(run_id=CURRENT)
        self.log_visit(result, paid)
        self.assertTrue(
            any(
                "Native observation restore deferred" in error
                for error in result["infrastructure_errors"]
            )
        )
        self.assertEqual((lane.dispatches, lane.effects, len(lane.archive_charges)), (0, 0, 1))
        self.assertFalse(self.polls)
