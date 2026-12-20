"""Provider-shaped topic reuse checks through the stock request meter."""

from __future__ import annotations

import io
import json
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any
from unittest.mock import patch
from urllib.parse import quote
from urllib.request import Request

import test_retry_native_policy as stock

from boxferry_ci import eligibility as core
from boxferry_ci import retry_native_lineage as lineage
from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_subject as subject
from boxferry_ci.recovery import ordinary_subject

OLD, DB, ORIGINAL, GROUP = 804, 499, 401, 402
OLD_HEAD, OLD_BASE, OLD_TESTED, LANDING = (letter * 40 for letter in "6789")
OLD_OPEN = stock.OPENED - timedelta(seconds=90)
OLD_MERGED = stock.OPENED - timedelta(seconds=15)
REST = f"https://api.github.com/repos/{policy.REPO}"


class TopicLineageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sample = stock.NativePolicyTests()
        self.sample.setUp()
        self.addCleanup(self.sample.doCleanups)
        self.s = self.sample.stock
        self.opening = self.sample.opening
        active, _, _ = self.sample.fixture()
        self.active = active
        self.controls = active.topic_controls
        self.responses = self.sample.r
        self.previous = stock.topic_row(OLD, DB, "PR_Older", OLD_HEAD, OLD_BASE, OLD_OPEN)
        self.previous.update(
            state="closed",
            closed_at=policy._utc_key(OLD_MERGED),
            merged_at=policy._utc_key(OLD_MERGED),
            merge_commit_sha=LANDING,
        )
        self.old_timeline = deepcopy(self.responses["/graphql"])
        old = self.old_timeline["data"]["repository"]["pullRequest"]
        self.old_pr = old
        old.update(
            state="MERGED",
            number=OLD,
            id=self.previous["node_id"],
            createdAt=self.previous["created_at"],
            headRefOid=OLD_HEAD,
            baseRefOid=OLD_BASE,
        )
        old["commits"]["nodes"][0]["commit"].update(
            oid=OLD_HEAD, parents={"totalCount": 1, "nodes": [{"oid": OLD_BASE}]}
        )
        self.closed = [{"__typename": "PullRequestCommit", "commit": {"oid": OLD_HEAD}}]
        self.closed.extend(
            {"__typename": kind}
            for kind in (
                "AddedToMergeQueueEvent",
                "MergedEvent",
                "RemovedFromMergeQueueEvent",
            )
        )
        self.old_pr["timelineItems"].update(nodes=self.closed, totalCount=len(self.closed))
        self.responses[f"pulls/{OLD}"] = deepcopy(self.previous)
        self.checkpoint: dict[str, Any] = {
            "run_id": 290,
            "run_attempt": 1,
            "repository": policy.REPO,
            "implementation_revision": self.opening.reader,
            "observed_at": OLD_MERGED.replace(microsecond=123456).isoformat(),
            "ordinary_subjects": {ordinary_subject(OLD, OLD_HEAD): ORIGINAL},
            "reruns": {OLD_TESTED: ORIGINAL},
        }
        queue = f"gh-readonly-queue/main/pr-{OLD}-{OLD_BASE}"
        run_repo = {"id": policy.REPO_ID, "url": REST, "name": "boxferry"}
        self.original = self.run_row(
            ORIGINAL,
            "pull_request",
            policy.TOPIC,
            OLD_HEAD,
            1,
            "failure",
            OLD_OPEN,
        )
        self.original["pull_requests"] = [
            {
                "number": OLD,
                "id": DB,
                "head": {"ref": policy.TOPIC, "sha": OLD_HEAD, "repo": run_repo},
                "base": {"ref": "main", "sha": OLD_BASE, "repo": run_repo},
            }
        ]
        self.latest = deepcopy(self.original)
        self.latest.update(run_attempt=2, conclusion="success")
        self.responses[f"actions/runs/{ORIGINAL}/attempts/1"] = self.original
        self.old_head_route = f"actions/runs?head_sha={OLD_HEAD}&per_page={lineage.MAX_LIST}"
        self.tested_route = f"actions/runs?head_sha={OLD_TESTED}&per_page={lineage.MAX_LIST}"
        self.queue_route = (
            f"actions/runs?branch={quote(queue, safe='')}&per_page={lineage.MAX_LIST}"
        )
        self.sample.set_runs(self.old_head_route, self.latest)
        self.sample.set_runs(self.tested_route)
        self.sample.set_runs(
            self.queue_route,
            self.run_row(
                GROUP, "merge_group", queue, LANDING, 1, "success", OLD_OPEN + timedelta(seconds=20)
            ),
        )
        self.responses[f"git/commits/{OLD_TESTED}"] = {
            "sha": OLD_TESTED,
            "parents": [{"sha": OLD_BASE}, {"sha": OLD_HEAD}],
        }
        self.responses[f"git/commits/{LANDING}"] = {
            "sha": LANDING,
            "parents": [{"sha": OLD_BASE}],
            "verification": {"verified": True, "reason": "valid"},
        }

        self.api = core.GitHub(policy.REPO, "disconnected-fixture")
        self.wire: list[str] = []

        class Opener:
            def open(_self, request: Request, timeout: float) -> io.BytesIO:
                self.wire.append(request.full_url)
                if request.full_url == "https://api.github.com/graphql":
                    self.assertEqual(request.get_method(), "POST")
                    assert isinstance(request.data, bytes)
                    data = json.loads(request.data)
                    self.assertEqual(data["query"], core._NATIVE_TIMELINE_QUERY)
                    number = data["variables"]["number"]
                    self.assertIn(number, {OLD, self.opening.number})
                    value = self.old_timeline if number == OLD else self.responses["/graphql"]
                else:
                    self.assertEqual(request.get_method(), "GET")
                    self.assertTrue(request.full_url.startswith(f"{REST}/"))
                    value = self.responses[request.full_url.removeprefix(f"{REST}/")]
                return io.BytesIO(json.dumps(value).encode())

        self.enterContext(patch.object(core, "build_opener", return_value=Opener()))

    def run_row(
        self,
        number: int,
        kind: str,
        branch: str,
        head: str,
        attempt: int,
        result: str,
        opened: datetime,
    ) -> dict[str, Any]:
        repo = {"id": policy.REPO_ID, "full_name": policy.REPO}
        return {
            "id": number,
            "workflow_id": policy.CI,
            "check_suite_id": number + 500,
            "path": subject.CI_PATH,
            "event": kind,
            "head_branch": branch,
            "head_sha": head,
            "run_attempt": attempt,
            "status": "completed",
            "conclusion": result,
            "created_at": policy._utc_key(opened),
            "updated_at": policy._utc_key(opened + timedelta(seconds=1)),
            "repository": repo,
            "head_repository": repo,
            "pull_requests": [],
            "referenced_workflows": [
                {
                    "path": (
                        f"{policy.REPO}/.github/workflows/shared-dependency-wait.yml"
                        f"@{self.opening.reader}"
                    ),
                    "sha": self.opening.reader,
                }
            ],
        }

    def reuse(self) -> None:
        self.responses[stock.TOPIC_PATH] = [self.sample.topic, self.previous]

    def read(self, *, reuse: bool = True, live_base: str = stock.BASE) -> str:
        if reuse and len(self.responses[stock.TOPIC_PATH]) == 1:
            self.reuse()
        with self.api.scheduled_work():
            return lineage.read_topic_lineage(
                self.api,
                self.controls,
                self.s,
                self.opening,
                routing_since=self.active.opening.routing_since,
                live_base=live_base,
                checkpoint=self.checkpoint,
            )

    def test_paid_first_use_and_reuse_have_different_commitments_and_exact_cost(self) -> None:
        first = self.read(reuse=False)
        self.assertEqual(self.api.requests, 1)
        second = self.read()
        self.assertEqual(self.api.requests, 1 + lineage.MAX_REQUESTS)
        self.assertNotEqual(first, second)
        self.checkpoint["run_id"] += 1
        self.checkpoint["reruns"]["5" * 40] = 100
        self.assertEqual(self.read(), second)
        self.assertEqual(self.api.requests, 1 + 2 * lineage.MAX_REQUESTS)

    def test_same_proof_flows_through_the_shared_scheduled_history(self) -> None:
        self.reuse()
        with self.api.scheduled_work():
            _, first = policy.read_provider_history(
                self.api,
                self.active,
                self.s,
                self.opening,
                current_run_id=stock.WRITER,
                protected_bases=(stock.BASE,),
                original_attempt_digest=self.sample.witness.original_attempt,
                original_failures=frozenset({subject.WAITER, subject.GATE}),
                topic_checkpoint=self.checkpoint,
            )
        self.assertEqual(self.api.requests, policy.HISTORY_REQUESTS + lineage.MAX_REQUESTS + 3)
        retained_base = "5" * 40
        self.sample.set_target(retained_base)
        self.sample.current["head_sha"] = retained_base
        self.sample.pr["baseRefOid"] = retained_base
        self.sample.topic["base"]["sha"] = retained_base
        self.sample.r["/graphql"]["data"]["repository"]["ref"]["target"]["oid"] = retained_base
        self.old_timeline["data"]["repository"]["ref"]["target"]["oid"] = retained_base
        queue = quote(f"gh-readonly-queue/main/pr-{stock.PR}-{retained_base}", safe="")
        self.sample.set_runs(f"actions/runs?branch={queue}&per_page={policy.MAX_LIST}")
        with self.api.scheduled_work():
            _, retained = policy.read_provider_history(
                self.api,
                self.active,
                self.s,
                self.opening,
                current_run_id=stock.WRITER,
                protected_bases=(stock.BASE, retained_base),
                original_attempt_digest=self.sample.witness.original_attempt,
                original_failures=frozenset({subject.WAITER, subject.GATE}),
                topic_checkpoint=self.checkpoint,
            )
        self.assertNotEqual(retained, first)
        self.assertEqual(
            self.api.requests, 2 * (policy.HISTORY_REQUESTS + lineage.MAX_REQUESTS + 3) + 3
        )

    def test_missing_effect_custody_stops_before_provider_access(self) -> None:
        self.controls = None
        with self.assertRaisesRegex(lineage.Refused, "no independent pre-opening topic"):
            self.read(reuse=False)
        self.assertEqual(self.api.requests, 0)
        record = deepcopy(self.sample.record["topic_controls"])
        record["reviews"].pop("pending_effects")
        with self.assertRaisesRegex(lineage.Refused, "pending operations"):
            lineage.TopicControls.from_record(record, stock.CONFIG)

    def test_empty_listing_does_not_establish_a_first_opening(self) -> None:
        self.responses[stock.TOPIC_PATH] = []
        with self.assertRaisesRegex(lineage.Refused, "empty or beyond"):
            self.read(reuse=False)

    def test_approved_config_cannot_come_from_a_different_blob(self) -> None:
        with self.assertRaisesRegex(lineage.Refused, "configured Renovate source"):
            lineage.TopicControls.from_record(self.sample.record["topic_controls"], "e" * 40)

    def test_topic_overflow_and_duplicate_are_refused(self) -> None:
        self.reuse()
        self.responses[stock.TOPIC_PATH].append(self.previous)
        with self.assertRaisesRegex(lineage.Refused, "beyond its finite bound"):
            self.read()
        self.responses[stock.TOPIC_PATH][:] = [self.sample.topic, self.sample.topic]
        with self.assertRaisesRegex(lineage.Refused, "duplicate"):
            self.read()

    def test_old_pull_must_be_terminal_in_both_live_views(self) -> None:
        self.reuse()
        self.previous.update(state="open", closed_at=None, merged_at=None)
        with self.assertRaisesRegex(lineage.Refused, "stayed active"):
            self.read()
        self.previous.update(
            state="closed",
            closed_at=policy._utc_key(OLD_MERGED),
            merged_at=policy._utc_key(OLD_MERGED),
        )
        self.responses[f"pulls/{OLD}"]["closed_at"] = None
        with self.assertRaisesRegex(lineage.Refused, "noncanonical topic provider time"):
            self.read()

    def test_reopen_label_and_queue_without_ci_are_never_silent(self) -> None:
        for kind in (
            "ReopenedEvent",
            "LabeledEvent",
            "HeadRefForcePushedEvent",
            "AddedToMergeQueueEvent",
        ):
            with self.subTest(kind=kind):
                old = self.old_pr["timelineItems"]
                old.update(
                    nodes=[*self.closed, {"__typename": kind}], totalCount=len(self.closed) + 1
                )
                with self.assertRaises(lineage.Refused):
                    self.read()

    def test_only_a_terminal_ref_deletion_is_compatible_with_reuse(self) -> None:
        self.read()
        deletion = {"__typename": "HeadRefDeletedEvent"}
        timeline = self.old_pr["timelineItems"]
        timeline.update(nodes=[*self.closed, deletion], totalCount=len(self.closed) + 1)
        self.assertTrue(self.read())
        timeline["nodes"] = [deletion, *self.closed]
        with self.assertRaisesRegex(lineage.Refused, "deletion preceded terminal merge"):
            self.read()

    def test_same_source_and_tested_reuse_refuse(self) -> None:
        self.reuse()
        current = self.sample.topic
        old_head = current["head"]["sha"]
        current["head"]["sha"] = self.previous["head"]["sha"]
        with self.assertRaisesRegex(lineage.Refused, "duplicate"):
            self.read()
        current["head"]["sha"] = old_head
        self.s = replace(self.s, tested=OLD_TESTED)
        self.opening = replace(self.opening, tested=OLD_TESTED)
        with self.assertRaisesRegex(lineage.Refused, "already includes"):
            self.read()

    def test_prior_spend_and_exact_original_never_inferred_from_empty_provider(self) -> None:
        self.checkpoint["ordinary_subjects"] = {}
        with self.assertRaisesRegex(lineage.Refused, "charged original"):
            self.read()
        self.checkpoint["ordinary_subjects"][ordinary_subject(OLD, OLD_HEAD)] = ORIGINAL
        self.sample.set_runs(self.old_head_route)
        with self.assertRaisesRegex(lineage.Refused, "alternate source-wide CI"):
            self.read()

    def test_stock_checkpoint_clock_refuses_other_offsets_and_older_observations(self) -> None:
        for clock, error in (
            ("2026-12-20T11:00:00+01:00", "canonical UTC"),
            ("2026-12-20T11:00:00+99:00", "malformed stock timestamp"),
            ("2026-12-20T11:00:00", "malformed stock timestamp"),
            ((OLD_OPEN - timedelta(microseconds=1)).isoformat(), "spend ledger is incomplete"),
        ):
            with self.subTest(clock=clock), patch.dict(self.checkpoint, observed_at=clock):
                with self.assertRaisesRegex(lineage.Refused, error):
                    self.read()
        with patch.dict(self.previous, created_at=OLD_OPEN.isoformat()):
            self.responses[f"pulls/{OLD}"] = deepcopy(self.previous)
            with self.assertRaisesRegex(lineage.Refused, "noncanonical topic provider time"):
                self.read()

    def test_unjoined_or_unfinished_group_refuses(self) -> None:
        self.sample.set_runs(self.queue_route)
        with self.assertRaisesRegex(lineage.Refused, "unproved queue association"):
            self.read()

    def test_previous_queue_landing_may_be_the_new_protected_base(self) -> None:
        self.sample.topic["base"]["sha"] = LANDING
        self.old_timeline["data"]["repository"]["ref"]["target"]["oid"] = LANDING
        self.s = replace(self.s, base=LANDING)
        self.opening = replace(self.opening, base=LANDING)
        self.assertTrue(self.read(live_base=LANDING))
        self.assertEqual(self.api.requests, lineage.MAX_REQUESTS)

    def test_ref_denial_still_fences_real_same_topic_reuse(self) -> None:
        self.reuse()
        denial = subject.Restriction(
            stock.DIGEST,
            subject.RestrictionKind.DENIAL,
            frozenset({subject.Alias(subject.AliasKind.REF, f"refs/heads/{policy.TOPIC}")}),
        )
        with self.api.scheduled_work(), self.assertRaisesRegex(policy.Refused, "inherited denial"):
            policy.read_provider_history(
                self.api,
                replace(self.active, restrictions=(denial,)),
                self.s,
                self.opening,
                current_run_id=stock.WRITER,
                protected_bases=(stock.BASE,),
                original_failures=frozenset({subject.WAITER, subject.GATE}),
                topic_checkpoint=self.checkpoint,
            )
