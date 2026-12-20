"""Keep bracketed retained REST PR bases separate from the live protected target."""

from __future__ import annotations

import unittest
from copy import deepcopy
from typing import Any
from unittest.mock import patch

import test_native_retained_scheduler as scheduled
import test_native_retained_service as registered
import test_retry_native_policy as ordinary
import test_retry_native_retained_policy as retained

from boxferry_ci import eligibility as core
from boxferry_ci import recovery
from boxferry_ci import retry_subject as subject


def rest_base(row: dict[str, Any]) -> dict[str, Any]:
    base = row["base"]
    assert isinstance(base, dict)
    return base


def graphql_pr(timeline: dict[str, Any]) -> dict[str, Any]:
    pr = timeline["data"]["repository"]["pullRequest"]
    assert isinstance(pr, dict)
    return pr


class RetainedRestFrameTests(unittest.TestCase):
    def retained_context(self) -> retained.RetainedPolicyTest:
        case = retained.RetainedPolicyTest()
        self.addCleanup(case.doCleanups)
        case.setUp()
        return case

    def test_paid_retained_bracket_accepts_original_or_intermediate_rest_base(self) -> None:
        case = self.retained_context()
        live = case.acquire()
        live_reads = case.provider.reads.copy()
        for sha in (retained.P, retained.MID):
            rest_base(case.pull)["sha"] = sha  # Exact PR and all-state fixtures share this row.
            for gql_base in (retained.B, sha):
                with self.subTest(rest=sha, graphql=gql_base):
                    case.pr_timeline["baseRefOid"] = gql_base
                    before = case.api.requests
                    proof = case.acquire(priced=True)
                    self.assertEqual(case.api.requests - before, 31)
                    self.assertEqual(case.provider.reads[before:], live_reads)
                    self.assertEqual(proof.birth, live.birth)
                    self.assertEqual(proof.target, live.target)
                    self.assertEqual(proof.protected_bases, live.protected_bases)
                    self.assertNotEqual(proof.history, live.history)
                    live = proof

    def test_rest_views_cannot_disagree_even_inside_the_same_protected_chain(self) -> None:
        case = self.retained_context()
        listed = deepcopy(case.pull)
        rest_base(listed)["sha"] = retained.MID
        topic = next(path for path in case.provider.rows if path.startswith("pulls?state=all&"))
        case.provider.rows[topic] = [listed]
        rest_base(case.pull)["sha"] = retained.P
        with self.assertRaisesRegex(subject.Refused, "does not select the same exact new opening"):
            case.acquire()
        del rest_base(listed)["sha"]
        with self.assertRaisesRegex(subject.Refused, "foreign or invalid topic ref"):
            case.acquire()

    def test_single_pr_frame_must_be_present_and_inside_the_chain(self) -> None:
        case = self.retained_context()
        rest_base(case.pull)["sha"] = case.pr_timeline["baseRefOid"] = "9" * 40
        with self.assertRaisesRegex(recovery.RecoveryRefused, "base is outside protected history"):
            case.acquire()
        del rest_base(case.pull)["sha"]
        with self.assertRaisesRegex(core.EligibilityError, "revision"):
            case.acquire()

    def test_second_exact_pr_read_must_keep_the_first_frame(self) -> None:
        case = self.retained_context()
        next_pull = deepcopy(case.pull)
        rest_base(case.pull)["sha"] = retained.P
        exact = f"pulls/{retained.PR}"
        get = case.api.get
        count = 0

        def read(path: str) -> dict[str, Any]:
            nonlocal count
            row = get(path)
            if path == exact:
                count += 1
                if count == 2:
                    return next_pull
            return row

        with (
            patch.object(case.api, "get", side_effect=read),
            self.assertRaisesRegex(recovery.RecoveryRefused, "moved during proof"),
        ):
            case.acquire()
        self.assertEqual(count, 2)

    def test_retained_rest_frame_never_substitutes_for_the_live_graphql_checks(self) -> None:
        case = self.retained_context()
        rest_base(case.pull)["sha"] = retained.P
        timeline = case.provider.rows["graphql"]["data"]["repository"]
        timeline["ref"]["target"]["oid"] = retained.P
        with self.assertRaisesRegex(subject.Refused, "exact protected main"):
            case.acquire()
        timeline["ref"]["target"]["oid"] = retained.B
        for wrong in (retained.MID, "9" * 40, None):
            with self.subTest(base=wrong):
                case.pr_timeline["baseRefOid"] = wrong
                with self.assertRaisesRegex(subject.Refused, "origin moved"):
                    case.acquire()
        del case.pr_timeline["baseRefOid"]
        with self.assertRaisesRegex(subject.Refused, "origin moved"):
            case.acquire()
        case.pr_timeline["baseRefOid"] = retained.P
        for changes in (
            {"headRefOid": retained.MID},
            {"headRefName": "renovate/old"},
            {"mergeQueueEntry": {"id": "MQE_test"}},
            {
                "timelineItems": {
                    "nodes": [{"__typename": "RenamedTitleEvent"}],
                    "totalCount": 1,
                    "pageInfo": {"hasNextPage": False, "hasPreviousPage": False},
                }
            },
        ):
            with self.subTest(changes=changes), patch.dict(case.pr_timeline, changes):
                with self.assertRaises(subject.Refused):
                    case.acquire()
        case.provider.ref("main", retained.P)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "retained target moved"):
            case.acquire()

    def test_ordinary_still_refuses_a_stale_graphql_pr_base(self) -> None:
        case = ordinary.NativePolicyTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.pr["baseRefOid"] = "9" * 40
        with self.assertRaisesRegex(subject.Refused, "origin moved"):
            case.verify()

    def test_ordinary_still_requires_the_live_base_in_all_state_rest(self) -> None:
        case = ordinary.NativePolicyTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        rest_base(case.topic)["sha"] = "9" * 40
        with self.assertRaisesRegex(subject.Refused, "does not select the same exact new opening"):
            case.verify()

    def test_unchanged_stale_rest_frame_can_reach_one_inert_opener(self) -> None:
        self.exercise_dispatch(drift=None)

    def test_changed_consistent_rest_frame_after_durable_charge_cannot_open(self) -> None:
        self.exercise_dispatch(drift="rest")

    def test_changed_graphql_only_after_durable_charge_cannot_open(self) -> None:
        self.exercise_dispatch(drift="graphql")

    def exercise_dispatch(self, *, drift: str | None) -> None:
        case = scheduled.RetainedSchedulerTests()
        self.addCleanup(case.doCleanups)
        case.setUp(qualify=True)
        pull = case.rows[f"pulls/{case.birth.pr}"]
        topic = next(path for path in case.rows if path.startswith("pulls?state=all&"))

        def frame(sha: str) -> None:
            rest_base(pull)["sha"] = sha
            rest_base(case.rows[topic][0])["sha"] = sha

        pr = graphql_pr(case.timeline)
        frame(scheduled.P)
        pr["baseRefOid"] = scheduled.P
        carried = case.artifacts()
        api = case.case.client()
        with api.scheduled_work():
            ready = case.visit(scheduled.W, api, carried)
            assert isinstance(ready, scheduled.native.RetainedRetry)
            case.ready = ready

            def remember(binding: scheduled.ledger.Binding) -> None:
                case.charges.append(binding)
                if drift == "rest":
                    frame(scheduled.B)
                if drift is not None:
                    pr["baseRefOid"] = scheduled.B

            def charge() -> None:
                scheduled.engine.charge_and_retry(
                    api,
                    ready.epoch,
                    ready.initial,
                    lambda: case.reprove(api, ready),
                    remember,
                    caller=scheduled.B,
                    deadline=api.deadline,
                    authority_expires=ready.authority_expires,
                    reproof_cost=ready.reproof_cost,
                    preparation_wait=scheduled.ledger.Cost(4, 100),
                    authorize_seconds=55,
                    cutoff_seconds=30,
                )

            if drift:
                with self.assertRaisesRegex(
                    recovery.RecoveryRefused, "does not bind a completed retained historical visit"
                ):
                    charge()
            else:
                charge()
        self.assertEqual((case.dispatches, case.effects, len(case.charges)), (1, int(not drift), 1))
        self.assertIn(scheduled.P_RUN + 1000, case.provider.archives)

    def registered_pr(self, case: registered.RetainedServiceTests) -> dict[str, Any]:
        pull = case.rows[f"pulls/{case.birth.pr}"]
        topic = next(path for path in case.rows if path.startswith("pulls?state=all&"))
        rest_base(pull)["sha"] = case.birth.base
        rest_base(case.rows[topic][0])["sha"] = case.birth.base
        return graphql_pr(case.fixture.timeline)

    def test_registered_graphql_drift_refuses_across_s_r_and_w(self) -> None:
        for run, message in (
            (registered.R, "does not bind this earlier exact protected observation"),
            (registered.W, "does not bind a completed retained historical visit"),
        ):
            with self.subTest(run=run):
                case = registered.RetainedServiceTests()
                try:
                    case.setUp()
                    pr = self.registered_pr(case)
                    pr["baseRefOid"] = case.birth.base
                    if run == registered.R:
                        state = case.invoke(registered.S)
                        self.assertIn(scheduled.native.prep.ARCHIVE_FIELD, state)
                        case.complete(registered.S, state)
                        marker = case.invoke(registered.CALLBACK_S)
                        case.complete(registered.CALLBACK_S, marker)
                    else:
                        case.prior_charge(case.through_r())
                    preparations = len(case.preparations)
                    pr["baseRefOid"] = scheduled.B
                    published = case.invoke(run)
                    self.assertTrue(
                        any(message in error for error in published["infrastructure_errors"]),
                        published["infrastructure_errors"],
                    )
                    self.assertEqual(len(case.preparations), preparations)
                    self.assertEqual(case.effects, [])
                finally:
                    case.doCleanups()

    def test_registered_route_uses_the_same_paid_reads_in_both_graphql_frames(self) -> None:
        wire = None
        for graphql_lag in (False, True):
            with self.subTest(graphql_lag=graphql_lag):
                case = registered.RetainedServiceTests()
                try:
                    case.setUp()
                    pr = self.registered_pr(case)
                    if graphql_lag:
                        pr["baseRefOid"] = case.birth.base
                    case.prior_charge(case.through_r())
                    published = case.invoke(registered.W)
                    self.assertEqual(
                        case.effects, [case.birth.run], published["infrastructure_errors"]
                    )
                    self.assertEqual(len(case.preparations), 2)
                    current_wire = tuple(
                        (case.traces[run]["total"], case.traces[run]["wire"])
                        for run in (registered.S, registered.R, registered.W)
                    )
                    if wire is not None:
                        self.assertEqual(current_wire, wire)
                    wire = current_wire
                finally:
                    case.doCleanups()
