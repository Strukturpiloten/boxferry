"""Independent protection and send-boundary coverage for the BoxFerry admin-only trial."""

from __future__ import annotations

import base64
import hashlib
import json
import unittest
from contextlib import nullcontext
from copy import deepcopy
from datetime import datetime, timedelta
from functools import partial
from io import BytesIO
from typing import Any
from unittest.mock import patch
from urllib.request import Request

import test_native_retained_scheduler as scheduler
import test_native_retained_service as service_fixture
import test_retry_native_retained_policy as policy_fixture
from native_cross_route_fixture import approved_files

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_native_policy, retry_routes, retry_subject
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_native_retained as native
from boxferry_ci import retry_native_retained_policy as retained_policy
from boxferry_ci import retry_native_service as engine

REPO = "Strukturpiloten/boxferry"
OTHER_REPO = "Strukturpiloten/compose-lens"
ORG_RULE = 17023551
REPO_RULE = 26438060
RULES_PATH = "rules/branches/main?per_page=100&page=1"
ACTORS: list[dict[str, Any]] = [
    {"actor_type": "OrganizationAdmin", "actor_id": None, "bypass_mode": "always"},
    {"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"},
]
RULES: list[dict[str, Any]] = [
    {
        "type": "required_status_checks",
        "ruleset_id": ORG_RULE,
        "ruleset_source_type": "Organization",
        "ruleset_source": "Strukturpiloten",
        "parameters": {"required_status_checks": [{"context": "Required CI"}]},
    },
    {
        "type": "merge_queue",
        "ruleset_id": REPO_RULE,
        "ruleset_source_type": "Repository",
        "ruleset_source": REPO,
        "parameters": {
            "grouping_strategy": "ALLGREEN",
            "max_entries_to_build": 1,
            "max_entries_to_merge": 1,
        },
    },
]


def ruleset_path(ruleset: int) -> str:
    return f"rulesets/{ruleset}?includes_parents=true"


def ruleset_detail(ruleset: int) -> dict[str, Any]:
    source_type, source = (
        ("Organization", "Strukturpiloten") if ruleset == ORG_RULE else ("Repository", REPO)
    )
    return {
        "id": ruleset,
        "source_type": source_type,
        "source": source,
        "target": "branch",
        "enforcement": "active",
        "bypass_actors": deepcopy(ACTORS),
    }


class ProtectionProvider:
    def __init__(self) -> None:
        self.rows: dict[str, Any] = {RULES_PATH: deepcopy(RULES)}
        self.rows.update(
            {ruleset_path(ruleset): ruleset_detail(ruleset) for ruleset in (ORG_RULE, REPO_RULE)}
        )
        self.calls: list[tuple[str, str]] = []

    def open(self, request: Request, *, timeout: float) -> BytesIO:
        assert timeout > 0
        assert request.get_method() == "GET"
        assert request.full_url.startswith("https://api.github.com/repos/")
        organization, name, path = request.full_url.removeprefix(
            "https://api.github.com/repos/"
        ).split("/", 2)
        assert request.get_header("Authorization") == "Bearer fixture"
        self.calls.append((f"{organization}/{name}", path))
        return BytesIO(json.dumps(self.rows[path]).encode())


class RetainedAdminTrialTests(unittest.TestCase):
    def setUp(self) -> None:
        self.provider = ProtectionProvider()
        self.enterContext(patch.object(core, "build_opener", return_value=self.provider))
        self.api = core.GitHub(REPO, "fixture")

    def test_existing_readbacks_keep_the_live_bypass_requirement(self) -> None:
        for repository in (REPO, OTHER_REPO):
            with self.subTest(repository=repository):
                api = core.GitHub(repository, "fixture")
                self.provider.rows[ruleset_path(REPO_RULE)]["source"] = repository
                self.provider.rows[RULES_PATH][1]["ruleset_source"] = repository
                facts, rules = recovery.protection_with_rules(api, "main")
                self.assertEqual(
                    facts, {"required_ci_binding": "any-app", "bypass_actors": ACTORS * 2}
                )
                self.assertEqual(rules, self.provider.rows[RULES_PATH])
                actor_rows = self.provider.rows[ruleset_path(REPO_RULE)].pop("bypass_actors")
                with self.assertRaisesRegex(recovery.RecoveryRefused, "bypass proof unavailable"):
                    recovery.protection_with_rules(api, "main")
                self.provider.rows[ruleset_path(REPO_RULE)]["bypass_actors"] = actor_rows

    def test_administrator_readback_meters_both_rulesets_and_cannot_cross_repository(self) -> None:
        now = policy_fixture.FIXTURE_NOW
        record = owner_record(policy_fixture.stamp(590))
        review = native.AdminOnlyBypass.from_record(record)
        self.provider.rows[ruleset_path(ORG_RULE)]["bypass_actors"].reverse()
        del self.provider.rows[ruleset_path(REPO_RULE)]["bypass_actors"]
        with patch.object(native, "datetime", wraps=datetime) as clock:
            clock.now.return_value = now
            self.assertEqual(
                native._protection_digests(self.api, review),
                (retry_routes._digest((RULES, "any-app")), approval_protection(record)),
            )
            with self.assertRaises(recovery.RecoveryRefused):
                native._protection_digests(core.GitHub(OTHER_REPO, "fixture"), review)
        self.assertEqual(
            self.provider.calls,
            [
                (REPO, RULES_PATH),
                (REPO, ruleset_path(ORG_RULE)),
                (REPO, ruleset_path(REPO_RULE)),
                (REPO, RULES_PATH),
            ],
        )
        self.assertEqual(self.api.requests, 4)

    def test_ordinary_protection_reads_effective_rules_without_bypass_context(self) -> None:
        for ruleset in (ORG_RULE, REPO_RULE):
            del self.provider.rows[ruleset_path(ruleset)]["bypass_actors"]
        self.assertEqual(recovery.active_queue_protection(self.api, "main"), (RULES, "any-app"))
        self.assertEqual(self.provider.calls, [(REPO, RULES_PATH)])
        self.provider.rows[RULES_PATH][1]["parameters"]["grouping_strategy"] = "HEADGREEN"
        with self.assertRaisesRegex(recovery.RecoveryRefused, "ALLGREEN"):
            recovery.active_queue_protection(self.api, "main")


def owner_record(expires: str) -> dict[str, str]:
    return {
        "mode": "owner-reviewed-admin-only-v1",
        "evidence": "b" * 64,
        "expires": expires,
    }


def owner_commitment(record: object) -> str:
    return retry_routes._digest(
        "boxferry:native-retained-admin-bypass:v1",
        1318220645,
        "retained-original",
        "renovate/cargo-lock-file-maintenance",
        record,
        (
            (17023551, "Organization", "Strukturpiloten"),
            (26438060, "Repository", "Strukturpiloten/boxferry"),
        ),
        (("OrganizationAdmin", None, "always"), ("RepositoryRole", 5, "always")),
    )


def approval_protection(record: object) -> str:
    return retry_routes._digest(
        {"required_ci_binding": "any-app", "admin_bypass": owner_commitment(record)}
    )


class ProtectedAdminPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        fixture = self.fixture = policy_fixture.RetainedPolicyTest()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.api = fixture.api
        self.rows = fixture.provider.rows
        self.rows[RULES_PATH] = deepcopy(RULES)
        self.common_policy = self.blob(retry_native_policy.PATH)
        self.common_policy["protection"] = retry_routes._digest((RULES, "any-app"))
        self.retained_policy = self.blob(retained_policy.POLICY_PATH)
        for ruleset in (ORG_RULE, REPO_RULE):
            self.rows[ruleset_path(ruleset)] = ruleset_detail(ruleset)

    def blob(self, path: str) -> dict[str, Any]:
        oid = self.fixture.protected[path][2]
        return json.loads(base64.b64decode(self.rows[f"git/blobs/{oid}"]["content"]))

    def configure(
        self,
        record: dict[str, Any] | None,
        *,
        bind: bool = True,
        approve: bool = True,
        target: str | None = None,
        route: str = "retained-original",
    ) -> None:
        common = deepcopy(self.common_policy)
        leaf = {**self.retained_policy, "route": route}
        if record is not None:
            leaf["admin_bypass"] = record
            leaf["protection"] = approval_protection(record)
            if bind:
                common["retained_admin_bypass_sha256"] = owner_commitment(record)
        else:
            leaf["protection"] = retry_routes._digest(
                {"required_ci_binding": "any-app", "bypass_actors": ACTORS * 2}
            )
        common.pop("owner_evidence")
        owner = common["owner_evidence"] = retry_native_policy._digest(common)
        raw = policy_fixture.encode(common)
        digest = hashlib.sha256(raw).hexdigest()
        leaf["cutover"] = digest
        approval = {
            "owner_evidence": owner if approve else "e" * 64,
            "source_inventory": common["source_inventory"],
            "record": digest,
        }
        leaf["shared_history"] = {**approval, "owner_evidence": owner}
        self.fixture.protected[retry_native_policy.PATH] = (
            "100644",
            "blob",
            self.fixture.provider.blob(raw),
        )
        self.fixture.protected[retained_policy.POLICY_PATH] = (
            "100644",
            "blob",
            self.fixture.provider.blob(policy_fixture.encode(leaf)),
        )
        self.fixture.set_approval(
            policy_fixture.encode({**approval, "schema": policy_fixture.APPROVAL_SCHEMA})
        )
        if target is not None:
            self.fixture.provider.ref("main", target)

    def acquire(
        self, *, now: datetime = policy_fixture.FIXTURE_NOW, supplied_digests: bool = False
    ) -> native.RetainedAuthority:
        def read(review: native.AdminOnlyBypass | None) -> tuple[str, str]:
            return native._protection_digests(self.api, review)

        protection = (
            (
                retry_routes._digest((RULES, "any-app")),
                self.blob(retained_policy.POLICY_PATH)["protection"],
            )
            if supplied_digests
            else read
        )
        with (
            self.api.scheduled_work(),
            patch.object(retained_policy, "datetime", wraps=datetime) as policy_clock,
            patch.object(native, "datetime", wraps=datetime) as native_clock,
        ):
            policy_clock.now.return_value = native_clock.now.return_value = now
            return retained_policy.acquire(
                self.api,
                self.fixture.context,
                self.fixture.graph,
                self.fixture.original,
                self.fixture.jobs,
                protection,
                policy_fixture.CHALLENGE,
                self.api.deadline,
            )

    def omit_actors(self, *rulesets: int) -> None:
        for ruleset in rulesets:
            del self.rows[ruleset_path(ruleset)]["bypass_actors"]

    def test_exact_omitted_mixed_and_visible_lists_bind_the_same_approved_policy(self) -> None:
        review = owner_record(policy_fixture.stamp(590))
        self.configure(review)
        visible = self.acquire()
        self.assertEqual(visible.protection, approval_protection(review))
        self.omit_actors(ORG_RULE)
        self.assertEqual(self.acquire(), visible)
        self.omit_actors(REPO_RULE)
        self.assertEqual(self.acquire(), visible)
        self.assertLessEqual(visible.lease_expires_at, core.utc(review["expires"]))

    def test_omission_needs_an_active_review_bound_to_its_independent_approval(self) -> None:
        self.omit_actors(ORG_RULE, REPO_RULE)
        review = owner_record(policy_fixture.stamp(590))
        for record, bind, approve in (
            (None, False, True),
            (review, False, True),
            (review, True, False),
        ):
            with self.subTest(record=record is not None, bind=bind, approve=approve):
                self.configure(record, bind=bind, approve=approve)
                with self.assertRaises((recovery.RecoveryRefused, retry_subject.Refused)):
                    self.acquire()
        self.configure(review)
        with self.assertRaises((recovery.RecoveryRefused, retry_subject.Refused)):
            self.acquire(supplied_digests=True)

    def test_malformed_expired_or_overlong_owner_review_cannot_authorize(self) -> None:
        self.omit_actors(ORG_RULE, REPO_RULE)
        review = owner_record(policy_fixture.stamp(590))
        expiry = core.utc(review["expires"])
        self.configure(review)
        self.acquire(now=expiry - timedelta(microseconds=1))
        with self.assertRaises((recovery.RecoveryRefused, retry_subject.Refused)):
            self.acquire(now=expiry)
        for changes in (
            {"expires": policy_fixture.stamp(601)},
            {"expires": review["expires"].replace("Z", "+00:00")},
            {"evidence": "B" * 64},
            {"mode": "owner-approved"},
            {"unreviewed": True},
        ):
            with self.subTest(changes=changes):
                self.configure({**review, **changes})
                with self.assertRaises((recovery.RecoveryRefused, retry_subject.Refused)):
                    self.acquire()

    def test_omission_cannot_hide_mismatch_malformed_detail_or_provider_failure(self) -> None:
        self.configure(owner_record(policy_fixture.stamp(590)))
        self.omit_actors(ORG_RULE)
        path = ruleset_path(REPO_RULE)
        exact = ruleset_detail(REPO_RULE)
        for changes in (
            {"bypass_actors": []},
            {"bypass_actors": None},
            {"bypass_actors": [ACTORS[0]]},
            {"bypass_actors": [*ACTORS, ACTORS[0]]},
            {"bypass_actors": [ACTORS[0], {**ACTORS[1], "bypass_mode": "pull_request"}]},
            {"bypass_actors": [ACTORS[0], {**ACTORS[1], "actor_type": "Integration"}]},
            {"id": ORG_RULE},
            {"source": OTHER_REPO},
            {"source_type": "Organization"},
            {"enforcement": "disabled"},
            {"target": "tag"},
        ):
            with self.subTest(changes=changes):
                self.rows[path] = {**exact, **changes}
                if "bypass_actors" not in changes:
                    # Even a redacted response must positively bind the ruleset identity.
                    del self.rows[path]["bypass_actors"]
                with self.assertRaises((recovery.RecoveryRefused, retry_subject.Refused)):
                    self.acquire()
        del self.rows[path]
        with self.assertRaises(
            (recovery.RecoveryRefused, retry_subject.Refused, core.EligibilityError)
        ):
            self.acquire()

    def test_owner_review_does_not_replace_live_effective_rules_or_main(self) -> None:
        review = owner_record(policy_fixture.stamp(590))
        self.omit_actors(ORG_RULE, REPO_RULE)
        self.configure(review)
        self.acquire()
        for changes in (
            {"ruleset_source": "SomeoneElse"},
            {"ruleset_source_type": "Repository"},
            {"ruleset_id": ORG_RULE + 1},
            {"parameters": {"required_status_checks": [{"context": "Other"}]}},
            {
                "parameters": {
                    "required_status_checks": [{"context": "Required CI", "integration_id": 1}]
                }
            },
        ):
            with self.subTest(changes=changes):
                self.rows[RULES_PATH][0] = {**RULES[0], **changes}
                with self.assertRaises((recovery.RecoveryRefused, retry_subject.Refused)):
                    self.acquire()
        self.rows[RULES_PATH] = deepcopy(RULES)
        self.configure(review, target=policy_fixture.J)
        with self.assertRaises((recovery.RecoveryRefused, retry_subject.Refused)):
            self.acquire()

    def test_owner_review_requires_the_retained_cargo_lane(self) -> None:
        self.omit_actors(ORG_RULE, REPO_RULE)
        self.configure(owner_record(policy_fixture.stamp(590)), route="ordinary")
        with self.assertRaises((recovery.RecoveryRefused, retry_subject.Refused)):
            self.acquire()

    def test_explicit_trial_protection_does_not_consume_or_extend_the_policy_window(self) -> None:
        self.omit_actors(ORG_RULE, REPO_RULE)
        review = owner_record(policy_fixture.stamp(590))
        self.configure(review)
        for protection_seconds, history_seconds, outer_seconds, outcome in (
            (4, 17, 100, "allowed"),  # 29s policy/history, 33s enclosing proof
            (4, 21, 100, "history"),  # 33s policy/history exceeds its original 32s
            (4, 17, 33, "history"),  # even at 29s policy/history, the outer deadline wins
            (23, 0, 35, "protection"),  # the protection GET itself cannot overrun the outer cap
        ):
            with self.subTest(
                protection=protection_seconds, history=history_seconds, outer=outer_seconds
            ):
                self.check_protection_window(
                    review, protection_seconds, history_seconds, outer_seconds, outcome
                )

    def check_protection_window(
        self,
        review: dict[str, str],
        protection_seconds: int,
        history_seconds: int,
        outer_seconds: int,
        outcome: str,
    ) -> None:
        continuity = retained_policy._continuity
        protection = native._protection_digests
        opening = retained_policy._opening
        tick = 100.0
        outer = tick + outer_seconds
        self.api.deadline = caller_deadline = outer + core.RECEIPT_SERVICE_SECONDS
        request_limit = self.api.request_limit
        checked: list[str] = []

        def read_continuity(
            api: core.GitHub,
            original: str,
            target: str,
            *,
            expected: tuple[str, ...] | None = None,
            expected_graph_trees: tuple[str, ...] = (),
        ) -> tuple[retained_policy._Revision, ...]:
            nonlocal tick
            self.assertEqual(self.api.deadline, 132.0)
            tick += 12
            return continuity(
                api,
                original,
                target,
                expected=expected,
                expected_graph_trees=expected_graph_trees,
            )

        def read_protection(
            api: core.GitHub, admin_bypass: native.AdminOnlyBypass | None = None
        ) -> tuple[str, str]:
            nonlocal tick
            self.assertEqual(api.deadline, outer)
            checked.append("protection")
            tick += protection_seconds
            return protection(api, admin_bypass)

        def read_history(
            api: core.GitHub,
            candidate: core.Candidate,
            original: dict[str, Any],
            jobs: list[dict[str, Any]],
            reader: str,
        ) -> retry_subject.NativeOpening:
            nonlocal tick
            self.assertEqual(self.api.deadline, min(132.0 + protection_seconds, outer))
            checked.append("history")
            tick += history_seconds
            return opening(api, candidate, original, jobs, reader)

        refusal = nullcontext() if outcome == "allowed" else self.assertRaises(core.ProofDeadline)
        with (
            patch.object(core.time, "monotonic", side_effect=lambda: tick),
            patch.object(retained_policy, "_continuity", side_effect=read_continuity),
            patch.object(native, "_protection_digests", side_effect=read_protection),
            patch.object(retained_policy, "_opening", side_effect=read_history),
            refusal,
        ):
            self.assertEqual(self.acquire().protection, approval_protection(review))
        expected = ["protection"] if outcome == "protection" else ["protection", "history"]
        self.assertEqual(checked, expected)
        self.assertEqual(self.api.deadline, caller_deadline)
        self.assertEqual(self.api.request_limit, request_limit)


def set_trial_rules(rows: dict[str, Any]) -> None:
    rows[RULES_PATH] = deepcopy(RULES)
    for ruleset in (ORG_RULE, REPO_RULE):
        rows[ruleset_path(ruleset)] = ruleset_detail(ruleset)


def seal_trial_files(
    review: dict[str, str],
    common: dict[str, Any],
    epoch: dict[str, Any],
    *,
    ordinary_protection: str,
    retained_policy: dict[str, Any] | None = None,
    retained_protection: str | None = None,
) -> dict[str, bytes]:
    assert retained_policy is not None
    return approved_files(
        {**common, "retained_admin_bypass_sha256": owner_commitment(review)},
        epoch,
        ordinary_protection=ordinary_protection,
        retained_policy={**retained_policy, "admin_bypass": review},
        retained_protection=approval_protection(review),
    )


class AdminTrialSchedulingTests(unittest.TestCase):
    def setUp(self) -> None:
        fixture = self.fixture = scheduler.RetainedSchedulerTests("runTest")
        self.addCleanup(fixture.doCleanups)
        install = scheduler.RetainedSchedulerTests.install_policy

        review = owner_record(policy_fixture.stamp(590))

        def install_rules(case: scheduler.RetainedSchedulerTests) -> None:
            install(case)
            set_trial_rules(case.rows)
            review.update(expires=retry_native_policy._utc_key(case.now + timedelta(minutes=45)))

        with (
            patch.object(scheduler.RetainedSchedulerTests, "install_policy", install_rules),
            patch.object(
                service_fixture, "approved_files", side_effect=partial(seal_trial_files, review)
            ),
        ):
            fixture.setUp(qualify=True)
        for ruleset in (ORG_RULE, REPO_RULE):
            del fixture.rows[ruleset_path(ruleset)]["bypass_actors"]

    def charge(
        self,
        api: core.GitHub,
        result: native.RetainedRetry,
        *,
        after_charge: bool,
    ) -> None:
        fixture = self.fixture
        fixture.ready = result

        def record(binding: ledger.Binding) -> None:
            fixture.charges.append(binding)
            if after_charge:
                fixture.rows[ruleset_path(REPO_RULE)]["bypass_actors"] = []

        engine.charge_and_retry(
            api,
            result.epoch,
            result.initial,
            result.reprove,
            record,
            caller=scheduler.B,
            deadline=api.deadline,
            authority_expires=result.authority_expires,
            reproof_cost=result.reproof_cost,
            preparation_wait=ledger.Cost(4, 100),
            authorize_seconds=55,
            cutoff_seconds=30,
        )

    def test_real_trial_passes_through_all_stages_and_sends_once(self) -> None:
        fixture = self.fixture
        carried = fixture.artifacts()
        api = fixture.case.client()
        with api.scheduled_work():
            ready = fixture.visit(scheduler.W, api, carried)
            self.assertIsInstance(ready, native.RetainedRetry)
            assert isinstance(ready, native.RetainedRetry)
            self.charge(api, ready, after_charge=False)
        self.assertEqual((fixture.dispatches, fixture.effects, len(fixture.charges)), (1, 1, 1))
        self.assertLessEqual(api.requests, 500 - core.RECEIPT_SERVICE_REQUESTS)

    def test_visibility_drift_in_last_predebit_bracket_never_dispatches(self) -> None:
        fixture = self.fixture
        carried = fixture.artifacts()
        api = fixture.case.client()
        open_original = fixture.provider.open
        reads = 0

        def drift(request: Request, timeout: float) -> object:
            nonlocal reads
            if request.full_url.endswith(ruleset_path(REPO_RULE)):
                reads += 1
                if reads == 2:
                    fixture.rows[ruleset_path(REPO_RULE)]["bypass_actors"] = []
            return open_original(request, timeout)

        with (
            patch.object(fixture.provider, "open", side_effect=drift),
            api.scheduled_work(),
            self.assertRaises(recovery.RecoveryRefused),
        ):
            fixture.visit(scheduler.W, api, carried)
        self.assertEqual(reads, 2)
        self.assertEqual((fixture.dispatches, fixture.effects, len(fixture.charges)), (0, 0, 0))

    def test_visibility_drift_after_debit_preserves_charge_and_prevents_send(self) -> None:
        fixture = self.fixture
        carried = fixture.artifacts()
        api = fixture.case.client()
        with api.scheduled_work():
            ready = fixture.visit(scheduler.W, api, carried)
            self.assertIsInstance(ready, native.RetainedRetry)
            assert isinstance(ready, native.RetainedRetry)
            with self.assertRaises((recovery.RecoveryRefused, core.EligibilityError)):
                self.charge(api, ready, after_charge=True)
        self.assertEqual((fixture.dispatches, fixture.effects, len(fixture.charges)), (1, 0, 1))
        self.assertIn(scheduler.P_RUN + 1000, fixture.provider.archives)


class RegisteredStagedAdminTrialTests(unittest.TestCase):
    def setUp(self) -> None:
        pressure = self._testMethodName.endswith("_pressure")
        scenario = "test_host_pressure_restored_staged_at_468" if pressure else "test_staged_sparse"
        fixture = self.fixture = service_fixture.RetainedServiceTests(scenario)
        self.addCleanup(fixture.doCleanups)
        install = fixture.install_sources
        review = owner_record(policy_fixture.stamp(590))

        def install_rules() -> None:
            set_trial_rules(fixture.rows)
            review.update(
                expires=retry_native_policy._utc_key(fixture.fixture.now + timedelta(minutes=45))
            )
            install()

        self.enterContext(
            patch.object(
                service_fixture, "approved_files", side_effect=partial(seal_trial_files, review)
            )
        )
        with patch.object(fixture, "install_sources", side_effect=install_rules):
            fixture.setUp()
        for ruleset in (ORG_RULE, REPO_RULE):
            del fixture.rows[ruleset_path(ruleset)]["bypass_actors"]

    def test_registered_staged_trial_at_459_keeps_the_service_reserve(self) -> None:
        fixture = self.fixture
        seen = fixture.run_staged_retained(pressure=False)
        fixture.request_limit = 459 + core.RECEIPT_SERVICE_REQUESTS
        fixture.assert_staged_retry(fixture.invoke(service_fixture.W), seen)
        trace = fixture.traces[service_fixture.W]
        self.assertEqual((trace["quote"], trace["total"]), (459, 442))
        self.assertEqual(trace["producer"], {service_fixture.P2: 28})
        self.assertLessEqual(trace["total"] + core.RECEIPT_SERVICE_REQUESTS, fixture.request_limit)

    def assert_defers_before_dispatch(self, state: dict[str, Any], quote: int) -> None:
        fixture = self.fixture
        trace = fixture.traces[service_fixture.W]
        self.assertEqual(trace["quote"], quote)
        self.assertNotIn("preflight", trace)
        self.assertEqual(fixture.effects, [])
        self.assertEqual(len(fixture.preparations), 1)
        self.assertEqual(
            state["reruns"], {service_fixture.TOPIC_OLD_TESTED: service_fixture.TOPIC_OLD_RUN}
        )
        self.assertTrue(any("headroom" in error for error in state["infrastructure_errors"]))

    def test_registered_staged_trial_one_below_459_preserves_the_prior_charge(self) -> None:
        fixture = self.fixture
        fixture.run_staged_retained(pressure=False)
        fixture.request_limit = 458 + core.RECEIPT_SERVICE_REQUESTS
        self.assert_defers_before_dispatch(fixture.invoke(service_fixture.W), 459)

    def test_registered_staged_trial_refuses_above_original_cap_under_pressure(self) -> None:
        fixture = self.fixture
        fixture.run_staged_retained(pressure=True)
        self.assertEqual(fixture.request_limit - core.RECEIPT_SERVICE_REQUESTS, 468)
        self.assert_defers_before_dispatch(fixture.invoke(service_fixture.W), 472)
