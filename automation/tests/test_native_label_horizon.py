"""Historical numeric PR label horizons retain all separate ref and share denials."""

from __future__ import annotations

import json
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import test_retry_native_lineage as lineage_fixture
import test_retry_native_policy as ordinary
import test_retry_native_retained_policy as retained

from boxferry_ci import recovery
from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_subject as subject

SCOPES = {
    "prehistory:run:42414619543:1": (
        "2026-11-07T21:10:56Z",
        "a9092eb72070aabc1c9834c5025c658e01466961664970a17fa4387e55a7ebcd",
    ),
    "prehistory:run:42482580493:1": (
        "2026-11-08T12:56:41Z",
        "ec8f27c58e3504f1572733e89cdae30f1bee36b08df23fdc9066ba6330903469",
    ),
    "prehistory:run:45768472490:1": (
        "2026-11-26T06:28:50Z",
        "fb03e78df14a11dd5bd5e119f1e3cb1fc6d3b2c7cad09c005bc8a081b0f50ce2",
    ),
}
OLDER, MIDDLE, LATEST = SCOPES
EVIDENCE = Path(__file__).parent / "fixtures/recovery/native-history"


def scope(slot: str) -> dict[str, str]:
    cutoff, evidence = SCOPES[slot]
    return {"selector": "numeric-pr-label-cutoff", "cutoff": cutoff, "evidence": evidence}


def domain(slot: str, row: dict[str, Any]) -> dict[str, Any]:
    return {
        "history_evidence": row["evidence"],
        "review": ordinary.PROTECTION,
        "labels": scope(slot),
    }


def bind_test_domains(record: dict[str, Any], rows: dict[str, Any], *, disjoint_refs: bool) -> None:
    # The ref rows below are independent synthetic exclusions. No held evidence
    # supplies them for the actual policy.
    for slot in SCOPES:
        row = rows[slot]
        record["history"][slot] = deepcopy(row)
        review = domain(slot, row)
        if disjoint_refs:
            review["refs"] = [
                ["ref", "renovate/independently-disjoint"],
                ["ref", "refs/heads/renovate/independently-disjoint"],
            ]
        record.setdefault("history_domains", {})[slot] = review


class NativeLabelHorizonTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fragment = json.loads((EVIDENCE / "historical-fragment.json.txt").read_bytes())
        self.rows = self.fragment["history"]
        self.assessments = json.loads(
            (EVIDENCE / "historical-issuer-assessments.json.txt").read_bytes()
        )
        self.source_effect = json.loads((EVIDENCE / "source-effect-1528.json").read_bytes())

    def test_real_inventory_only_replaces_the_three_label_wildcards(self) -> None:
        before = self.project({})
        reviews = {slot: domain(slot, self.rows[slot]) for slot in SCOPES}
        after = self.project(reviews)
        self.assertEqual(len(self.rows), 90)
        for slot, review in reviews.items():
            row = self.rows[slot]
            for effect, projected in (
                ("labels", before),
                ("refs", before),
                ("refs", after),
            ):
                effective = review if projected is after else {}
                key = policy._digest(("native-history-domain", slot, row, effective, effect))
                restriction = projected.pop(key)
                self.assertIs(restriction.kind, subject.RestrictionKind.DENIAL)
                self.assertFalse(restriction.aliases)
            label = policy._digest(("native-history-domain", slot, row, review, "labels"))
            self.assertNotIn(label, after)
        # Includes public 1528's surviving ref denial, unresolved aggregates and
        # shared-cap projections. No other restriction changed.
        self.assertEqual(before, after)
        self.assertIn(
            policy._digest(
                (
                    "native-history-domain",
                    self.source_effect["slot"],
                    self.rows[self.source_effect["slot"]],
                    {},
                    "refs",
                )
            ),
            after,
        )

    def project(self, domains: dict[str, Any]) -> dict[str, subject.Restriction]:
        return {
            rule.key: rule
            for rule in policy._inherited(
                self.rows,
                {},
                ordinary.DIGEST,
                self.fragment["anchor"],
                ordinary.STARTS,
                assessments=self.assessments,
                domains=domains,
                source_effect=self.source_effect,
            )
        }

    def test_projection_floor_requires_inclusive_ceiling_and_explicit_review(self) -> None:
        for slot, (cutoff, _) in SCOPES.items():
            row, horizon = self.rows[slot], policy._time(cutoff)
            review = domain(slot, row)
            with self.subTest(slot=slot):
                self.assertEqual(
                    len(
                        policy._domain_rows(
                            slot, row, review, {}, ordinary.DIGEST, horizon - timedelta(seconds=1)
                        )
                    ),
                    3,
                )
                for floor in (horizon, horizon + timedelta(seconds=1)):
                    got = policy._domain_rows(slot, row, review, {}, ordinary.DIGEST, floor)
                    self.assertEqual(len(got), 1)
                    self.assertFalse(got[0].aliases)
                    self.assertEqual(
                        len(policy._domain_rows(slot, row, {}, {}, ordinary.DIGEST, floor)), 2
                    )

    def test_reapproved_substitutions_wrong_slot_and_partial_proof_refuse(self) -> None:
        row = self.rows[OLDER]
        good = domain(OLDER, row)
        for bad in (
            scope(MIDDLE),
            scope(OLDER) | {"cutoff": SCOPES[MIDDLE][0]},
            scope(OLDER) | {"evidence": ordinary.DIGEST},
            {"selector": scope(OLDER)["selector"], "cutoff": SCOPES[OLDER][0]},
            {"selector": scope(OLDER)["selector"], "evidence": SCOPES[OLDER][1]},
        ):
            with self.subTest(bad=bad), self.assertRaises(policy.Refused):
                self.project({OLDER: good | {"labels": bad}})
        for slot in (MIDDLE, LATEST, "prehistory:interval:1", self.source_effect["slot"]):
            with self.subTest(slot=slot), self.assertRaises(policy.Refused):
                self.project(
                    {
                        slot: good
                        | {"history_evidence": self.rows[slot]["evidence"], "labels": scope(OLDER)}
                    }
                )
        for field in ("run", "attempt", "caller", "source", "workflow", "evidence"):
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(policy.Refused, "reviewed source"),
            ):
                policy._domain_rows(
                    OLDER, row | {field: None}, good, {}, ordinary.DIGEST, ordinary.STARTS
                )

    def ordinary_fixture(self, *, disjoint_refs: bool) -> ordinary.NativePolicyTests:
        fixture = ordinary.NativePolicyTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        bind_test_domains(fixture.record, self.rows, disjoint_refs=disjoint_refs)
        return fixture

    def real_record(self, record: dict[str, Any]) -> None:
        record.update(
            deepcopy(self.fragment),
            history_assessments=self.assessments,
            history_source_effect=self.source_effect,
        )

    def retained_fixture(
        self, *, disjoint_refs: bool, real_history: bool = False
    ) -> retained.RetainedPolicyTest:
        fixture = retained.RetainedPolicyTest()
        original = fixture.shared_record

        def shared_record() -> bytes:
            record = json.loads(original())
            record.pop("owner_evidence")
            if real_history:
                self.real_record(record)
            bind_test_domains(record, self.rows, disjoint_refs=disjoint_refs)
            fixture.enterContext(
                patch.object(
                    policy,
                    "HISTORY_FRAGMENT_SHA256",
                    policy._digest({key: record[key] for key in ("anchor", "history")}),
                )
            )
            fixture.owner_evidence = policy._digest(record)
            return retained.encode(record | {"owner_evidence": fixture.owner_evidence})

        with patch.object(fixture, "shared_record", side_effect=shared_record):
            fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        return fixture

    def test_paid_current_birth_qualifies_through_both_consumers_at_original_cost(self) -> None:
        stock = self.ordinary_fixture(disjoint_refs=True)
        proof = stock.verify()
        self.assertEqual(proof.facts.subject, stock.stock)
        self.assertEqual(
            len(stock.provider.calls), policy.POLICY_COLD_REQUESTS + policy.HISTORY_REQUESTS + 4
        )
        stock.doCleanups()
        older = self.retained_fixture(disjoint_refs=True)
        prepared = older.acquire()
        self.assertEqual(prepared.birth, older.birth)
        self.assertEqual(older.api.requests, 31)

    def test_older_pr_with_later_original_is_denied_in_both_consumers(self) -> None:
        stock = self.ordinary_fixture(disjoint_refs=True)
        selected, catalog, facts = stock.fixture()
        assert facts.native is not None
        cutoff = policy._time(SCOPES[LATEST][0])
        for birth in (cutoff, cutoff - timedelta(seconds=1), selected.opening.routing_since):
            with self.subTest(birth=birth, route="ordinary"):
                stock.pr["createdAt"] = stock.topic["created_at"] = policy._utc_key(birth)
                self.assertGreater(policy._time(stock.original["created_at"]), birth)
                native = replace(facts.native, opening=replace(stock.opening, opened_at=birth))
                with self.assertRaisesRegex(policy.Refused, "outside the exact protected window"):
                    policy.verify_native_history(
                        stock.api,
                        selected,
                        catalog,
                        replace(facts, native=native, opened_at=birth),
                        witnessed=stock.witness,
                    )
        stock.doCleanups()
        receiver = self.retained_fixture(disjoint_refs=True)
        marker = receiver.provider.rows[retained.NATIVE_LOG]
        for date in (SCOPES[LATEST][0], SCOPES[MIDDLE][0], retained.stamp(10)):
            with self.subTest(birth=date, route="retained"):
                receiver.pull["created_at"] = date
                receiver.provider.rows[retained.NATIVE_LOG] = marker.replace(
                    retained.stamp(40).encode(), date.encode()
                )
                self.assertGreater(
                    policy._time(receiver.original["created_at"]), policy._time(date)
                )
                with self.assertRaisesRegex(
                    recovery.RecoveryRefused, "did not precede the original opening"
                ):
                    receiver.acquire()

    def test_marker_cannot_replace_the_provider_pr_birth_on_either_route(self) -> None:
        stock = self.ordinary_fixture(disjoint_refs=True)
        stock.pr["createdAt"] = stock.topic["created_at"] = SCOPES[LATEST][0]
        with self.assertRaisesRegex(policy.Refused, "origin moved"):
            stock.verify()
        stock.doCleanups()
        receiver = self.retained_fixture(disjoint_refs=True)
        receiver.pull["created_at"] = SCOPES[LATEST][0]
        with self.assertRaisesRegex(
            recovery.RecoveryRefused, "does not bind the same live PR database identity and source"
        ):
            receiver.acquire()

    def test_both_consumers_still_refuse_live_ref_wildcards(self) -> None:
        stock = self.ordinary_fixture(disjoint_refs=False)
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            stock.verify()
        stock.doCleanups()
        older = self.retained_fixture(disjoint_refs=False)
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            older.acquire()

    def test_actual_inventory_still_refuses_both_consumers(self) -> None:
        anchor = policy.ANCHOR
        stock = self.ordinary_fixture(disjoint_refs=False)
        self.real_record(stock.record)
        stock.synthetic_history = False
        with patch.object(policy, "ANCHOR", anchor):
            self.assertEqual(len(stock.fixture()[0].history_slots), 90)
            with self.assertRaisesRegex(policy.Refused, "inherited denial"):
                stock.verify()
        stock.doCleanups()
        receiver = self.retained_fixture(disjoint_refs=False, real_history=True)
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            receiver.acquire()

    def test_old_same_topic_pull_cannot_be_carried_through_new_birth(self) -> None:
        paths = lineage_fixture.TopicLineageTests()
        paths.setUp()
        self.addCleanup(paths.doCleanups)
        bind_test_domains(paths.sample.record, self.rows, disjoint_refs=True)
        active, _, _ = paths.sample.fixture()
        paths.active = active
        paths.controls = active.topic_controls
        paths.read()  # The fixture's normal post-control prior PR can be proved.
        paths.previous["created_at"] = SCOPES[LATEST][0]
        paths.reuse()
        with self.assertRaisesRegex(lineage_fixture.lineage.Refused, "pre-control incarnation"):
            paths.read()
