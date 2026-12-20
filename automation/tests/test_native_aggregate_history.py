"""Protected aggregate history on the sealed 1769 successor rows."""

from __future__ import annotations

import hashlib
import unittest
from typing import Any

import test_native_history_projection as history
import test_retry_native_policy as fixture

from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_subject as subject

SCOPES = {
    "prehistory:interval:1": ["before", "2026-12-14T01:29:06Z"],
    "prehistory:interval:2": ["inclusive", "2026-12-14T01:29:06Z", "2026-12-17T10:11:10Z"],
    "prehistory:interval:3": ["after-or-delayed", "2026-12-17T10:11:10Z"],
    "prehistory:other-actor:1": ["renovate-app", 2740],
    "prehistory:other-actor:2": ["alternate-callers-and-credential-issuers"],
}
EFFECTS = ("direct", "labels", "refs", "downstream")


def digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def assessed_slot(evidence: str, slot: str, issuers: dict[str, Any]) -> dict[str, Any]:
    review: dict[str, Any] = {
        "history_evidence": evidence,
        "review": digest(f"synthetic membership review/{slot}"),
        "aggregate": {"scope": SCOPES[slot].copy(), "issuers": {}, "effects": {}},
    }
    aggregate: dict[str, Any] = review["aggregate"]
    for name in issuers:
        aggregate["issuers"][name] = {
            key: issuers[name][key] for key in ("source", "enforcement")
        } | {"endpoints": {effect: [] for effect in EFFECTS}}
        aggregate["effects"][name] = {
            effect: {"custody": digest(f"synthetic custody/{slot}/{name}/{effect}"), "routes": {}}
            for effect in EFFECTS
        }
    return review


def add_endpoint(
    review: dict[str, Any],
    name: str,
    effect: str,
    identity: str,
    selector: str,
    targets: list[dict[str, Any]] | None = None,
) -> None:
    aggregate: dict[str, Any] = review["aggregate"]
    endpoint = digest(f"synthetic endpoint/{identity}")
    outcome: dict[str, Any] = {
        "selector": selector,
        "evidence": digest(f"synthetic accepted-operation review/{identity}"),
    }
    if targets is not None:
        outcome["targets"] = targets
    aggregate["issuers"][name]["endpoints"][effect].append(endpoint)
    aggregate["issuers"][name]["endpoints"][effect].sort()
    aggregate["effects"][name][effect]["routes"][endpoint] = outcome


def reviewed_app() -> dict[str, Any]:
    return {
        "principal": subject.NATIVE_RENOVATE_ID,
        "source": "c" * 40,
        "callers": [],
        "workflow": None,
        "selector": "no-rerun",
        "aliases": [],
        "enforcement": digest("synthetic Renovate App custody"),
    }


def five_reviews(record: dict[str, Any]) -> None:
    """Synthetic custody with concurrent scopes, preserving the real row bytes."""
    record["issuers"]["synthetic-app"] = reviewed_app()
    domains = record.setdefault("history_domains", {})
    for slot, scope in SCOPES.items():
        names = (
            ["synthetic-app"]
            if scope[0] == "renovate-app"
            else ["reviewed-legacy", "synthetic-app"]
        )
        domains[slot] = assessed_slot(
            record["history"][slot]["evidence"],
            slot,
            {name: record["issuers"][name] for name in names},
        )
        review = domains[slot]
        if "reviewed-legacy" in names:
            selector = "legacy-failed-job" if scope[0] == "after-or-delayed" else "fixed-target"
            targets = None if selector == "legacy-failed-job" else [history.fixed_graph()]
            add_endpoint(review, "reviewed-legacy", "direct", f"{slot}/exact", selector, targets)
            add_endpoint(review, "reviewed-legacy", "direct", f"{slot}/alternate", "no-effect")
        add_endpoint(review, "synthetic-app", "labels", f"{slot}/label", "no-effect")
        add_endpoint(
            review,
            "synthetic-app",
            "refs",
            f"{slot}/write",
            "fixed-target",
            [{"effect": "head-ref", "evidence": fixture.DIGEST, "ref": "renovate/old"}],
        )
        add_endpoint(
            review,
            "synthetic-app",
            "downstream",
            f"{slot}/delivery",
            "fixed-target",
            [{"effect": "rebase-label", "evidence": fixture.DIGEST, "pr": 42, "node": "PR_old"}],
        )


class AggregateHistoryTests(unittest.TestCase):
    def setUp(self) -> None:
        sample = history.HistoricalProjectionTests()
        sample.setUp()
        self.addCleanup(sample.doCleanups)
        sample.actual_evidence()
        self.sample = sample.sample
        self.record: dict[str, Any] = sample.record
        self.record["issuers"]["synthetic-app"] = reviewed_app()
        self.stock = frozenset(subject._subject_aliases(self.sample.stock))

    def baseline(self) -> policy.ProtectedNativePolicy:
        return self.sample.fixture()[0]

    def wildcard_key(self, slot: str) -> str:
        return policy._digest(("native-history-slot", slot, self.record["history"][slot]))

    def test_real_unapproved_slots_each_fence_subject_and_no_legacy_shorthand_waives(self) -> None:
        rows = {row.key: row for row in self.baseline().restrictions}
        for slot in SCOPES:
            with self.subTest(slot=slot):
                with self.assertRaisesRegex(policy.Refused, "inherited denial"):
                    policy._check_history_restrictions(
                        (rows[self.wildcard_key(slot)],), self.stock, history.FAILURES
                    )
                self.record["history_domains"][slot] = {
                    "history_evidence": self.record["history"][slot]["evidence"],
                    "review": fixture.DIGEST,
                    "refs": history.HistoricalProjectionTests.refs("renovate/old"),
                }
                with self.assertRaisesRegex(policy.Refused, "complete issuer and effect coverage"):
                    self.baseline()
                del self.record["history_domains"][slot]

    def test_five_reviewed_scopes_project_independently_and_preserve_every_other_denial(
        self,
    ) -> None:
        before = self.baseline()
        five_reviews(self.record)
        full = self.record["history_domains"]
        for slot, review in full.items():
            with self.subTest(slot=slot):
                self.record["history_domains"] = {slot: review}
                active = self.baseline()
                old = set(before.restrictions)
                self.assertEqual(active.history_slots, before.history_slots)
                self.assertEqual(
                    {row.key for row in old - set(active.restrictions)}, {self.wildcard_key(slot)}
                )
                added = tuple(row for row in active.restrictions if row not in old)
                self.assertTrue(added)
                policy._check_history_restrictions(added, self.stock, history.FAILURES)
                for alias in (
                    subject.Alias(subject.AliasKind.PR, "42"),
                    subject.Alias(subject.AliasKind.NODE, "PR_old"),
                    subject.Alias(subject.AliasKind.REF, "renovate/old"),
                    subject.Alias(subject.AliasKind.REF, "refs/heads/renovate/old"),
                ):
                    with self.assertRaisesRegex(policy.Refused, "inherited denial"):
                        policy._check_history_restrictions(
                            added, self.stock | {alias}, history.FAILURES
                        )
                if slot == "prehistory:interval:3":
                    with self.assertRaisesRegex(policy.Refused, "exact v2 failure"):
                        policy._check_history_restrictions(
                            added, self.stock, frozenset({subject.GATE})
                        )
        self.record["history_domains"] = full
        after = self.baseline()
        self.assertEqual(after.history_slots, before.history_slots)
        self.assertEqual(
            {row.key for row in set(before.restrictions) - set(after.restrictions)},
            {self.wildcard_key(slot) for slot in full},
        )
        self.assertLessEqual(len(after.restrictions), subject.MAX_RESTRICTIONS)
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            self.sample.verify()

    def test_owner_approval_binds_review_and_issuer_membership(self) -> None:
        five_reviews(self.record)
        approved = self.sample.bind()
        slot = "prehistory:interval:1"
        self.record["history_domains"][slot]["review"] = fixture.PROTECTION
        self.sample.bind()  # Changes the provider record, without replacing the approved root.
        with self.assertRaisesRegex(policy.Refused, "independently approved scope"):
            policy.read_native_policy(self.sample.api, base=fixture.BASE, approval=approved)

    def test_assessment_rejects_reapproved_missing_or_mismatched_custody(self) -> None:
        slot = "prehistory:interval:1"
        for defect, diagnostic in (
            ("slot", "exact anchored slot"),
            ("row", "exact anchored slot"),
            ("scope", "exact anchored slot"),
            ("issuer", "issuer coverage"),
            ("source", "issuer source"),
            ("effect", "noncanonical policy row"),
            ("endpoint", "endpoint coverage"),
            ("custody", "noncanonical protected digest"),
            ("unknown", "effect is unproved"),
        ):
            with self.subTest(defect=defect):
                five_reviews(self.record)
                reviews = self.record["history_domains"]
                review = reviews[slot]
                aggregate: dict[str, Any] = review["aggregate"]
                issuer = aggregate["issuers"]["synthetic-app"]
                effects = aggregate["effects"]["synthetic-app"]
                if defect == "slot":
                    reviews[slot] = reviews["prehistory:interval:2"]
                elif defect == "row":
                    review["history_evidence"] = fixture.DIGEST
                elif defect == "scope":
                    aggregate["scope"][1] = "2026-12-13T01:29:06Z"
                elif defect == "issuer":
                    del aggregate["effects"]["synthetic-app"]
                elif defect == "source":
                    issuer["source"] = "d" * 40
                elif defect == "effect":
                    del effects["downstream"]
                elif defect == "endpoint":
                    effects["labels"]["routes"].clear()
                elif defect == "custody":
                    effects["refs"]["custody"] = None
                else:
                    next(iter(effects["labels"]["routes"].values()))["selector"] = "unknown"
                with self.assertRaisesRegex(policy.Refused, diagnostic):
                    self.baseline()

    def test_actor_source_and_authenticated_legacy_selector_are_independent(self) -> None:
        five_reviews(self.record)
        self.record["issuers"]["synthetic-app"]["principal"] += 1
        with self.assertRaisesRegex(policy.Refused, "issuer source, custody or actor"):
            self.baseline()
        five_reviews(self.record)
        late = self.record["history_domains"]["prehistory:interval:3"]
        add_endpoint(late, "synthetic-app", "direct", "unknown late selector", "legacy-failed-job")
        with self.assertRaisesRegex(policy.Refused, "exact audited issuer coverage"):
            self.baseline()

    def test_fixed_target_checks_original_shared_graph_queue_and_downstream_refs(self) -> None:
        slot = "prehistory:interval:1"
        before = self.baseline()
        current_queue = f"gh-readonly-queue/main/pr-{fixture.PR}-{fixture.BASE}"
        for effect, target, alias in (
            ("direct", history.fixed_graph(head=fixture.HEAD), None),
            ("direct", history.fixed_graph(run=self.sample.stock.run), None),
            (
                "direct",
                history.fixed_graph(
                    pr=fixture.PR, queues=[{"base": fixture.BASE, "tested": "6" * 40}]
                ),
                subject.Alias(subject.AliasKind.REF, f"refs/heads/{current_queue}"),
            ),
            (
                "downstream",
                {"effect": "head-ref", "evidence": fixture.DIGEST, "ref": policy.TOPIC},
                None,
            ),
        ):
            with self.subTest(effect=effect, target=target):
                five_reviews(self.record)
                review = self.record["history_domains"][slot]
                self.record["history_domains"] = {slot: review}
                add_endpoint(
                    review, "synthetic-app", effect, "synthetic overlap", "fixed-target", [target]
                )
                active = self.baseline()
                added = tuple(row for row in active.restrictions if row not in before.restrictions)
                with self.assertRaisesRegex(policy.Refused, "inherited denial"):
                    policy._check_history_restrictions(
                        added,
                        self.stock if alias is None else self.stock | {alias},
                        history.FAILURES,
                    )

    def test_incomplete_fixed_graph_and_unbounded_endpoint_roster_refuse(self) -> None:
        slot = "prehistory:interval:1"
        five_reviews(self.record)
        review = self.record["history_domains"][slot]
        graph = history.fixed_graph(event="merge_group")
        add_endpoint(review, "synthetic-app", "direct", "partial queue", "fixed-target", [graph])
        with self.assertRaisesRegex(policy.Refused, "original base and tested association"):
            self.baseline()
        five_reviews(self.record)
        review = self.record["history_domains"][slot]
        for index in range(9):
            add_endpoint(review, "synthetic-app", "direct", f"extra endpoint/{index}", "no-effect")
        with self.assertRaisesRegex(policy.Refused, "endpoint coverage"):
            self.baseline()

    def test_empty_aggregate_is_bound_and_cannot_waive_the_exact_1528_obligation(self) -> None:
        project = "prehistory:interval:1"
        before = self.baseline()
        self.record["issuers"]["synthetic-app"] = reviewed_app()
        review = assessed_slot(
            self.record["history"][project]["evidence"],
            project,
            {"synthetic-app": self.record["issuers"]["synthetic-app"]},
        )
        self.record["history_domains"] = {project: review}
        passed = self.baseline()
        self.assertEqual(
            set(before.restrictions) - set(passed.restrictions),
            {row for row in before.restrictions if row.key == self.wildcard_key(project)},
        )
        review["review"] = fixture.PROTECTION
        self.assertNotEqual(passed.record, self.baseline().record)
        self.record["history_domains"]["gap:49848205612"] = review
        with self.assertRaisesRegex(policy.Refused, "unknown or contradictory slot"):
            self.baseline()
