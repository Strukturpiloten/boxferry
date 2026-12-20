"""Common ordinary and retained history projection and exact evidence replay."""

from __future__ import annotations

import hashlib
import json
import unittest
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

import test_retry_native_policy as fixture

from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_subject as subject

OLD = "prehistory:run:42414619543:1"
INTERVAL = "prehistory:interval:1"
SUMMARY = "prehistory:shared-cap:legacy-unresolved"
TARGET = "8" * 40
FAILURES = frozenset({subject.WAITER, subject.GATE})


def fixed_graph(**changes: object) -> dict:
    return {
        "effect": "failed-jobs",
        "evidence": fixture.DIGEST,
        "event": "pull_request",
        "run": 42,
        "attempt": 1,
        "pr": 41,
        "node": "PR_old",
        "ref": policy.TOPIC,
        "head": "f" * 40,
        "base": "9" * 40,
        "tested": "7" * 40,
        "live_tested": [],
        "queues": [],
        **changes,
    }


class HistoricalProjectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sample = fixture.NativePolicyTests()
        self.sample.setUp()
        self.addCleanup(self.sample.doCleanups)
        self.record = self.sample.record
        self.sample.record["history_domains"] = {}
        self.history = self.sample.record["history"]

    def row(self) -> dict:
        return {
            "aliases": [],
            "attempt": 1,
            "caller": "5" * 40,
            "evidence": fixture.DIGEST,
            "issuer": None,
            "outcome": "unresolved",
            "run": 42414619543,
            "source": "4" * 40,
            "workflow": policy.C,
        }

    def review(self, slot: str, **domains: dict | list) -> None:
        self.history[slot] = self.row()
        self.record["history_domains"][slot] = {
            "history_evidence": self.history[slot]["evidence"],
            "review": fixture.PROTECTION,
            **domains,
        }

    @staticmethod
    def refs(short: str) -> list:
        return [["ref", short], ["ref", f"refs/heads/{short}"]]

    def retained(self, *, failures: frozenset[str] | None = FAILURES) -> tuple:
        stock = self.sample
        selected, _, _ = stock.fixture()
        stock.set_target(TARGET)
        stock.current["head_sha"] = TARGET
        stock.pr["baseRefOid"] = TARGET
        stock.topic["base"]["sha"] = TARGET
        stock.r["/graphql"]["data"]["repository"]["ref"]["target"]["oid"] = TARGET
        branch = quote(f"gh-readonly-queue/main/pr-{fixture.PR}-{TARGET}", safe="")
        stock.set_runs(f"actions/runs?branch={branch}&per_page={policy.MAX_LIST}")
        return policy.read_provider_history(
            stock.api,
            selected,
            stock.stock,
            stock.opening,
            current_run_id=fixture.WRITER,
            protected_bases=(fixture.BASE, TARGET),
            original_attempt_digest=stock.witness.original_attempt,
            original_failures=failures,
        )

    def test_exact_old_direct_cutoff_preserves_unproved_label_and_ref(self) -> None:
        self.history[OLD] = self.row()
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            self.sample.verify()
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            self.retained()

    def test_bounded_old_direct_and_separate_disjoint_mutable_domains(self) -> None:
        self.review(OLD, labels=[["pr", "42"]], refs=self.refs("renovate/old"))
        first = self.sample.verify()
        self.assertEqual(self.sample.verify().commitment, first.commitment)
        self.retained()

    def test_partial_and_wrong_mutable_domains(self) -> None:
        self.review(OLD, labels=[["pr", "42"]])
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            self.sample.verify()
        self.review(OLD, labels=[["run", "42"]], refs=self.refs("renovate/old"))
        with self.assertRaisesRegex(policy.Refused, "wrong identity domain"):
            self.sample.verify()
        self.review(OLD, labels=[["pr", "42"]], refs=[["ref", "renovate/old"]])
        with self.assertRaisesRegex(policy.Refused, "both canonical spellings"):
            self.sample.verify()

    def test_protected_review_must_bind_the_original_history_evidence(self) -> None:
        self.review(OLD, labels=[["pr", "42"]], refs=self.refs("renovate/old"))
        self.record["history_domains"][OLD]["history_evidence"] = fixture.GENERATION
        with self.assertRaisesRegex(policy.Refused, "exact anchored row"):
            self.sample.verify()

    def test_label_overlap_and_current_queue_alias_are_independent_denials(self) -> None:
        self.review(OLD, labels=[["pr", str(fixture.PR)]], refs=self.refs("renovate/old"))
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            self.sample.verify()
        queue = f"gh-readonly-queue/main/pr-{fixture.PR}-{TARGET}"
        self.review(OLD, labels=[["pr", "42"]], refs=self.refs(queue))
        self.sample.verify()
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            self.retained()

    def test_late_legacy_selector_needs_actual_v2_failures_even_after_fixed_history(self) -> None:
        self.review(
            INTERVAL,
            direct={"selector": "fixed-run", "targets": [fixed_graph()]},
            labels=[["pr", "42"]],
            refs=self.refs("renovate/old"),
        )
        self.sample.verify()
        with self.assertRaisesRegex(policy.Refused, "legacy selector lacks the exact v2 failure"):
            self.retained(failures=frozenset({"Lockfile release age", subject.GATE}))
        with self.assertRaisesRegex(policy.Refused, "legacy selector lacks the exact v2 failure"):
            self.retained(failures=None)

    def test_late_legacy_writer_cannot_join_current_registration(self) -> None:
        self.review(OLD, labels=[["pr", "42"]], refs=self.refs("renovate/old"))
        stock = self.sample
        old_reader = policy._LEGACY_FAILED_JOB_READER
        ordinal = stock.current["run_number"]
        assert isinstance(ordinal, int)
        late = {
            **stock.current,
            "id": fixture.WRITER + 1,
            "run_number": ordinal + 1,
            "status": "completed",
            "conclusion": "cancelled",
            "referenced_workflows": [
                {"path": f"{policy.core.SHARED_WORKFLOW_PATH}@{old_reader}", "sha": old_reader}
            ],
        }
        stock.set_runs(stock.for_listener, stock.current, late)
        with self.assertRaisesRegex(policy.Refused, "writer rollback"):
            stock.verify()

    def test_only_exact_audited_selectors_can_close_a_late_direct_domain(self) -> None:
        self.review(
            INTERVAL,
            direct={"selector": "legacy-failed-job", "issuers": ["reviewed-legacy"]},
            labels=[["pr", "42"]],
            refs=self.refs("renovate/old"),
        )
        self.sample.verify()
        self.retained()
        self.record["history_domains"][INTERVAL]["direct"]["issuers"] = ["c"]
        with self.assertRaisesRegex(policy.Refused, "audited issuer coverage"):
            self.sample.verify()

    def test_durable_spend_is_checked_after_historical_projection(self) -> None:
        self.review(OLD, labels=[["pr", "42"]], refs=self.refs("renovate/old"))
        spent = subject.Restriction(
            "a" * 64,
            subject.RestrictionKind.SHARED_CAP,
            frozenset({subject.Alias(subject.AliasKind.TESTED, fixture.TESTED)}),
        )
        with self.assertRaisesRegex(policy.Refused, "shared cap"):
            self.sample.verify(replace(self.sample.witness, restrictions=(spent,)))
        unrelated = replace(spent, aliases=frozenset({subject.Alias(subject.AliasKind.RUN, "42")}))
        self.sample.verify(replace(self.sample.witness, restrictions=(unrelated,)))

    def test_the_disputed_clock_is_not_a_replaceable_domain(self) -> None:
        self.review("gap:49848205612", labels=[["pr", "42"]])
        with self.assertRaisesRegex(policy.Refused, "unknown or contradictory slot"):
            self.sample.verify()

    def test_qualified_ci_attempt_still_has_to_postdate_the_opening(self) -> None:
        self.review(OLD, labels=[["pr", "42"]], refs=self.refs("renovate/old"))
        self.sample.original["created_at"] = policy._utc_key(
            self.sample.opening.opened_at - timedelta(seconds=1)
        )
        with self.assertRaisesRegex(policy.Refused, "precedes the protected opening"):
            self.retained()

    def actual_evidence(self) -> None:
        evidence_dir = Path(__file__).parent / "fixtures/recovery/native-history"
        actual = (evidence_dir / "historical-fragment.json.txt").read_bytes()
        assessments = (evidence_dir / "historical-issuer-assessments.json.txt").read_bytes()
        self.assertEqual(
            hashlib.sha256(actual).hexdigest(),
            "4a74436625ba05d7ea497cfaaec998c3829dfbf1ea0c0b373022d636fcced830",
        )
        self.assertEqual(
            hashlib.sha256(assessments).hexdigest(),
            "20ba8fe97cbe7fc9dcf2192884a2ce76ff30a43cb345a2b25376a814b6626e6b",
        )
        self.record.update(json.loads(actual), history_assessments=json.loads(assessments))
        self.sample.synthetic_history = False
        # The production fragment carries its real 1769 checkpoint bytes.
        self.enterContext(
            patch.object(
                policy, "ANCHOR", "7b6f78d46f4867ac19ba71e6b53f38b80759fff5d6360291d982f3e536312be6"
            )
        )

    def test_real_fragment_keeps_all_labels_fixed_grants_and_exact_unknown(self) -> None:
        self.actual_evidence()
        active, _, _ = self.sample.fixture()
        self.assertEqual(len(active.history_slots), 90)
        for key in ("pending:49192351215:1", "gap:49848205612", SUMMARY):
            self.assertIn(key, active.history_slots)
        restrictions = {row.key: row for row in active.restrictions}
        for key in ("pending:49192351215:1", "gap:49848205612", SUMMARY):
            original = self.record["history"][key]
            projected = restrictions.get(policy._digest(("native-history-slot", key, original)))
            if key == "gap:49848205612":
                assert projected is not None
                self.assertFalse(projected.aliases)
            else:
                self.assertIsNone(projected)
        for number in (362, 762, 771, 775, 776, 777):
            self.assertIn(
                subject.Alias(subject.AliasKind.PR, str(number)),
                {alias for restriction in active.restrictions for alias in restriction.aliases},
            )
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            self.sample.verify()

    def test_preapproved_fragment_rejects_missing_prehistory_after_reapproval(self) -> None:
        self.actual_evidence()
        self.record["history"].pop("prehistory:interval:3")
        with self.assertRaisesRegex(policy.Refused, "complete independently reviewed"):
            self.sample.fixture()

    def test_real_restriction_storage_bound_refuses_without_compaction_or_reset(self) -> None:
        self.actual_evidence()
        del self.record["history_assessments"]
        self.record["issuers"]["limited"] = {
            "principal": 83,
            "source": fixture.HEAD,
            "workflow": policy.C,
            "callers": [],
            "selector": "fixed-target",
            "enforcement": fixture.DIGEST,
            "targets": [fixed_graph()],
        }
        with self.assertRaisesRegex(policy.Refused, "restrictions overflow"):
            self.sample.fixture()
