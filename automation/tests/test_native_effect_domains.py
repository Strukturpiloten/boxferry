"""Exact 1528 source assessment and complete fixed-target scope regressions."""

from __future__ import annotations

import hashlib
import json
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import test_native_history_projection as history
import test_retry_native_policy as fixture
from native_retry_fixtures import rehearsal_writer

from boxferry_ci import admission_job
from boxferry_ci import eligibility as core
from boxferry_ci import retry_native_policy as policy

SLOT = "gap:49848205612"
OBSERVED_RUN = 49848205612


class EffectDomainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.h = history.HistoricalProjectionTests()
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)
        self.sample = self.h.sample
        self.record = self.h.record

    def direct(self, **graph: object) -> None:
        self.h.review(
            history.INTERVAL,
            direct={"selector": "fixed-run", "targets": [history.fixed_graph(**graph)]},
            labels=[["pr", "42"]],
            refs=self.h.refs("renovate/old"),
        )

    def fixed_issuer(self, **graph: object) -> None:
        self.record["issuers"]["fixed"] = {
            "principal": 83,
            "source": fixture.HEAD,
            "workflow": policy.C,
            "callers": [],
            "selector": "fixed-target",
            "enforcement": fixture.DIGEST,
            "targets": [history.fixed_graph(**graph)],
        }

    def test_different_runs_still_conflict_on_original_tested_or_pr_source(self) -> None:
        stock = self.sample.stock
        for changes in ({"tested": stock.tested}, {"pr": stock.pr, "head": stock.head}):
            with self.subTest(changes=changes):
                self.assertNotEqual(stock.run, history.fixed_graph(**changes)["run"])
                self.direct(**changes)
                with self.assertRaisesRegex(policy.Refused, "inherited denial"):
                    self.sample.verify()
                with self.assertRaisesRegex(policy.Refused, "inherited denial"):
                    self.h.retained()

    def test_live_fixed_issuer_uses_same_cap_keys_and_no_fake_ref_occupancy(self) -> None:
        self.fixed_issuer(tested=self.sample.stock.tested)
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            self.sample.verify()
        # A fixed CI endpoint on the old branch does not target the new head.
        self.fixed_issuer()
        self.sample.verify()
        self.h.retained()
        # A shared tested graph remains denied on the retained path.
        self.fixed_issuer(tested=self.sample.stock.tested)
        with self.assertRaisesRegex(policy.Refused, "fixed-target issuer"):
            self.h.retained()

    def test_live_tested_and_exact_queue_ref_aliases_are_kept(self) -> None:
        self.direct(live_tested=[self.sample.stock.tested])
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            self.sample.verify()
        self.fixed_issuer(
            pr=self.sample.stock.pr,
            queues=[{"base": history.TARGET, "tested": "7" * 40}],
        )
        self.direct()
        self.sample.verify()
        with self.assertRaisesRegex(policy.Refused, "fixed-target issuer"):
            self.h.retained()

    def test_fixed_scopes_cannot_use_partial_run_only_aliases_or_conflicting_queue_pairs(
        self,
    ) -> None:
        self.fixed_issuer()
        self.record["issuers"]["fixed"]["targets"] = [{"run": 42, "evidence": fixture.DIGEST}]
        with self.assertRaisesRegex(policy.Refused, "unclassified fixed target"):
            self.sample.verify()
        self.record["issuers"].pop("fixed")
        self.h.review(
            history.INTERVAL, direct={"selector": "fixed-run", "aliases": [["run", "42"]]}
        )
        with self.assertRaisesRegex(policy.Refused, "noncanonical policy row"):
            self.sample.verify()
        self.direct(
            event="merge_group",
            tested="8" * 40,
            queues=[{"base": "9" * 40, "tested": "7" * 40}, {"base": "6" * 40, "tested": "8" * 40}],
        )
        with self.assertRaisesRegex(policy.Refused, "original base and tested association"):
            self.sample.verify()

    def empty_review(self) -> None:
        old = self.h.row()
        self.h.review(history.OLD)
        self.record["issuers"]["audited-empty"] = {
            "principal": 83,
            "source": old["source"],
            "workflow": old["workflow"],
            "callers": [old["caller"]],
            "selector": "no-rerun",
            "enforcement": fixture.DIGEST,
            "aliases": [],
            "no_effects": {
                effect: {"run": old["run"], "attempt": old["attempt"], "evidence": digest}
                for effect, digest in (("labels", fixture.DIGEST), ("refs", fixture.PROTECTION))
            },
        }
        self.record["history_domains"][history.OLD].update(
            labels={"selector": "no-effect", "issuer": "audited-empty", "evidence": fixture.DIGEST},
            refs={
                "selector": "no-effect",
                "issuer": "audited-empty",
                "evidence": fixture.PROTECTION,
            },
        )

    def test_empty_labels_and_refs_require_separate_exact_effect_custody(self) -> None:
        self.empty_review()
        self.sample.verify()
        self.h.retained()
        self.record["history_domains"][history.OLD].pop("refs")
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            self.sample.verify()
        self.empty_review()
        self.record["issuers"]["audited-empty"]["no_effects"]["refs"]["attempt"] = 2
        with self.assertRaisesRegex(policy.Refused, "exact reviewed operation witness"):
            self.sample.verify()

    def test_missing_scope_unknown_caller_and_generic_empty_list_refuse(self) -> None:
        self.empty_review()
        self.record["issuers"]["audited-empty"]["no_effects"].pop("labels")
        with self.assertRaisesRegex(policy.Refused, "reviewed issuer scope"):
            self.sample.verify()
        self.empty_review()
        self.record["history"][history.OLD]["caller"] = None
        with self.assertRaisesRegex(policy.Refused, "exact known caller"):
            self.sample.verify()
        self.empty_review()
        self.record["history_domains"][history.OLD]["labels"] = []
        with self.assertRaisesRegex(policy.Refused, "wrong identity domain"):
            self.sample.verify()

    def test_fixed_issuer_cannot_declare_its_actual_target_empty(self) -> None:
        self.fixed_issuer()
        self.record["issuers"]["fixed"]["no_effects"] = {
            "direct": {"run": 42, "attempt": 1, "evidence": fixture.DIGEST}
        }
        with self.assertRaisesRegex(policy.Refused, "conflicts with its target scope"):
            self.sample.verify()

    def actual_evidence(self) -> tuple[dict, Path]:
        self.h.actual_evidence()
        directory = Path(__file__).parent / "fixtures/recovery/native-history"
        evidence = json.loads((directory / "source-effect-1528.json").read_bytes())
        self.assertEqual(
            policy._digest(evidence),
            "cadb6e0e5cf3db58417900244a5110e7ce9b6fd6434558a26f91097335488bbe",
        )
        self.assertEqual(
            evidence["provenance"]["raw_assessment"],
            "4385f89fb534ca2f73bd87319fd4f6c51e333b5ff94fc222649a36072710be46",
        )
        self.record["history_source_effect"] = evidence
        return evidence, directory

    def test_1528_removes_only_the_exact_source_effects_and_publisher_still_refuses(self) -> None:
        evidence, directory = self.actual_evidence()
        gap = self.record["history"][SLOT]
        active, _, _ = self.sample.fixture()
        self.assertIn(SLOT, active.history_slots)
        self.assertEqual(len(active.history_slots), 90)
        self.assertIsNone(gap["issuer"])
        self.assertEqual(gap["outcome"], "unresolved")
        keys = {row.key: row for row in active.restrictions}
        for effect in ("direct", "labels", "refs"):
            key = policy._digest(("native-history-domain", SLOT, gap, {}, effect))
            if effect == "refs":
                self.assertFalse(keys[key].aliases)
            else:
                self.assertNotIn(key, keys)
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            self.sample.verify()

        run = json.loads((directory / "run-49848205612.json").read_bytes())
        attempt = json.loads((directory / "attempt-49848205612.json").read_bytes())
        self.assertEqual(set(run), set(admission_job.PUBLISHER_FIELDS))
        self.assertEqual(set(attempt), set(admission_job.PUBLISHER_FIELDS))
        self.assertEqual(
            policy._digest(run),
            "e670e6f75f90ecd6490c50ae11f68b2d2ef5a4f0cafd954082bf2f87acbca398",
        )
        self.assertEqual(
            policy._digest(attempt),
            "7ea3d75da805bc2af9c936f3f3bb6bfaa404be17f481828a8140feb019a428c6",
        )
        self.assertEqual(
            {key for key in run if run[key] != attempt[key]}, {"created_at", "updated_at"}
        )
        for key in ("created_at", "run_started_at", "updated_at"):
            self.assertEqual(evidence["clocks"][key], {"run": run[key], "attempt": attempt[key]})
        self.sample.r[f"actions/runs/{OBSERVED_RUN}/attempts/1"] = attempt
        with self.assertRaisesRegex(core.EligibilityError, "exact publisher attempt changed"):
            admission_job.exact_receipt_publisher(self.sample.api, run, registration_verified=True)

    def test_combined_real_history_and_maximum_preactivation_bridge_fit(self) -> None:
        self.actual_evidence()
        record, stock = self.record, self.sample
        count = policy._MAX_PREACTIVATION_BRIDGE
        participants = policy._MAX_PREACTIVATION_BRIDGE_SOURCES
        first = 1770 + count
        rehearsal_time = datetime(2026, 12, 31, 4, tzinfo=UTC)
        record["starts"] = policy._utc_key(rehearsal_time + timedelta(hours=2))
        record["expires"] = policy._utc_key(rehearsal_time + timedelta(days=12, hours=2))
        stock.set_rehearsal(
            rehearsal_writer(
                run=50999999999,
                caller=record["route_baseline"],
                reader=record["reader"],
                created=rehearsal_time,
                ordinal=first,
            ),
            bridge={
                "manifest_sha256": self.fixture_digest("ordered no-effect fixture evidence", 0),
                "sources": [
                    {
                        "caller": self.fixture_digest("caller", index)[:40],
                        "reader": self.fixture_digest("reader", index)[:40],
                        "denial_scope": policy._PREACTIVATION_DENY,
                        "denial_evidence": self.fixture_digest("effect denial", index),
                    }
                    for index in range(participants)
                ],
                "rows": [
                    [
                        50590256600 + index,
                        index * participants // count,
                        "workflow_run",
                        policy._utc_key(rehearsal_time - timedelta(minutes=25 * (count - index))),
                        self.fixture_digest("terminal exact attempt", index),
                    ]
                    for index in range(count)
                ],
            },
        )
        opened = rehearsal_time + timedelta(hours=3)
        opening_wire = policy._utc_key(opened)
        stock.opening = replace(stock.opening, opened_at=opened)
        stock.topic["created_at"] = opening_wire
        stock.pr["createdAt"] = opening_wire
        stock.original["created_at"] = opening_wire
        stock.current["run_number"] = first + 1
        stock.current["created_at"] = policy._utc_key(opened + timedelta(hours=73))
        stock.set_runs(stock.for_listener, stock.current)
        approval = stock.bind()
        self.bridge_record_size = len(fixture.encoded(record))
        self.assertLessEqual(self.bridge_record_size, policy.MAX_RECORD)
        active = policy.read_native_policy(stock.api, base=fixture.BASE, approval=approval)
        self.assertEqual(len(active.history_slots), 90)
        assert active.preactivation is not None
        self.assertEqual(len(active.preactivation.bridge_slots), count * 3)
        residual = policy._digest(
            ("native-history-domain", SLOT, record["history"][SLOT], {}, "refs")
        )
        self.assertTrue(any(row.key == residual and not row.aliases for row in active.restrictions))
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            policy.read_provider_history(
                stock.api,
                active,
                stock.stock,
                stock.opening,
                current_run_id=fixture.WRITER,
                protected_bases=(fixture.BASE,),
                recorded_slots=frozenset({"gap:50590256600", "pending:50590257199:1"}),
                original_failures=frozenset(),
            )
        # The maximum index has an in-bounds raw representation; excess bytes
        # and a larger ordinal interval still independently fail closed.
        with self.assertRaisesRegex(policy.Refused, "size"):
            policy._decode(fixture.encoded(record) + b" " * policy.MAX_RECORD)
        record["consumer"]["first_ordinal"] = first + 1
        with self.assertRaisesRegex(policy.Refused, "unbounded"):
            policy.read_native_policy(stock.api, base=fixture.BASE, approval=stock.bind())

    @staticmethod
    def fixture_digest(domain: str, index: int) -> str:
        return hashlib.sha256(f"offline {domain} {index}".encode()).hexdigest()

    def test_reapproved_substitutions_do_not_become_source_evidence(self) -> None:
        evidence, _ = self.actual_evidence()
        for key, changed in (
            ("slot", "gap:49848205613"),
            ("history_evidence", fixture.DIGEST),
            ("effects", ["direct", "labels", "refs"]),
            ("clocks", {}),
            ("provenance", {}),
            ("source_proof", {**evidence["source_proof"], "actor_id": 1}),
        ):
            with self.subTest(key=key):
                self.record["history_source_effect"] = {**evidence, key: changed}
                with self.assertRaisesRegex(policy.Refused, "exact 1528"):
                    self.sample.fixture()
        self.record["history_source_effect"] = deepcopy(evidence)
        self.record["history_domains"][SLOT] = {
            "history_evidence": evidence["history_evidence"],
            "review": fixture.PROTECTION,
            "labels": [["pr", "42"]],
        }
        with self.assertRaisesRegex(policy.Refused, "1528 source effect cannot be reassigned"):
            self.sample.fixture()
