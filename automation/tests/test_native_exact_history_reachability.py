"""Reachability with the production history commitments and hypothetical owner custody."""

from __future__ import annotations

import base64
import hashlib
import json
import unittest
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

import test_native_label_horizon as label
import test_retry_native_retained_policy as fixture
from native_cross_route_fixture import protections
from native_retry_fixtures import enroll_rehearsal, rehearsal_writer

from boxferry_ci import admission_job, fresh_retry, retry_routes
from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_subject as subject

PUBLIC = Path(__file__).parent / "fixtures/recovery/native-history"
DISPUTED = "gap:49848205612"
CAP = "prehistory:shared-cap:legacy-unresolved"
FUTURE_PR, FUTURE_RUN, FUTURE_C = 804, 50_600_000_101, 50_600_000_109
OLD_REF = "renovate/lock-file-maintenance"  # #362 remains denied independently.
ACTIVE_SOURCE = "976404efc183bcc4bf43c029d8a7d2af2412b058"
LEGACY_READER = "322024da130587ba14ea9f7eb499e5f41a07e43d"
AGGREGATE = {
    "prehistory:interval:1": ["before", "2026-12-14T01:29:06Z"],
    "prehistory:interval:2": ["inclusive", "2026-12-14T01:29:06Z", "2026-12-17T10:11:10Z"],
    "prehistory:interval:3": ["after-or-delayed", "2026-12-17T10:11:10Z"],
    "prehistory:other-actor:1": ["renovate-app", 2740],
    "prehistory:other-actor:2": ["alternate-callers-and-credential-issuers"],
}
EFFECTS = ("direct", "labels", "refs", "downstream")


def public(name: str) -> dict[str, Any]:
    return json.loads((PUBLIC / name).read_bytes())


def assumed(label: str) -> str:
    """Separately modeled fact handle. This does not identify a real owner review."""
    return hashlib.sha256(
        f"offline-only hypothetical issuance covenant: {label}".encode()
    ).hexdigest()


def modeled_issuers() -> dict[str, Any]:
    # The oldest source's still-runnable legacy job selector, exact #803 source
    # for the Renovate and protected workflow classes, and numeric Renovate
    # identity are real. Token/caller enrollment and its coverage are assumed.
    return {
        "legacy-selector": {
            "source": LEGACY_READER,
            "caller": LEGACY_READER,
            "principal": 1497405,
            "selector": "legacy-failed-job",
            "effect": "direct",
            "endpoint": "POST actions/runs/{selected-original}/rerun-failed-jobs",
        },
        "renovate-rebase": {
            "source": "0aece357141870375bb872d5fd258a4e12961850",
            "caller": None,
            "principal": subject.NATIVE_RENOVATE_ID,
            "selector": "no-rerun",
            "effect": "downstream",
            "endpoint": "rebase label delivery to its previously selected PR/head ref",
        },
        "checksum-refresh": {
            "source": ACTIVE_SOURCE,
            "caller": ACTIVE_SOURCE,
            "principal": 41898282,
            "selector": "no-rerun",
            "effect": "refs",
            "endpoint": "non-force PATCH git/refs/heads/{already-bound-installer-ref}",
        },
        "protected-release": {
            "source": ACTIVE_SOURCE,
            "caller": ACTIVE_SOURCE,
            "principal": 41898282,
            "selector": "no-rerun",
            "effect": "direct",
            "endpoint": "POST actions/workflows/release.yml/dispatches",
        },
    }


def refs(ref: str) -> list[list[str]]:
    return [["ref", ref], ["ref", f"refs/heads/{ref}"]]


def reviewed_domains(record: dict[str, Any]) -> None:
    """Model outstanding confinement, leaving deliveries and anchored outcomes unchanged."""
    historical = record["history"]
    domains: dict[str, Any] = {}
    for slot in label.SCOPES:
        domains[slot] = label.domain(slot, historical[slot]) | {
            "review": assumed(f"separate downstream review/{slot}"),
            "refs": refs(OLD_REF),
        }
    domains[DISPUTED] = {
        "history_evidence": historical[DISPUTED]["evidence"],
        "review": assumed("1528 downstream independently restricted to the old ref"),
        "refs": refs(OLD_REF),
    }
    rows = modeled_issuers()
    for name, row in rows.items():
        record["issuers"][name] = {
            "source": row["source"],
            "principal": row["principal"],
            "selector": row["selector"],
            "callers": [row["caller"]] if row["caller"] else [],
            "workflow": {
                "legacy-selector": policy.C,
                "checksum-refresh": 406451273,
                "protected-release": 336891955,
            }.get(name),
            "aliases": [],
            "enforcement": assumed(f"effective custody/{name}"),
        }
    for slot, scope in AGGREGATE.items():
        members, effects = {}, {}
        for name, row in rows.items():
            if scope[0] == "renovate-app" and name != "renovate-rebase":
                continue
            if scope[0] in {"before", "inclusive"} and name in {
                "checksum-refresh",
                "protected-release",
            }:
                continue
            issuer = record["issuers"][name]
            endpoint, effect = assumed(row["endpoint"]), row["effect"]
            members[name] = {
                "source": issuer["source"],
                "enforcement": issuer["enforcement"],
                "endpoints": {kind: [endpoint] if kind == effect else [] for kind in EFFECTS},
            }
            effects[name] = {
                kind: {"custody": assumed(f"custody/{slot}/{name}/{kind}"), "routes": {}}
                for kind in EFFECTS
            }
            witness = {"evidence": assumed(f"selector scope/{name}"), "selector": "no-effect"}
            if name == "legacy-selector":
                witness.update(selector="legacy-failed-job")
            elif name in {"renovate-rebase", "checksum-refresh"}:
                witness.update(
                    selector="fixed-target",
                    targets=[
                        {
                            "effect": "head-ref",
                            "evidence": assumed(f"fixed ref domain/{name}"),
                            "ref": OLD_REF
                            if name == "renovate-rebase"
                            else "renovate/kubernetes-tools",
                        }
                    ],
                )
            effects[name][effect]["routes"][endpoint] = witness
        domains[slot] = {
            "history_evidence": historical[slot]["evidence"],
            "review": assumed(f"bounded overlapping custody/{slot}"),
            "aggregate": {"scope": scope.copy(), "issuers": members, "effects": effects},
        }
    record["history_domains"] = domains


class ExactHistoryReachabilityTests(unittest.TestCase):
    class HistoricalRetained(fixture.RetainedPolicyTest):
        review = "default"

        def base_source(self) -> None:
            self.context.run_id = FUTURE_C
            self.rehearsal = rehearsal_writer(
                run=FUTURE_C - 2,
                caller=fixture.W,
                reader=fixture.A,
                created=core.utc(self.rehearsal["created_at"]),
            )
            super().base_source()

        def shared_record(self) -> bytes:
            self.record: dict[str, Any] = {
                **public("historical-fragment.json.txt"),
                "history_assessments": public("historical-issuer-assessments.json.txt"),
                "history_source_effect": public("source-effect-1528.json"),
                "schema": "boxferry.native-retry-policy.v1",
                "repository_id": policy.REPO_ID,
                "topic": policy.TOPIC,
                "reader": fixture.A,
                "generation": fixture.GENERATION,
                "route_baseline": fixture.W,
                "starts": fixture.stamp(10),
                "expires": fixture.stamp(600),
                "protection": fixture.ORDINARY_PROTECTION,
                "epoch": self.epoch_row,
                "caller_digest": admission_job.NATIVE_CALLER_SHA256,
                "source_inventory": self.source_inventory,
                "issuers": {
                    "service": {
                        "principal": 41898282,
                        "source": fixture.A,
                        "selector": "scheduled-c",
                        "callers": [],
                        "workflow": policy.C,
                        "enforcement": assumed("future C lease"),
                        "aliases": [],
                    }
                },
                "consumer": {
                    "workflow": policy.C,
                    "path": core.WORKFLOW_PATH,
                    "blob": fixture.A,
                    "job": fresh_retry.LISTENER_JOB,
                    "first_ordinal": fixture.REHEARSAL_ORDINAL,
                    "protocol": "opaque-prefix-only-scheduled-v1",
                },
                "preparation": {
                    "workflow": self.epoch_row["preparation"]["workflow_id"],
                    "path": policy.PREPARE,
                    "blob": fixture.A,
                    "job": "Dependency retry preparation",
                },
                "topic_controls": {
                    "configuration": fixture.CONFIG,
                    "protocol": "cargo-openings-without-cross-pr-ref-effects-v1",
                    "app": 2740,
                    "actor": subject.NATIVE_RENOVATE_ID,
                    "rebase_label": 12956174600,
                    "reviews": {
                        kind: assumed(f"prospective opening/{kind}")
                        for kind in ("prior_lineage", "pending_effects", "renovate_writer")
                    },
                },
            }
            enroll_rehearsal(self.record, self.rehearsal)
            if self.review != "default":
                reviewed_domains(self.record)
                if self.review == "withheld":
                    self.record["history_domains"].pop("prehistory:other-actor:2")
                elif self.review == "overlap":
                    self.record["history_domains"][DISPUTED]["refs"] = refs(policy.TOPIC)
                elif self.review in {"conflict", "independent", "disjoint-periods", "aliased"}:
                    reviews = self.record["history_domains"]
                    issuer = "legacy-selector"
                    alternative = "prehistory:other-actor:2"
                    if self.review == "disjoint-periods":
                        # Give the before/inclusive partitions one distinct endpoint
                        # absent from the delayed and alternate-issuer scopes.
                        endpoint = assumed("legacy endpoint confined to the dated partitions")
                        for slot in ("prehistory:interval:1", "prehistory:interval:2"):
                            scope = reviews[slot]["aggregate"]
                            routes = scope["effects"][issuer]["direct"]["routes"]
                            (operation,) = routes.values()
                            scope["effects"][issuer]["direct"]["routes"] = {endpoint: operation}
                            scope["issuers"][issuer]["endpoints"]["direct"] = [endpoint]
                        alternative = "prehistory:interval:2"
                    scope = reviews[alternative]["aggregate"]
                    direct = scope["effects"][issuer]["direct"]
                    (operation,) = direct["routes"].values()
                    operation.update(
                        selector="no-effect", evidence=assumed("separate effect review")
                    )
                    if self.review == "independent":
                        endpoint = assumed("another effective endpoint on the same legacy issuer")
                        direct["routes"] = {endpoint: operation}
                        scope["issuers"][issuer]["endpoints"]["direct"] = [endpoint]
                    elif self.review == "aliased":
                        alias = "another-custody-entry-for-the-same-principal"
                        self.record["issuers"][alias] = self.record["issuers"][issuer].copy()
                        scope["issuers"][alias] = scope["issuers"].pop(issuer)
                        scope["effects"][alias] = scope["effects"].pop(issuer)
                elif self.review == "fixed-union":
                    scope = self.record["history_domains"]["prehistory:other-actor:1"]["aggregate"]
                    (operation,) = scope["effects"]["renovate-rebase"]["downstream"][
                        "routes"
                    ].values()
                    operation["targets"][0].update(
                        ref="renovate/unrelated-old-topic",
                        evidence=assumed("another historic target under a shared endpoint"),
                    )
            self.owner_evidence = policy._digest(self.record)
            return fixture.encode({**self.record, "owner_evidence": self.owner_evidence})

    def make_case(self, review: str) -> HistoricalRetained:
        case = self.HistoricalRetained()
        case.review = review
        self.addCleanup(case.doCleanups)
        # Override only prospective test coordinates. The public file bytes,
        # production pins and all production comparison functions stay intact.
        case.enterContext(patch.multiple(fixture, PR=FUTURE_PR, RUN=FUTURE_RUN))
        case.setUp()
        checkpoint = json.loads(base64.b64decode(case.record["anchor"], validate=True))
        case.context.previous = checkpoint
        case.context.frontier = checkpoint["recovery_frontier"]
        return case

    def read_policy(self, case: HistoricalRetained) -> policy.ProtectedNativePolicy:
        commit = case.api.get(f"git/commits/{fixture.P}")
        tree = case.api.get(f"git/trees/{commit['tree']['sha']}?recursive=1")
        loaded = policy.read_native_policy(
            case.api,
            base=fixture.P,
            approval=policy.PolicyApproval(
                case.owner_evidence, case.source_inventory, case.shared_sha
            ),
            commit=commit,
            tree=tree,
        )
        epoch = policy.require_epoch(
            loaded,
            tree,
            created_at=case.context.created_at,
            now=fixture.FIXTURE_NOW,
        )
        self.assertEqual(
            epoch.preparation.workflow_id, case.epoch_row["preparation"]["workflow_id"]
        )
        self.assertEqual(epoch.consumer.workflow_id, policy.C)
        return loaded

    def test_public_locks_keep_all_historical_evidence(self) -> None:
        raw = public("historical-fragment.json.txt")
        assessments = public("historical-issuer-assessments.json.txt")
        source = public("source-effect-1528.json")
        self.assertEqual(policy._digest(raw), policy.HISTORY_FRAGMENT_SHA256)
        self.assertEqual(policy._digest(assessments), policy.HISTORY_ASSESSMENTS_SHA256)
        self.assertEqual(policy._digest(source), policy._SOURCE_EFFECT_SHA256)
        anchor = base64.b64decode(raw["anchor"], validate=True)
        self.assertEqual(hashlib.sha256(anchor).hexdigest(), policy.ANCHOR)
        checkpoint = json.loads(anchor)
        frontier = checkpoint["recovery_frontier"]
        gaps = {f"gap:{run}" for run in frontier["observation_gaps"]}
        pending = {f"pending:{row['run_id']}:{row['run_attempt']}" for row in frontier["pending"]}
        self.assertEqual((len(gaps), len(pending)), (58, 7))
        self.assertEqual(len(checkpoint["dependency_state"]["first_seen"]), 21)
        self.assertEqual(len(raw["history"]), 90)
        self.assertLessEqual(
            gaps | pending | {f"unattributed:{n}" for n in policy.UNATTRIBUTED},
            raw["history"].keys(),
        )
        self.assertEqual(raw["history"][CAP]["outcome"], "shared-cap")
        self.assertEqual(
            {key.split(":")[1] for key, row in raw["history"].items() if row["outcome"] == "spent"},
            {"762", "771", "775", "776", "777"},
        )
        for slot in label.SCOPES:
            self.assertEqual(
                policy._digest((slot, raw["history"][slot], label.scope(slot))),
                policy._OLD_LABEL_SCOPES[slot],
            )
        self.assertEqual(source["effects"], ["direct", "labels"])
        self.assertEqual(raw["history"][DISPUTED]["outcome"], "unresolved")
        self.assertEqual(source["source_proof"]["trigger_and_delivery"], "unknown")
        pair = [public(f"{name}-49848205612.json") for name in ("run", "attempt")]
        self.assertEqual(
            {key for key, value in pair[0].items() if value != pair[1][key]},
            {"created_at", "updated_at"},
        )
        case = self.make_case("default")
        case.provider.rows["actions/runs/49848205612/attempts/1"] = pair[1]
        with self.assertRaisesRegex(core.EligibilityError, "exact publisher attempt changed"):
            admission_job.exact_receipt_publisher(case.api, pair[0], registration_verified=True)

    def test_real_default_refuses_with_unresolved_domains(self) -> None:
        case = self.make_case("default")
        before = case.api.requests
        with self.assertRaisesRegex(policy.Refused, "protected owner approval is unavailable"):
            policy.read_native_policy(case.api, base=fixture.P, approval=None)
        self.assertEqual(case.api.requests, before)
        baseline = self.read_policy(case)
        self.assertEqual(len(baseline.history_slots), 90)
        print(
            json.dumps(
                {
                    "default_rows": len(baseline.history_slots),
                    "default_restrictions": len(baseline.restrictions),
                    "default_wildcards": sum(not row.aliases for row in baseline.restrictions),
                }
            )
        )
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            case.acquire()

    def test_modeled_custody_is_disjoint_using_unaltered_retained_consumer(self) -> None:
        case = self.make_case("complete")
        selected = self.read_policy(case)
        self.assertEqual(len(selected.history_slots), 90)
        self.assertFalse(
            any(
                not row.aliases and row.kind is subject.RestrictionKind.DENIAL
                for row in selected.restrictions
            )
        )
        self.assertEqual(
            set(case.record["history_domains"]), set(AGGREGATE) | set(label.SCOPES) | {DISPUTED}
        )
        projected_aliases = set().union(*(row.aliases for row in selected.restrictions))
        for name, row in case.record["history"].items():
            if row["outcome"] == "spent":
                self.assertEqual(len(row["aliases"]), 7, name)
                self.assertLessEqual(policy._aliases(row["aliases"]), projected_aliases)
        self.assertIn(subject.Alias(subject.AliasKind.RUN, "50283160025"), projected_aliases)
        self.assertIn(
            subject.Alias(subject.AliasKind.NODE, "PR_kwDOTpJzZc8AAAABFabPyA"), projected_aliases
        )
        for value in (362, 762, 771, 775, 776, 777):
            with self.subTest(pr=value), self.assertRaisesRegex(policy.Refused, "inherited denial"):
                policy._check_history_restrictions(
                    selected.restrictions,
                    frozenset({subject.Alias(subject.AliasKind.PR, str(value))}),
                    frozenset({subject.WAITER, subject.GATE}),
                )
        ordinary, retained = protections(case.api)
        self.assertEqual(selected.opening.protection, ordinary)
        self.assertNotEqual(ordinary, retained)
        start = case.api.requests
        active = case.acquire(ordinary=ordinary, protection=retained)
        self.assertEqual(case.api.requests - start, 31)
        self.assertEqual(active.birth, case.birth)
        self.assertEqual(active, case.acquire(priced=True))
        previous = case.context.previous
        assert previous is not None
        self.assertEqual(
            previous["recovery_frontier"]["fence"],
            "service checkpoint history is incomplete; effect budget is suspended",
        )
        self.assertEqual(len(previous["dependency_state"]["first_seen"]), 21)
        print(
            json.dumps(
                {
                    "modeled_retained_reads": 31,
                    "restrictions": len(selected.restrictions),
                    "rows": len(selected.history_slots),
                    "record_bytes": len(
                        fixture.encode({**case.record, "owner_evidence": case.owner_evidence})
                    ),
                }
            )
        )

    def test_withheld_or_overlapping_scope_stays_a_hard_denial(self) -> None:
        for review in ("withheld", "overlap"):
            with self.subTest(review=review):
                case = self.make_case(review)
                with self.assertRaisesRegex(policy.Refused, "inherited denial"):
                    case.acquire()
                case.doCleanups()

    def ordinary_history(
        self, case: HistoricalRetained, *, carried: tuple[subject.Restriction, ...] = ()
    ) -> policy.NativePolicyProof:
        """Use the production policy consumer with modeled paid-input coordinates."""
        base, reader = fixture.P, fixture.A
        selected = self.read_policy(case)
        birth, configured = case.birth, selected.opening
        self.assertEqual(configured.protection, protections(case.api)[0])
        case.provider.ref("main", base)
        pull_base = case.pull["base"]
        assert isinstance(pull_base, dict)
        pull_base["sha"] = base
        case.pr_timeline["baseRefOid"] = base
        case.provider.rows["graphql"]["data"]["repository"]["ref"]["target"]["oid"] = base
        case.writer["head_sha"] = base
        opening = subject.native_opening_from_log(case.provider.rows[fixture.NATIVE_LOG], reader)
        ordinary = subject.Route(
            policy.CI,
            subject.CI_PATH,
            configured.caller_digest,
            reader,
            subject.WAITER,
            core.admission_status_name(reader, "pull_request", birth.pr),
        )
        queue = replace(ordinary, status_context=core.admission_status_name(reader, "merge_group"))
        catalog = subject.ProtectedCatalog(
            birth,
            base,
            configured.generation,
            configured.route_baseline,
            configured.routing_since,
            configured.writer_inventory,
            subject.LEGACY_BASELINE,
            ordinary,
            queue,
            configured.protection,
            opening.pr_id,
        )
        attempt = subject.Attempt(
            birth,
            "pull_request",
            ordinary,
            tuple(
                subject.Job(number, number, str(row["name"]), str(row["conclusion"]))
                for number, row in enumerate(case.jobs, start=fixture.JOB)
            ),
        )
        facts = subject.VerifiedSubject(
            fixture.CHALLENGE,
            base,
            configured.generation,
            birth,
            opening.opened_at,
            None,
            configured.routing_since,
            configured.route_baseline,
            configured.writer_inventory,
            ordinary,
            queue,
            configured.protection,
            ("opened",),
            (),
            (base, birth.head),
            ("Cargo.lock",),
            (),
            (attempt,),
            (),
            subject.NativeSubjectProof(
                opening,
                subject.LegacyRouteCoverage(ordinary, frozenset(), frozenset()),
                subject.LegacyRouteCoverage(queue, frozenset(), frozenset()),
            ),
        )
        active = ledger.Writer(
            ledger.RunScope(
                policy.REPO,
                policy.REPO_ID,
                core.WORKFLOW_PATH,
                policy.C,
                base,
                reader,
                case.context.run_id,
                1,
            ),
            1090,
        )
        frontier = case.context.frontier
        slots = {f"gap:{run}" for run in frontier["observation_gaps"]}
        slots.update(f"pending:{row['run_id']}:{row['run_attempt']}" for row in frontier["pending"])
        witness = policy.WitnessedHistory(
            active,
            selected.consumer_job,
            retry_routes.attempt_digest(case.original),
            carried,
            frozenset(slots),
            case.context.previous,
        )
        with case.api.scheduled_work(), patch.object(policy, "datetime", wraps=datetime) as clock:
            clock.now.return_value = fixture.FIXTURE_NOW
            return policy.verify_native_history(
                case.api, selected, catalog, facts, witnessed=witness
            )

    def test_exact_common_history_reaches_both_v2_roles_on_ordinary_consumer(self) -> None:
        case = self.make_case("complete")
        result = self.ordinary_history(case)
        self.assertEqual(result.facts.subject, case.birth)
        self.assertEqual(result.writer_depth, 1)
        self.assertTrue(result.excluded)
        self.assertEqual(result, self.ordinary_history(case))
        print(
            json.dumps(
                {
                    "modeled_ordinary_two_pass_reads": case.api.requests,
                    "audited_exclusions": len(result.excluded),
                }
            )
        )

    def test_conflicting_cross_scope_classification_refuses(self) -> None:
        case = self.make_case("conflict")
        domains = case.record["history_domains"]
        classified = [
            domains[key]["aggregate"]["effects"]["legacy-selector"]["direct"]["routes"]
            for key in ("prehistory:interval:3", "prehistory:other-actor:2")
        ]
        (endpoint,) = classified[0]
        self.assertEqual(set(classified[1]), {endpoint})
        self.assertEqual(
            [row[endpoint]["selector"] for row in classified], ["legacy-failed-job", "no-effect"]
        )
        with self.assertRaisesRegex(policy.Refused, "aggregate endpoint capability conflicts"):
            case.acquire()

    def test_conflict_cannot_be_hidden_by_renaming_the_issuer_row(self) -> None:
        case = self.make_case("aliased")
        with self.assertRaisesRegex(policy.Refused, "aggregate endpoint capability conflicts"):
            case.acquire()

    def test_independent_endpoint_and_disjoint_time_partitions_are_admissible(self) -> None:
        for kind in ("independent", "disjoint-periods"):
            with self.subTest(kind=kind):
                case = self.make_case(kind)
                self.assertEqual(case.acquire().birth, case.birth)
                case.doCleanups()

    def test_capable_endpoint_keeps_all_scope_specific_fixed_targets(self) -> None:
        case = self.make_case("fixed-union")
        selected = self.read_policy(case)
        failures = frozenset({subject.WAITER, subject.GATE})
        for ref in (OLD_REF, "renovate/unrelated-old-topic"):
            with self.subTest(ref=ref), self.assertRaisesRegex(policy.Refused, "inherited denial"):
                policy._check_history_restrictions(
                    selected.restrictions, policy._aliases(refs(ref)), failures
                )
        self.assertEqual(case.acquire().birth, case.birth)

    def test_scoped_live_shared_cap_is_not_displaced_by_historical_reviews(self) -> None:
        case = self.make_case("complete")
        cap = subject.Restriction(
            assumed("modeled carried cap"),
            subject.RestrictionKind.SHARED_CAP,
            frozenset({subject.Alias(subject.AliasKind.TESTED, case.birth.tested)}),
        )
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            self.ordinary_history(case, carried=(cap,))
