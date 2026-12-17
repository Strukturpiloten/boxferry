"""Disconnected subject proof controls with synthetic trusted reader responses."""

from __future__ import annotations

import time
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import cast
from unittest.mock import patch

from boxferry_ci import retry_subject as proof


class WildcardEcho(str):
    def __eq__(self, other: object) -> bool:
        return True

    __hash__ = str.__hash__


class RecordProxy:
    def __init__(self, original: object) -> None:
        self.original = original

    def __getattr__(self, key: str) -> object:
        return getattr(self.original, key)


class CatalogFixture:
    def __init__(self, value: proof.ProtectedCatalog | None) -> None:
        self.value = value

    def read_current(self, deadline: float) -> proof.ProtectedCatalog | None:
        return self.value


class WitnessFixture:
    def __init__(self, value: proof.VerifiedSubject | None) -> None:
        self.value = value
        self.challenges: list[str] = []
        self.previously_signed: proof.VerifiedSubject | None = None

    def read_complete(
        self, catalog: proof.ProtectedCatalog, challenge: str, deadline: float
    ) -> proof.VerifiedSubject | None:
        self.challenges.append(challenge)
        if self.previously_signed is not None:
            return self.previously_signed
        return replace(self.value, challenge=challenge) if self.value is not None else None


class SubjectExclusionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.subject = proof.Subject(
            proof.REPOSITORY,
            12,
            42,
            "TEST_PR",
            "renovate/new-lock",
            "a" * 40,
            "b" * 40,
            "c" * 40,
            100,
            1,
        )
        self.route = proof.Route(
            20,
            proof.CI_PATH,
            "e" * 64,
            "f" * 40,
            "BoxFerry dependency admission v2 / Exact dependency receipt v2",
            f"boxferry admission v2/pr/{'f' * 40}/42",
        )
        self.queue = replace(self.route, status_context=f"boxferry admission v2/queue/{'f' * 40}")
        birth = datetime(2030, 1, 1, tzinfo=UTC)
        self.catalog = proof.ProtectedCatalog(
            self.subject,
            "d" * 40,
            "1" * 64,
            "e" * 40,
            birth,
            "2" * 64,
            proof.LEGACY_BASELINE,
            self.route,
            self.queue,
            "3" * 64,
        )
        self.jobs = (
            proof.Job(30, 40, self.route.waiter_name, "failure"),
            proof.Job(31, 41, proof.GATE, "failure"),
            proof.Job(32, 42, "Cargo tests", "success"),
        )
        self.attempt = proof.Attempt(self.subject, "pull_request", self.route, self.jobs)
        self.unknown_target = proof.Restriction(
            "4" * 64,
            proof.RestrictionKind.AUDITED_LEGACY,
            frozenset(),
            self.catalog.writer_inventory,
        )
        self.older_pr = proof.Restriction(
            "5" * 64,
            proof.RestrictionKind.DENIAL,
            frozenset({proof.Alias(proof.AliasKind.PR, "41")}),
        )
        self.facts = proof.VerifiedSubject(
            challenge="",
            catalog_revision=self.catalog.revision,
            generation=self.catalog.generation,
            subject=self.subject,
            opened_at=birth + timedelta(minutes=2),
            ref_created_at=birth + timedelta(minutes=1),
            routing_since=birth,
            route_baseline=self.catalog.route_baseline,
            writer_inventory=self.catalog.writer_inventory,
            ordinary=self.route,
            queue=self.queue,
            protection=self.catalog.protection,
            lifecycle=("opened",),
            queue_groups=(),
            parent_shas=(self.subject.base, self.subject.head),
            changed_paths=("Cargo.lock",),
            prior_aliases=(),
            attempts=(self.attempt,),
            restrictions=(self.unknown_target, self.older_pr),
        )
        self.reader = CatalogFixture(self.catalog)
        self.witness = WitnessFixture(self.facts)

    def verify(self, subject: proof.Subject | None = None) -> proof.SubjectExclusion:
        return proof.prove_subject_exclusion(
            subject or self.subject,
            self.catalog.generation,
            self.reader,
            self.witness,
            time.monotonic() + 10,
        )

    def test_scoped_positive_and_fresh_identical_reproof(self) -> None:
        first = self.verify()
        self.assertEqual(self.verify(), first)
        self.assertEqual(first.excluded_restrictions, (self.unknown_target.key,))
        self.assertEqual((first.waiter, first.gate), self.jobs[:2])
        self.assertEqual(first.subject, self.subject)
        self.assertEqual(first.generation, self.catalog.generation)
        self.assertEqual(len(set(self.witness.challenges)), 2)
        self.assertEqual(self.facts.restrictions, (self.unknown_target, self.older_pr))

    def test_other_subjects_cannot_reuse_protected_catalog(self) -> None:
        for subject in (
            replace(self.subject, repository="Strukturpiloten/compose-lens"),
            replace(self.subject, repository_id=999),
            replace(self.subject, pr=41),
            replace(self.subject, node="OTHER"),
            replace(self.subject, head="9" * 40),
            replace(self.subject, tested="9" * 40),
            replace(self.subject, base="9" * 40),
            replace(self.subject, ref="renovate/other"),
            replace(self.subject, run=101),
        ):
            with self.subTest(subject=subject), self.assertRaises(proof.Refused):
                self.verify(subject)
        self.assertEqual(self.witness.challenges, [])

    def test_missing_or_replayed_authenticated_reads(self) -> None:
        self.reader.value = None
        with self.assertRaises(proof.Refused):
            self.verify()
        self.reader.value = self.catalog
        self.witness.value = None
        with self.assertRaises(proof.Refused):
            self.verify()
        self.witness.value = self.facts
        self.verify()
        self.witness.previously_signed = replace(
            self.facts,
            challenge=self.witness.challenges[-1],
        )
        with self.assertRaises(proof.Refused):
            self.verify()

    def test_generation_protection_inventory_and_source_drift(self) -> None:
        for changed in (
            replace(self.facts, generation="9" * 64),
            replace(self.facts, catalog_revision="9" * 40),
            replace(self.facts, route_baseline="9" * 40),
            replace(self.facts, protection="9" * 64),
            replace(self.facts, writer_inventory="9" * 64),
            replace(self.facts, ordinary=replace(self.route, caller_digest="9" * 64)),
            replace(self.facts, queue=replace(self.queue, reader="9" * 40)),
            replace(self.facts, subject=replace(self.subject, repository_id=998)),
        ):
            with self.subTest(changed=changed), self.assertRaises(proof.Refused):
                self.witness.value = changed
                self.verify()

    def test_old_ordinary_and_queue_selectors_and_receipt_contexts(self) -> None:
        for route in (
            *(replace(self.route, waiter_name=name) for name in sorted(proof.LEGACY_JOBS)),
            replace(self.route, waiter_name=proof.GATE),
            replace(
                self.route,
                status_context=f"dependency eligibility / ordinary {'f' * 40} pr 42",
            ),
            replace(self.route, status_context="dependency eligibility / fresh 100-1"),
            replace(self.route, status_context="dependency eligibility"),
        ):
            for catalog in (
                replace(self.catalog, ordinary=route),
                replace(self.catalog, queue=route),
            ):
                with self.subTest(catalog=catalog), self.assertRaises(proof.Refused):
                    self.reader.value = catalog
                    self.verify()
        self.assertEqual(self.witness.challenges, [])

    def test_exact_v2_waiter_and_status_route_bindings(self) -> None:
        for catalog in (
            replace(self.catalog, ordinary=replace(self.route, waiter_name="Other new waiter")),
            replace(self.catalog, queue=replace(self.queue, waiter_name=proof.WAITER_LEAF)),
            replace(self.catalog, queue=replace(self.queue, waiter_name=proof.WAITER.lower())),
            replace(self.catalog, queue=replace(self.queue, caller_digest="1" * 64)),
            replace(self.catalog, queue=replace(self.queue, reader="1" * 40)),
            replace(
                self.catalog, queue=replace(self.queue, status_context=self.route.status_context)
            ),
            replace(
                self.catalog, ordinary=replace(self.route, status_context=self.queue.status_context)
            ),
            replace(
                self.catalog,
                ordinary=replace(self.route, status_context=self.route.status_context[:-2] + "042"),
            ),
            replace(
                self.catalog,
                ordinary=replace(self.route, status_context=self.route.status_context[:-2] + "41"),
            ),
            replace(
                self.catalog,
                ordinary=replace(
                    self.route, status_context=f"boxferry admission v2/pr/{'1' * 40}/42"
                ),
            ),
            replace(
                self.catalog,
                queue=replace(self.queue, status_context=f"boxferry admission v2/queue/{'1' * 40}"),
            ),
            replace(
                self.catalog,
                queue=replace(self.queue, status_context=self.queue.status_context.upper()),
            ),
            replace(
                self.catalog,
                queue=replace(self.queue, status_context=f"{self.queue.status_context}/42"),
            ),
        ):
            with self.subTest(catalog=catalog), self.assertRaises(proof.Refused):
                self.reader.value = catalog
                self.verify()
        self.assertEqual(self.witness.challenges, [])
        self.reader.value = self.catalog
        self.witness.value = replace(
            self.facts, attempts=(replace(self.attempt, route=self.queue),)
        )
        with self.assertRaises(proof.Refused):
            self.verify()

    def test_empty_looking_evidence_must_be_a_canonical_empty_tuple(self) -> None:
        for empty in (None, False, [], frozenset(), {}, ""):
            for facts in (
                replace(self.facts, queue_groups=cast(tuple[str, ...], empty)),
                replace(self.facts, prior_aliases=cast(tuple[proof.Alias, ...], empty)),
            ):
                with self.subTest(facts=facts), self.assertRaises(proof.Refused):
                    self.witness.value = facts
                    self.verify()

    def test_challenge_must_be_a_plain_string_with_exact_value(self) -> None:
        for echoed in ("", "1" * 64, WildcardEcho("garbage"), WildcardEcho("2" * 64)):
            self.witness.previously_signed = replace(self.facts, challenge=echoed)
            with (
                self.subTest(echoed=echoed),
                patch.object(proof.secrets, "token_hex", return_value="1a" * 32),
                self.assertRaises(proof.Refused),
            ):
                self.verify()

    def test_noncanonical_record_types_fail_closed(self) -> None:
        self.reader.value = cast(proof.ProtectedCatalog, RecordProxy(self.catalog))
        with self.assertRaises(proof.Refused):
            self.verify()
        self.reader.value = self.catalog
        self.witness.previously_signed = cast(proof.VerifiedSubject, RecordProxy(self.facts))
        with self.assertRaises(proof.Refused):
            self.verify()
        self.witness.previously_signed = None
        for facts in (
            replace(self.facts, subject=cast(proof.Subject, RecordProxy(self.subject))),
            replace(self.facts, queue=cast(proof.Route, RecordProxy(self.queue))),
            replace(self.facts, attempts=(cast(proof.Attempt, RecordProxy(self.attempt)),)),
            replace(
                self.facts,
                attempts=(
                    replace(
                        self.attempt,
                        jobs=(*self.jobs[:2], cast(proof.Job, RecordProxy(self.jobs[2]))),
                    ),
                ),
            ),
            replace(
                self.facts,
                restrictions=(cast(proof.Restriction, RecordProxy(self.unknown_target)),),
            ),
            replace(
                self.facts,
                restrictions=(
                    replace(
                        self.unknown_target, kind=cast(proof.RestrictionKind, "audited-legacy")
                    ),
                ),
            ),
            replace(
                self.facts,
                restrictions=(
                    replace(self.unknown_target, aliases=cast(frozenset[proof.Alias], [])),
                ),
            ),
            replace(self.facts, restrictions=cast(tuple[proof.Restriction, ...], [])),
        ):
            with self.subTest(facts=facts), self.assertRaises(proof.Refused):
                self.witness.value = facts
                self.verify()

    def test_incomplete_or_mixed_history_files_graph_and_attempts(self) -> None:
        for changed in (
            replace(self.facts, opened_at=self.catalog.routing_since - timedelta(days=1)),
            replace(self.facts, lifecycle=("opened", "closed", "reopened")),
            replace(self.facts, lifecycle=("opened", "labeled")),
            replace(self.facts, changed_paths=("Cargo.lock", "Cargo.toml")),
            replace(self.facts, changed_paths=("scripts/install-kubernetes-tools.sh",)),
            replace(self.facts, parent_shas=(self.subject.head, self.subject.base)),
            replace(self.facts, queue_groups=("9" * 40,)),
            replace(self.facts, attempts=()),
            replace(self.facts, attempts=(self.attempt, self.attempt)),
            replace(
                self.facts,
                prior_aliases=(proof.Alias(proof.AliasKind.REF, "renovate/prior"),),
            ),
            replace(self.facts, attempts=(replace(self.attempt, event="merge_group"),)),
            replace(
                self.facts,
                attempts=(replace(self.attempt, subject=replace(self.subject, pr=400)),),
            ),
        ):
            with self.subTest(changed=changed), self.assertRaises(proof.Refused):
                self.witness.value = changed
                self.verify()

    def test_attempt_job_ambiguity_and_unrelated_failure(self) -> None:
        for jobs in (
            self.jobs[:1],
            (*self.jobs[:2], replace(self.jobs[2], check_id=self.jobs[0].check_id)),
            (*self.jobs[:2], replace(self.jobs[2], job_id=self.jobs[1].job_id)),
            (*self.jobs[:2], replace(self.jobs[2], name="Lockfile release age")),
            (*self.jobs[:2], replace(self.jobs[2], name=" Lockfile release age")),
            (*self.jobs[:2], replace(self.jobs[2], name=proof.WAITER.swapcase())),
            (*self.jobs[:2], replace(self.jobs[2], name=proof.WAITER_LEAF)),
            (*self.jobs[:2], replace(self.jobs[2], conclusion="failure")),
            (*self.jobs[:2], replace(self.jobs[2], conclusion="cancelled")),
            (replace(self.jobs[0], conclusion="skipped"), *self.jobs[1:]),
        ):
            with self.subTest(jobs=jobs), self.assertRaises(proof.Refused):
                self.witness.value = replace(
                    self.facts,
                    attempts=(replace(self.attempt, jobs=jobs),),
                )
                self.verify()

    def test_restrictions_never_waive_denial_or_shared_cap(self) -> None:
        for aliases in (
            frozenset(),
            frozenset({proof.Alias(proof.AliasKind.PR, "42")}),
            frozenset({proof.Alias(proof.AliasKind.NODE, self.subject.node)}),
            frozenset({proof.Alias(proof.AliasKind.REF, self.subject.ref)}),
            frozenset({proof.Alias(proof.AliasKind.REF, f"refs/heads/{self.subject.ref}")}),
            frozenset({proof.Alias(proof.AliasKind.HEAD, self.subject.head)}),
            frozenset({proof.Alias(proof.AliasKind.TESTED, self.subject.tested)}),
            frozenset({proof.Alias(proof.AliasKind.TESTED, self.subject.head)}),
            frozenset({proof.Alias(proof.AliasKind.RUN, "100")}),
        ):
            for kind in (proof.RestrictionKind.DENIAL, proof.RestrictionKind.SHARED_CAP):
                row = proof.Restriction("6" * 64, kind, aliases)
                with self.subTest(row=row), self.assertRaises(proof.Refused):
                    self.witness.value = replace(
                        self.facts,
                        restrictions=(*self.facts.restrictions, row),
                    )
                    self.verify()

    def test_legacy_classification_requires_the_exact_reviewed_inventory(self) -> None:
        for inventory in (None, "9" * 64):
            row = replace(self.unknown_target, selector_inventory=inventory)
            self.witness.value = replace(self.facts, restrictions=(row,))
            with self.subTest(row=row), self.assertRaises(proof.Refused):
                self.verify()

    def test_restriction_rows_cannot_ambiguously_reuse_identifiers(self) -> None:
        self.witness.value = replace(
            self.facts,
            restrictions=(
                self.unknown_target,
                replace(self.older_pr, key=self.unknown_target.key),
            ),
        )
        with self.assertRaises(proof.Refused):
            self.verify()

    def test_invalid_or_expired_deadline_fails_before_reads(self) -> None:
        for deadline in (float("inf"), float("nan"), 0.0):
            with self.subTest(deadline=deadline), self.assertRaises(proof.Refused):
                proof.prove_subject_exclusion(
                    self.subject,
                    self.catalog.generation,
                    self.reader,
                    self.witness,
                    deadline,
                )
        self.assertEqual(self.witness.challenges, [])

    def test_witness_reply_after_deadline_is_refused(self) -> None:
        with (
            patch.object(proof.time, "monotonic", side_effect=[100, 100, 100, 111]),
            self.assertRaisesRegex(proof.Refused, "deadline expired"),
        ):
            proof.prove_subject_exclusion(
                self.subject,
                self.catalog.generation,
                self.reader,
                self.witness,
                110,
            )
