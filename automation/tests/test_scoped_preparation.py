"""Earlier preparation and historical publication through the disconnected REST transport."""

from __future__ import annotations

import json
import os
import unittest
from collections.abc import Callable
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from time import monotonic
from typing import Any
from unittest.mock import patch

import test_admission_job as admission
import test_scoped_retry_service as fixture
from test_dependencies import cargo_metadata
from test_retry_subject_selection import FixtureController

from boxferry_ci import dependencies, recovery, retry_routes
from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_subject as subject
from boxferry_ci import scoped_preparation as prep

S, R, W, R2 = 231, 232, 233, 234
CUTOVER = "a" * 64


class ObservationPort:
    def __init__(self, source: FixtureController, protection: str) -> None:
        self.source = source
        self.protection = protection
        self.cutover = CUTOVER
        self.publishers: dict[ledger.RunScope, prep.Stage] = {}
        self.preparations: dict[ledger.RunScope, prep.DurablePreparation] = {}

    def read_current(
        self,
        birth: subject.Subject,
        publisher: ledger.RunScope,
        stage: prep.Stage,
        target: str,
        challenge: str,
        meter: retry_routes.RequestMeter,
        deadline: float,
    ) -> prep.ProtectedObservation | None:
        meter.charge()
        if (
            self.publishers.get(publisher) is not stage
            or birth != self.source.subject
            or self.source.record is None
            or target != fixture.B
        ):
            return None
        return prep.ProtectedObservation(
            self.source.record,
            replace(self.source.old, challenge=challenge),
            publisher,
            stage,
            self.cutover,
            self.protection,
            ((fixture.B, fixture.P),),
        )

    def confirm_preparation(
        self,
        observation: prep.CompletedObservation,
        challenge: str,
        meter: retry_routes.RequestMeter,
        deadline: float,
    ) -> prep.DurablePreparation | None:
        meter.charge()
        entry = self.preparations.get(observation.observation.publisher)
        if entry is None or entry.commitment != observation.commitment:
            return None
        return replace(entry, challenge=challenge)


class ScopedPreparationTests(unittest.TestCase):
    def setUp(self) -> None:
        harness = fixture.ScopedServiceTests()
        harness.setUp()
        self.addCleanup(harness.doCleanups)
        self.harness = harness
        self.provider = harness.api
        # Reuse the real original waiter/evaluator evidence without the retained
        # fixture's prebuilt preparation or historical pass.
        original, controller = harness.setup_subject(retained=False)
        self.birth = original.birth
        self.scoped = original
        self.provider.responses["git/ref/heads/main"]["object"]["sha"] = fixture.B
        self.provider.responses[f"compare/{fixture.B}...main"] = {"status": "identical"}
        self.provider.responses[f"compare/{fixture.P}...main"] = {"status": "ahead"}
        self.provider.responses[f"compare/{fixture.P}...{fixture.B}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": fixture.P},
        }
        self.provider.responses[f"compare/{fixture.B}...{fixture.ORIGINAL_MERGE}"] = {
            "status": "diverged",
            "merge_base_commit": {"sha": fixture.P},
        }
        self.bypasses = [
            {"actor_type": "OrganizationAdmin", "actor_id": None, "bypass_mode": "always"}
        ]
        self.provider.responses["rulesets/83?includes_parents=true"] = {
            "id": 83,
            "bypass_actors": self.bypasses,
        }
        # Only the historical visit can add a status in this test.
        self.provider.posts.clear()
        self.port = ObservationPort(
            controller,
            retry_routes._digest(
                {
                    "required_ci_binding": recovery.active_queue_protection(self.provider, "main")[
                        1
                    ],
                    "bypass_actors": self.bypasses,
                }
            ),
        )
        self.starts = {
            S: fixture.CREATED + timedelta(hours=75),
            R: fixture.CREATED + timedelta(hours=76),
            W: fixture.CREATED + timedelta(hours=77),
            R2: fixture.CREATED + timedelta(hours=78),
        }
        self.actors: dict[int, dict[str, Any]] = {}
        self.scopes: dict[int, ledger.RunScope] = {}
        for run, stage in (
            (S, prep.Stage.PREPARATION),
            (R, prep.Stage.HISTORICAL),
            (W, prep.Stage.DISPATCH),
            (R2, prep.Stage.HISTORICAL),
        ):
            actor = harness.actor(run, run, self.starts[run], fixture.B)
            self.provider.add(actor)
            self.provider.responses[f"actions/runs/{run}/attempts/1"] = deepcopy(actor)
            self.actors[run] = actor
            scope = replace(controller.writer.scope, caller_sha=fixture.B, run=run)
            self.scopes[run] = scope
            self.port.publishers[scope] = stage
        self.enterContext(
            patch.object(
                dependencies,
                "fetch_metadata",
                return_value=cargo_metadata("serde", "1.0.228", fixture.CREATED.isoformat()),
            )
        )

    def context(self, run: int) -> recovery.ServiceContext:
        return recovery.ServiceContext(
            None,
            {
                "protocol": 1,
                "authority": False,
                "observation_only": True,
                "service_created_at": self.starts[run].isoformat(),
            },
            self.starts[run],
            run,
            1,
            False,
            False,
        )

    def observed_at(self, run: int) -> datetime:
        return self.starts[run] + timedelta(seconds=1)

    def complete(
        self,
        run: int,
        observation: prep.Observation,
        reports: dict[str, Any],
        dependency_state: dict[str, Any],
    ) -> None:
        payload = prep.add_observation(
            {
                "schema": 1,
                "repository": self.provider.repository,
                "workflow_path": core.WORKFLOW_PATH,
                "implementation_revision": fixture.C,
                "run_id": run,
                "run_attempt": 1,
                "observed_at": self.observed_at(run).isoformat(),
                "recovery_frontier": self.context(run).frontier,
                "reports": reports,
                "reruns": {},
                "recoveries": {},
                "dependency_state": dependency_state,
            },
            observation,
        )
        self.provider.add(
            dict(
                self.actors[run],
                status="completed",
                conclusion="success",
                updated_at=(self.starts[run] + timedelta(seconds=2)).isoformat(),
            ),
            payload,
        )
        admission.complete_enrolled_publisher(self.provider, run)
        decoded = core.decode_artifact(self.provider.archives[run + 10000])
        self.assertEqual(prep.read_observation(decoded), observation)
        self.assertEqual(decoded["recoveries"], {})

    def observe(self) -> prep.Observation:
        client = prep.ObservationGitHub(self.provider.repository, "inert")
        started = monotonic()
        observed = prep.observe(
            client, self.port, self.birth, self.context(S), fixture.C, self.observed_at(S)
        )
        self.assertEqual(self.provider.posts, [])
        self.measure(client, started)
        return observed

    def measure(self, api: core.GitHub, started: float) -> None:
        self.assertGreater(api.requests, 0)
        self.assertLessEqual(api.requests, api.request_limit - core.RECEIPT_SERVICE_REQUESTS)
        elapsed = monotonic() - started
        self.assertLess(started + elapsed, api.deadline - core.RECEIPT_SERVICE_SECONDS)

    def observed_archive(self, *, confirm: bool = True) -> prep.Observation:
        observation = self.observe()
        self.complete(S, observation, {}, {"schema_version": 1, "first_seen": {}})
        if confirm:
            # The protected store receives a record outside S and the consumer.
            # Derive it from actual disconnected provider bytes, after success.
            client = prep.ObservationGitHub(self.provider.repository, "inert")
            loaded = prep._load_archive(client, self.birth, S, fixture.C, self.observed_at(R))
            completed = loaded.completed()
            self.assertEqual(completed.observation.publisher, self.scopes[S])
            entry = ledger.Checkpoint(1, "2" * 64, observation.binding.lineage)
            self.port.preparations[self.scopes[S]] = prep.DurablePreparation(
                completed.commitment, "3" * 64, entry
            )
        return observation

    def historical(
        self,
        dependency_state: dict[str, Any] | None = None,
        *,
        run: int = R,
        client: prep.HistoricalGitHub | None = None,
    ) -> prep.HistoricalResult:
        client = client or prep.HistoricalGitHub(self.provider.repository, "inert")
        started = monotonic()
        self.provider.status_clock = self.observed_at(run)
        result = prep.publish_historical(
            client,
            self.port,
            self.birth,
            self.context(run),
            fixture.C,
            self.observed_at(run),
            self.scopes[S],
            {"schema_version": 1, "first_seen": {}}
            if dependency_state is None
            else dependency_state,
        )
        self.measure(client, started)
        return result

    def test_completed_preparation_then_real_historical_pass_then_new_writer(self) -> None:
        prepared = self.observed_archive()
        historical = self.historical()
        assert historical.report is not None and historical.observation is not None
        self.assertEqual(historical.report["status"], "pass")
        self.assertEqual(historical.observation.binding, prepared.binding)
        self.assertEqual(len(self.provider.posts), 1)
        path, posted = self.provider.posts[0]
        self.assertEqual(path, f"statuses/{self.birth.tested}")
        self.assertEqual(
            posted["target_url"], f"https://github.com/{self.birth.repository}/actions/runs/{R}"
        )
        self.complete(
            R,
            historical.observation,
            {self.birth.tested: historical.report},
            historical.dependency_state,
        )
        client = prep.ObservationGitHub(self.provider.repository, "inert")
        started = monotonic()
        receipt = core.verified_candidate_receipt(
            client,
            self.birth.tested,
            fixture.C,
            "main",
            self.observed_at(W),
            expected_base_sha=self.birth.base,
            require_explicit_live_artifact=True,
            require_exact_attempt=True,
            strict_discovery=True,
            admission_context=core.admission_status_name(fixture.C, "pull_request", self.birth.pr),
            admission_source=(self.birth.pr, self.birth.head),
        )
        self.assertIsNotNone(receipt)
        assert receipt is not None
        self.assertEqual(receipt.run_id, R)
        writer = prep.verify_historical(
            client,
            self.port,
            self.birth,
            self.context(W),
            fixture.C,
            self.observed_at(W),
            self.scopes[S],
            receipt,
            dependency_state=historical.dependency_state,
        )
        commitment = writer.commitment.digest
        self.assertTrue(subject._sha(commitment, 64))
        self.measure(client, started)
        self.assertEqual(len(self.provider.posts), 1)
        if destination := os.getenv("BOXFERRY_PREPARATION_FIXTURE_OUTPUT"):
            directory = Path(destination)
            (directory / "preparation.zip").write_bytes(self.provider.archives[S + 10000])
            (directory / "historical.zip").write_bytes(self.provider.archives[R + 10000])
            (directory / "writer.json").write_text(
                json.dumps(
                    {
                        "preparation_run": S,
                        "historical_run": R,
                        "writer": W,
                        "commitment": commitment,
                    },
                    sort_keys=True,
                )
                + "\n",
                encoding="utf-8",
            )
        # Qualify the isolated reproof footprint with a fresh meter, separately
        # from full same-visit dispatch capacity, which this test cannot grant.
        final_client = prep.ObservationGitHub(self.provider.repository, "inert")
        final_started = monotonic()
        reproof = prep.verify_historical(
            final_client,
            self.port,
            self.birth,
            self.context(W),
            fixture.C,
            self.observed_at(W),
            self.scopes[S],
            receipt,
            dependency_state=writer.dependency_state,
            prior=writer,
        )
        self.assertEqual(reproof.commitment, writer.commitment)
        self.measure(final_client, final_started)
        self.port.cutover = "d" * 64
        with self.assertRaisesRegex(recovery.RecoveryRefused, "exact earlier completed scoped"):
            prep.verify_historical(
                prep.ObservationGitHub(self.provider.repository, "inert"),
                self.port,
                self.birth,
                self.context(W),
                fixture.C,
                self.observed_at(W),
                self.scopes[S],
                receipt,
                dependency_state=writer.dependency_state,
                prior=writer,
            )
        self.assertEqual(len(self.provider.posts), 1)

    def test_completed_archive_alone_cannot_publish(self) -> None:
        self.observed_archive(confirm=False)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "does not independently confirm"):
            self.historical()
        self.assertEqual(self.provider.posts, [])

    def test_cutover_or_overlapping_restriction_change_refuses(self) -> None:
        self.observed_archive()
        self.port.cutover = "b" * 64
        with self.assertRaisesRegex(recovery.RecoveryRefused, "preparation is stale"):
            self.historical()
        self.port.cutover = CUTOVER
        self.port.source.old = replace(
            self.port.source.old,
            restrictions=(
                subject.Restriction(
                    "b" * 64, subject.RestrictionKind.SHARED_CAP, frozenset(), None
                ),
            ),
        )
        with self.assertRaisesRegex(subject.Refused, "shared cap intersects"):
            self.historical()
        self.assertEqual(self.provider.posts, [])

    def test_age_or_integrity_failure_cannot_publish(self) -> None:
        self.observed_archive()
        # Feed the real evaluator younger registry metadata. The earlier waiter
        # and completed preparation remain genuine.
        with (
            patch.object(
                dependencies,
                "fetch_metadata",
                return_value=cargo_metadata(
                    "serde", "1.0.228", (self.starts[R] - timedelta(hours=1)).isoformat()
                ),
            ),
            self.assertRaisesRegex(recovery.RecoveryRefusedAfterObservation, "not a pass"),
        ):
            self.historical()
        self.assertEqual(self.provider.posts, [])

    def test_rejects_artifact_substitution_and_overlapping_visits(self) -> None:
        self.observed_archive()
        archive_id = S + 10000
        original_bytes = self.provider.archives[archive_id]
        self.provider.archives[archive_id] += b"modified"
        with self.assertRaisesRegex(core.EligibilityError, "authenticated digest"):
            self.historical()
        self.provider.archives[archive_id] = original_bytes
        # S completes at exactly R's provider start despite different run IDs.
        publisher = self.provider.responses[f"actions/runs/{S}"]
        publisher["updated_at"] = self.starts[R].isoformat()
        self.provider.responses[f"actions/runs/{S}/attempts/1"] = deepcopy(publisher)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "did not complete before"):
            self.historical()
        self.assertEqual(self.provider.posts, [])

    def test_inert_observer_and_wrong_owner(self) -> None:
        client = prep.ObservationGitHub(self.provider.repository, "inert")
        with self.assertRaisesRegex(recovery.RecoveryRefused, "read-only"):
            client.post(f"statuses/{self.birth.tested}", {})
        self.port.publishers.clear()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "ownership is unavailable"):
            prep.observe(
                client, self.port, self.birth, self.context(S), fixture.C, self.observed_at(S)
            )
        self.assertEqual(self.provider.posts, [])

    def test_second_real_historical_visit_reuses_first_completed_url(self) -> None:
        self.observed_archive()
        historical = self.historical()
        assert historical.observation is not None and historical.report is not None
        self.complete(
            R,
            historical.observation,
            {self.birth.tested: historical.report},
            historical.dependency_state,
        )
        path = f"commits/{self.birth.tested}/statuses?per_page=100"
        original_page = deepcopy(self.provider.responses[path])
        reused = self.historical(historical.dependency_state, run=R2)
        self.assertIsNone(reused.observation)
        self.assertIsNone(reused.report)
        assert reused.reused is not None
        self.assertEqual(reused.reused.observation.publisher.run, R)
        self.assertEqual(self.provider.responses[path], original_page)
        self.assertEqual(len(self.provider.posts), 1)

    def test_active_or_unlinked_historical_receipt_cannot_be_shadowed(self) -> None:
        self.observed_archive()
        historical = self.historical()
        assert historical.observation is not None and historical.report is not None
        with self.assertRaisesRegex(
            recovery.RecoveryRefusedAfterObservation, "publisher remains active"
        ):
            self.historical(historical.dependency_state, run=R2)
        mismatched = replace(historical.observation, preparation="8" * 64)
        self.complete(
            R, mismatched, {self.birth.tested: historical.report}, historical.dependency_state
        )
        with self.assertRaisesRegex(
            recovery.RecoveryRefusedAfterObservation, "exact earlier preparation"
        ):
            self.historical(historical.dependency_state, run=R2)
        omitted = core.decode_artifact(self.provider.archives[R + 10000])
        del omitted[prep.ARCHIVE_FIELD]
        completed_run = self.provider.responses[f"actions/runs/{R}"]
        self.provider.add(completed_run, omitted)
        admission.complete_enrolled_publisher(self.provider, R)
        with self.assertRaisesRegex(
            recovery.RecoveryRefusedAfterObservation, "no scoped preparation"
        ):
            self.historical(historical.dependency_state, run=R2)
        self.assertEqual(len(self.provider.posts), 1)

    def test_rejects_mismatched_preparation_reader(self) -> None:
        self.observed_archive()
        self.scopes[S] = replace(self.scopes[S], implementation="7" * 40)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "does not use admitted A"):
            self.historical()
        self.assertEqual(self.provider.posts, [])

    def test_first_seen_survives_late_page_timeout_and_unconfirmed_publication(self) -> None:
        self.observed_archive()
        no_date = json.loads(cargo_metadata("serde", "1.0.228", fixture.CREATED.isoformat()))
        no_date["version"]["created_at"] = None
        with (
            patch.object(dependencies, "fetch_metadata", return_value=json.dumps(no_date).encode()),
            self.assertRaisesRegex(
                recovery.RecoveryRefusedAfterObservation, "not a pass"
            ) as waiting,
        ):
            self.historical()
        state = waiting.exception.dependency_state
        self.assertEqual(len(state["first_seen"]), 1)
        path = f"commits/{self.birth.tested}/statuses?per_page=100"
        evaluate = core.evaluate

        def switch_protection(
            api: core.GitHub,
            candidate: core.Candidate,
            state: dict[str, Any],
            now: datetime,
            *,
            historical: bool = False,
        ) -> dict[str, Any]:
            report = evaluate(api, candidate, state, now, historical=historical)
            self.provider.responses["rulesets/83?includes_parents=true"]["bypass_actors"] = []
            return report

        with (
            patch.object(core, "evaluate", side_effect=switch_protection),
            self.assertRaisesRegex(
                recovery.RecoveryRefusedAfterObservation, "authority changed"
            ) as changed,
        ):
            self.historical(state)
        self.assertEqual(changed.exception.dependency_state, state)
        self.provider.responses["rulesets/83?includes_parents=true"]["bypass_actors"] = (
            self.bypasses
        )
        self.assertEqual(self.provider.posts, [])
        for fault in ("race", "deadline", "unconfirmed"):
            with self.subTest(fault=fault):
                client = prep.HistoricalGitHub(self.provider.repository, "inert")
                items = client.items
                reads = 0

                def status_page(
                    suffix: str,
                    original: Callable[[str], list[dict[str, Any]]] = items,
                    failure: str = fault,
                ) -> list[dict[str, Any]]:
                    nonlocal reads
                    result = original(suffix)
                    if suffix != path:
                        return result
                    reads += 1
                    if reads == 2 and failure == "deadline":
                        raise core.ClippedSocketTimeout("fixture clipped final status read")
                    if (reads == 2 and failure == "race") or (
                        reads == 3 and failure == "unconfirmed"
                    ):
                        return []
                    return result

                expected = (
                    recovery.RecoveryProofDeferred
                    if fault == "deadline"
                    else recovery.RecoveryRefusedAfterObservation
                )
                with (
                    patch.object(client, "items", side_effect=status_page),
                    self.assertRaises(expected) as result,
                ):
                    self.historical(state, client=client)
                self.assertEqual(result.exception.dependency_state, state)
                self.assertIsNot(
                    result.exception.dependency_state["first_seen"], state["first_seen"]
                )
                self.assertEqual(len(self.provider.posts), int(fault == "unconfirmed"))

    def test_verified_reader_contains_decoder_and_refuses_substitution_or_omission(self) -> None:
        path = "automation/src/boxferry_ci/eligibility_state.py"
        self.assertIn(path, recovery.READER_CLOSURE)
        root = Path(__file__).resolve().parents[2]
        original = {name: (root / name).read_bytes() for name in recovery.READER_CLOSURE}
        for substituted in (None, original[path] + b"\n# substituted decoder\n"):
            with self.subTest(substituted=substituted is not None):
                changed = dict(original)
                if substituted is None:
                    del changed[path]
                else:
                    changed[path] = substituted
                self.provider.files(fixture.C, changed)
                with self.assertRaisesRegex(
                    recovery.RecoveryRefused, "tracked file|immutable reader closure"
                ):
                    self.observe()
                self.assertEqual(self.provider.posts, [])

    def test_archive_decoder_requires_complete_exact_observation(self) -> None:
        self.observed_archive()
        original = core.decode_artifact(self.provider.archives[S + 10000])
        for key in ("lineage", "cutover", "protection"):
            with self.subTest(key=key):
                altered = deepcopy(original)
                del altered[prep.ARCHIVE_FIELD]["binding"][key]
                with self.assertRaisesRegex(core.EligibilityError, "observation record"):
                    prep.read_observation(altered)

    def _learn_first_seen(self) -> dict[str, Any]:
        metadata = json.loads(cargo_metadata("serde", "1.0.228", fixture.CREATED.isoformat()))
        metadata["version"]["created_at"] = None
        with (
            patch.object(
                dependencies, "fetch_metadata", return_value=json.dumps(metadata).encode()
            ),
            self.assertRaisesRegex(
                recovery.RecoveryRefusedAfterObservation, "not a pass"
            ) as waiting,
        ):
            self.historical()
        state = waiting.exception.dependency_state
        self.assertEqual(len(state["first_seen"]), 1)
        return state

    def _archive_refused_observation(
        self, run: int, state: dict[str, Any], accepted: dict[str, Any]
    ) -> None:
        # Exercise the observer caller's serialized state contract without
        # authorizing this failed visit as a preparation or historical publisher.
        self.assertEqual(state, accepted)
        self.assertIsNot(state["first_seen"], accepted["first_seen"])
        payload = {
            "schema": 1,
            "repository": self.provider.repository,
            "workflow_path": core.WORKFLOW_PATH,
            "implementation_revision": fixture.C,
            "run_id": run,
            "run_attempt": 1,
            "observed_at": self.observed_at(run).isoformat(),
            "recovery_frontier": self.context(run).frontier,
            "reports": {},
            "reruns": {},
            "recoveries": {},
            "dependency_state": state,
        }
        actor = dict(
            self.actors[run],
            status="completed",
            conclusion="success",
            updated_at=(self.starts[run] + timedelta(seconds=2)).isoformat(),
        )
        self.provider.add(actor, payload)
        archived = core.validate_state(
            core.decode_artifact(self.provider.archives[run + 10000]),
            repository=self.provider.repository,
            run_id=run,
            implementation=fixture.C,
            now=self.observed_at(run),
        )
        self.assertEqual(archived["dependency_state"], accepted)
        self.assertIs(archived["recovery_frontier"]["authority"], False)
        self.assertIs(archived["recovery_frontier"]["observation_only"], True)
        self.assertNotIn(prep.ARCHIVE_FIELD, archived)
        self.assertEqual(archived["reports"], {})
        self.assertEqual(archived["recoveries"], {})

    def test_late_r_observation_port_oserror_defers_with_first_seen(self) -> None:
        self.observed_archive()
        state = self._learn_first_seen()
        read = self.port.read_current
        failure = OSError("fixture protected observation backend interrupted")
        reads = 0

        def late_read(
            birth: subject.Subject,
            publisher: ledger.RunScope,
            stage: prep.Stage,
            target: str,
            challenge: str,
            meter: retry_routes.RequestMeter,
            deadline: float,
        ) -> prep.ProtectedObservation | None:
            nonlocal reads
            facts = read(birth, publisher, stage, target, challenge, meter, deadline)
            reads += 1
            if reads == 2:
                raise failure
            return facts

        with (
            patch.object(self.port, "read_current", side_effect=late_read),
            self.assertRaisesRegex(
                recovery.RecoveryProofDeferred, "protected observation read unavailable"
            ) as deferred,
        ):
            self.historical(state)
        self.assertEqual(reads, 2)
        cause = deferred.exception.__cause__
        assert isinstance(cause, recovery.AccountingPreclaimDeferred)
        self.assertIs(cause.__cause__, failure)
        self._archive_refused_observation(R, deferred.exception.dependency_state, state)
        self.assertEqual(self.provider.posts, [])

    def test_late_w_confirmation_defers_on_io_and_refuses_substituted_entry(self) -> None:
        self.observed_archive()
        state = self._learn_first_seen()
        historical = self.historical(state)
        assert historical.observation is not None and historical.report is not None
        self.complete(
            R,
            historical.observation,
            {self.birth.tested: historical.report},
            historical.dependency_state,
        )
        client = prep.ObservationGitHub(self.provider.repository, "inert")
        receipt = core.verified_candidate_receipt(
            client,
            self.birth.tested,
            fixture.C,
            "main",
            self.observed_at(W),
            expected_base_sha=self.birth.base,
            require_explicit_live_artifact=True,
            require_exact_attempt=True,
            strict_discovery=True,
            admission_context=core.admission_status_name(fixture.C, "pull_request", self.birth.pr),
            admission_source=(self.birth.pr, self.birth.head),
        )
        assert receipt is not None
        writer = prep.verify_historical(
            client,
            self.port,
            self.birth,
            self.context(W),
            fixture.C,
            self.observed_at(W),
            self.scopes[S],
            receipt,
            dependency_state=historical.dependency_state,
        )
        confirm = self.port.confirm_preparation
        failure = OSError("fixture protected preparation backend interrupted")

        def reprove() -> prep.WriterEvidence:
            return prep.verify_historical(
                prep.ObservationGitHub(self.provider.repository, "inert"),
                self.port,
                self.birth,
                self.context(W),
                fixture.C,
                self.observed_at(W),
                self.scopes[S],
                receipt,
                dependency_state=writer.dependency_state,
                prior=writer,
            )

        def unavailable(
            observation: prep.CompletedObservation,
            challenge: str,
            meter: retry_routes.RequestMeter,
            deadline: float,
        ) -> prep.DurablePreparation | None:
            meter.charge()
            raise failure

        with (
            patch.object(self.port, "confirm_preparation", side_effect=unavailable) as read,
            self.assertRaisesRegex(
                recovery.RecoveryProofDeferred, "protected preparation read unavailable"
            ) as deferred,
        ):
            reprove()
        read.assert_called_once()
        cause = deferred.exception.__cause__
        assert isinstance(cause, recovery.AccountingPreclaimDeferred)
        self.assertIs(cause.__cause__, failure)
        self.assertEqual(deferred.exception.dependency_state, state)
        self.assertIsNot(
            deferred.exception.dependency_state["first_seen"], writer.dependency_state["first_seen"]
        )

        def substituted(
            observation: prep.CompletedObservation,
            challenge: str,
            meter: retry_routes.RequestMeter,
            deadline: float,
        ) -> prep.DurablePreparation | None:
            result = confirm(observation, challenge, meter, deadline)
            assert result is not None
            self.assertEqual(result.entry, writer.commitment.preparation_entry)
            return replace(
                result,
                entry=replace(result.entry, sequence=result.entry.sequence + 1, digest="8" * 64),
            )

        with (
            patch.object(self.port, "confirm_preparation", side_effect=substituted) as read,
            self.assertRaisesRegex(
                recovery.RecoveryRefusedAfterObservation, "scoped commitment changed"
            ) as refused,
        ):
            reprove()
        read.assert_called_once()
        self._archive_refused_observation(W, deferred.exception.dependency_state, state)
        self.assertEqual(refused.exception.dependency_state, state)
        self.assertEqual(len(self.provider.posts), 1)
        self.assertEqual(self.provider.posts[0][0], f"statuses/{self.birth.tested}")
