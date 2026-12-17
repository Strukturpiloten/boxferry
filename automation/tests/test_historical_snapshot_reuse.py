"""Verify the BoxFerry live-visit evaluator cache through disconnected provider reads."""

from __future__ import annotations

import base64
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
from typing import Any
from unittest.mock import patch

import test_scoped_retry_service as fixture
from test_dependencies import cargo_metadata

from boxferry_ci import dependencies
from boxferry_ci import eligibility as core


class HistoricalSnapshotReuseTests(unittest.TestCase):
    def setUp(self) -> None:
        harness = fixture.ScopedServiceTests()
        harness.setUp()
        self.addCleanup(harness.doCleanups)
        self.harness = harness
        self.provider = harness.api
        self.api = core.GitHub(self.provider.repository, "offline-snapshot-reuse")
        self.graph = harness.graph
        self.now = fixture.CREATED + timedelta(hours=77)
        self.state = {"schema_version": 1, "first_seen": {}}
        self.metadata = self.enterContext(
            patch.object(
                dependencies,
                "fetch_metadata",
                return_value=cargo_metadata("serde", "1.0.228", fixture.CREATED.isoformat()),
            )
        )

    def evaluated(
        self, snapshots: core._HistoricalSnapshots | None = None
    ) -> tuple[dict[str, Any], list[tuple[str, str, int | None]]]:
        before = self.api.requests
        physical = len(self.harness.requests_seen)
        report = core.evaluate(
            self.api, self.graph, self.state, self.now, historical=True, snapshots=snapshots
        )
        reads = self.harness.requests_seen[physical:]
        self.assertEqual(self.api.requests - before, len(reads) + 1)
        self.assertTrue(all(method == "GET" for method, _, _ in reads))
        return report, reads

    def test_only_verified_workflow_bytes_are_reused_and_registry_is_fresh(self) -> None:
        with core.historical_snapshots(self.api, self.graph) as snapshots:
            first, cold = self.evaluated(snapshots)
            self.metadata.return_value = cargo_metadata(
                "serde", "1.0.228", (self.now - timedelta(hours=1)).isoformat()
            )
            second, warm = self.evaluated(snapshots)
            before = self.api.requests
            with self.assertRaisesRegex(core.EligibilityError, "outside its evaluation visit"):
                self.evaluated(snapshots)
            self.assertEqual(self.api.requests, before)

        self.assertEqual(first["status"], "pass")
        self.assertEqual(second["status"], "waiting")
        self.assertEqual(self.metadata.call_count, 2)
        self.assertEqual((len(cold), len(warm)), (46, 15))
        self.assertEqual(
            warm, [entry for entry in cold if "/contents/.github/workflows/" not in entry[1]]
        )
        self.assertEqual(sum(status == 404 for _, _, status in warm), 8)
        self.assertEqual(sum("/contents/Cargo." in path for _, path, _ in warm), 4)
        self.assertEqual(sum("/git/trees/" in path for _, path, _ in warm), 2)
        self.assertEqual(sum("/compare/" in path for _, path, _ in warm), 1)
        self.assertEqual(self.provider.posts, [])

    def test_substituted_inventory_blob_mode_or_omission_refuses_before_content(self) -> None:
        path = f"git/trees/{self.graph.base}?recursive=1"
        original = deepcopy(self.provider.responses[path])
        for mutation in ("blob", "mode", "omit"):
            with self.subTest(mutation=mutation):
                self.provider.responses[path] = deepcopy(original)
                with core.historical_snapshots(self.api, self.graph) as snapshots:
                    self.evaluated(snapshots)
                    tree = self.provider.responses[path]["tree"]
                    row = next(item for item in tree if item["path"] == ".github/workflows/ci.yml")
                    if mutation == "blob":
                        row["sha"] = next(
                            item["sha"]
                            for item in tree
                            if item["path"] == ".github/workflows/dependency-eligibility.yml"
                        )
                    elif mutation == "mode":
                        row["mode"] = "100755"
                    else:
                        tree.remove(row)
                    before = self.api.requests
                    with self.assertRaisesRegex(core.EligibilityError, "inventory changed"):
                        self.evaluated(snapshots)
                    self.assertEqual(self.api.requests - before, 2)

    def test_cold_blob_substitution_is_rejected_by_existing_digest_check(self) -> None:
        path = f"contents/.github/workflows/ci.yml?ref={self.graph.base}"
        response = self.provider.responses[path]
        content = base64.b64decode(response["content"])
        response["content"] = base64.b64encode(b"!" + content[1:]).decode()
        with core.historical_snapshots(self.api, self.graph) as snapshots:
            with self.assertRaisesRegex(core.EligibilityError, "immutable Git blob identity"):
                self.evaluated(snapshots)
            before = self.api.requests
            with self.assertRaisesRegex(core.EligibilityError, "outside its evaluation visit"):
                self.evaluated(snapshots)
            self.assertEqual(self.api.requests, before)

    def test_distinct_graph_or_client_cannot_reuse_one_visit(self) -> None:
        for actual_api, graph in (
            (self.api, replace(self.graph, source_head="a" * 40)),
            (core.GitHub(self.api.repository, "another-offline-writer"), self.graph),
        ):
            with core.historical_snapshots(self.api, self.graph) as snapshots:
                self.evaluated(snapshots)
                before = actual_api.requests
                with self.assertRaisesRegex(core.EligibilityError, "outside its evaluation visit"):
                    core.evaluate(
                        actual_api,
                        graph,
                        self.state,
                        self.now,
                        historical=True,
                        snapshots=snapshots,
                    )
                self.assertEqual(actual_api.requests, before)

    def test_comparison_is_reread_and_cannot_change_the_selected_paths(self) -> None:
        with core.historical_snapshots(self.api, self.graph) as snapshots:
            self.evaluated(snapshots)
            self.provider.responses[fixture.EVALUATION_COMPARISON]["files"] = []
            before = self.api.requests
            with self.assertRaisesRegex(core.EligibilityError, "comparison changed"):
                self.evaluated(snapshots)
            self.assertEqual(self.api.requests - before, 1)

    def test_evaluation_exception_and_normal_close_leave_the_next_visit_cold(self) -> None:
        with core.historical_snapshots(self.api, self.graph) as snapshots:
            self.metadata.side_effect = RuntimeError("offline registry abort after snapshots")
            before = self.api.requests
            with self.assertRaisesRegex(RuntimeError, "offline registry abort"):
                self.evaluated(snapshots)
            self.assertEqual(self.api.requests - before, 47)
            before = self.api.requests
            with self.assertRaisesRegex(core.EligibilityError, "outside its evaluation visit"):
                self.evaluated(snapshots)
            self.assertEqual(self.api.requests, before)
        self.metadata.side_effect = None
        with core.historical_snapshots(self.api, self.graph) as next_visit:
            passed, reads = self.evaluated(next_visit)
        self.assertEqual(passed["status"], "pass")
        self.assertEqual(len(reads), 46)
        before = self.api.requests
        with self.assertRaisesRegex(core.EligibilityError, "outside its evaluation visit"):
            self.evaluated(next_visit)
        self.assertEqual(self.api.requests, before)
        _, uncached = self.evaluated()
        self.assertEqual(len(uncached), 46)
