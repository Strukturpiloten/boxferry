"""Authored inert metadata fixtures for the read-capability acquisition boundary."""

from __future__ import annotations

import ast
import hashlib
import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from typing import Any
from unittest.mock import patch

from boxferry_ci import dependency_snapshots as subject
from boxferry_ci import eligibility, private_api_delta
from boxferry_ci.operational import OperationalError, SnapshotCache

BASE, TESTED = "a" * 40, "b" * 40
OLD, NEW = ".github/workflows/old.yml", ".github/workflows/new.yml"
BODY = b"---\njobs: {check: {runs-on: ubuntu-24.04}}\n"
SHA = hashlib.sha1(
    b"blob " + str(len(BODY)).encode() + b"\0" + BODY, usedforsecurity=False
).hexdigest()
COMPARE = f"compare/{BASE}...{TESTED}?per_page=100"


def tree_digest(rows: list[dict[str, str]]) -> str:
    body = b"".join(
        f"{row['mode'].lstrip('0')} {row['path']}\0".encode() + bytes.fromhex(row["sha"])
        for row in sorted(
            rows, key=lambda row: row["path"] + ("/" if row["type"] == "tree" else "")
        )
    )
    return hashlib.sha1(f"tree {len(body)}\0".encode() + body, usedforsecurity=False).hexdigest()


def saturated_fixture() -> tuple[dict[str, dict[str, Any]], list[str]]:
    def blob(path: str, mode: str = "100644") -> dict[str, str]:
        return {"path": path, "type": "blob", "mode": mode, "sha": SHA}

    additions = [f"new-{index:03}" for index in range(297)]
    before = [blob("delete"), blob("mode"), blob("old"), blob("nested.txt")]
    nested = [blob("é")]
    after = [
        blob("mode", "100755"),
        blob("renamed"),
        blob("nested.txt"),
        {"path": "nested", "type": "tree", "mode": "040000", "sha": tree_digest(nested)},
        *(blob(path) for path in additions),
    ]
    roots = tree_digest(before), tree_digest(after)
    recursive = [*after, {**nested[0], "path": "nested/é"}]
    docs = {
        COMPARE: {
            "url": f"https://api.github.com/repos/Strukturpiloten/boxferry/compare/{BASE}...{TESTED}",
            "base_commit": {"sha": BASE},
            "merge_base_commit": {"sha": BASE},
            "status": "ahead",
            "ahead_by": 1,
            "behind_by": 0,
            "files": [
                *({"filename": path, "status": "added", "sha": SHA} for path in additions),
                {"filename": "mode", "status": "modified", "sha": SHA},
                {"filename": "delete", "status": "removed", "sha": SHA},
                {
                    "filename": "renamed",
                    "previous_filename": "old",
                    "status": "renamed",
                    "sha": SHA,
                },
            ],
        },
        f"git/commits/{BASE}": {"sha": BASE, "tree": {"sha": roots[0]}},
        f"git/trees/{roots[0]}?recursive=1": {"sha": roots[0], "truncated": False, "tree": before},
        f"git/commits/{TESTED}": {"sha": TESTED, "tree": {"sha": roots[1]}},
        f"git/trees/{roots[1]}?recursive=1": {
            "sha": roots[1],
            "truncated": False,
            "tree": recursive,
        },
    }
    return docs, sorted([*additions, "mode", "delete", "old", "renamed", "nested/é"])


class Reads:
    """Only reads: no client, credentials, state, effects or second request budget."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.files = {
            BASE: {OLD: BODY, "Cargo.toml": b"[package]\nname='same'\n"},
            TESTED: {NEW: BODY, "Cargo.toml": b"[package]\nname='same'\n"},
        }

    def json(self, suffix: str) -> dict[str, Any]:
        self.calls.append(suffix)
        if suffix == f"compare/{BASE}...{TESTED}?per_page=100":
            return {
                "merge_base_commit": {"sha": BASE},
                "files": [{"filename": NEW, "previous_filename": OLD}],
            }
        revision = suffix.split("/", 2)[2].split("?", 1)[0]
        return {
            "truncated": False,
            "tree": [
                {"path": path, "type": "blob", "mode": "100755", "sha": SHA}
                for path in self.files[revision]
                if path.endswith(".yml")
            ],
        }

    def regular(self, path: str, revision: str) -> bytes | None:
        self.calls.append(f"file/{revision}/{path}")
        return self.files[revision].get(path)


class DependencySnapshots(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.reads = Reads()
        self.cache = SnapshotCache()

    def materialize(
        self, revision: str = BASE, paths: tuple[str, ...] = (OLD, NEW), *, max_bytes: int = 1024
    ) -> subject.Materialization:
        root = self.root / revision
        root.mkdir(exist_ok=True)
        return subject.materialize(
            revision,
            root,
            paths,
            read_json=self.reads.json,
            read_regular_file=self.reads.regular,
            cache=self.cache,
            lock_paths=("Cargo.lock",),
            max_bytes=max_bytes,
        )

    def test_exact_comparison_rename_and_shared_blob_materialize_only_inert_bytes(self) -> None:
        paths = subject.changed_paths(BASE, TESTED, self.reads.json)
        self.assertEqual(paths, (NEW, OLD))
        with patch("subprocess.Popen", side_effect=AssertionError("candidate execution")):
            base = self.materialize(BASE, paths)
            tested = self.materialize(TESTED, paths)
        self.assertEqual(base.paths, (OLD, "Cargo.toml"))
        self.assertEqual(tested.paths, (NEW, "Cargo.toml"))
        for revision, workflow in ((BASE, OLD), (TESTED, NEW)):
            self.assertEqual((self.root / revision / workflow).read_bytes(), BODY)
            self.assertEqual(
                (self.root / revision / "Cargo.toml").read_bytes(), b"[package]\nname='same'\n"
            )
            self.assertFalse((self.root / revision / workflow).stat().st_mode & 0o111)
        self.assertEqual(base.bytes_written, len(BODY) + len(b"[package]\nname='same'\n"))
        self.assertEqual(self.cache.contents, {SHA: BODY})
        self.assertEqual(
            sum(call.startswith("file/") and call.endswith(".yml") for call in self.reads.calls), 1
        )
        self.assertIn(f"git/trees/{BASE}?recursive=1", self.reads.calls)
        self.assertIn(f"git/trees/{TESTED}?recursive=1", self.reads.calls)

    def test_comparison_refuses_truncation_wrong_merge_base_and_unsafe_rename(self) -> None:
        cases = [
            {"merge_base_commit": {"sha": BASE}, "files": [{}] * 300},
            {"merge_base_commit": {"sha": TESTED}, "files": []},
            {"merge_base_commit": {"sha": BASE}},
            {"merge_base_commit": [], "files": []},
        ]
        for row in (
            {},
            {"filename": None},
            {"filename": ""},
            {"previous_filename": OLD},
            {"filename": NEW, "previous_filename": None},
            {"filename": NEW, "previous_filename": ""},
        ):
            cases.append({"merge_base_commit": {"sha": BASE}, "files": [row]})
        for key in ("filename", "previous_filename"):
            for path in ("../outside", "/outside", "crates/../Cargo.toml", "a\\b", "a/./b"):
                cases.append(
                    {"merge_base_commit": {"sha": BASE}, "files": [{"filename": NEW, key: path}]}
                )
        for document in cases:
            with (
                self.subTest(document=document),
                patch.object(self.reads, "json", return_value=document),
                self.assertRaises(subject.AcquisitionError),
            ):
                subject.changed_paths(BASE, TESTED, self.reads.json)
        with self.assertRaises(subject.AcquisitionError):
            subject.changed_paths("main", TESTED, self.reads.json)
        self.assertEqual(self.reads.calls, [])

    def test_saturated_comparison_uses_only_bound_trees_and_reports_complete_leaf_delta(
        self,
    ) -> None:
        docs, expected = saturated_fixture()
        api = eligibility.GitHub("Strukturpiloten/boxferry", "unused")
        candidate = eligibility.Candidate(BASE, TESTED, 1, "c" * 40, "user", "User", "pull_request")
        with patch.object(api, "get", side_effect=docs.__getitem__) as read:
            self.assertEqual(eligibility.changed_paths(api, candidate), expected)
        self.assertEqual([call.args[0] for call in read.call_args_list], list(docs))
        self.assertEqual(len(expected), 302)
        docs[COMPARE]["files"].pop()
        with patch.object(api, "get", side_effect=docs.__getitem__) as read:
            self.assertEqual(len(eligibility.changed_paths(api, candidate)), 299)
        read.assert_called_once_with(COMPARE)

    def test_reported_copy_source_survives_the_comparison_cap(self) -> None:
        docs, delta = saturated_fixture()
        copied = {
            "filename": "new-000",
            "status": "copied",
            "sha": SHA,
            "previous_filename": "nested.txt",
        }
        files = docs[COMPARE]["files"]
        files[0] = copied
        withheld = files.pop(1)
        api = eligibility.GitHub("Strukturpiloten/boxferry", "unused")
        candidate = eligibility.Candidate(BASE, TESTED, 1, "c" * 40, "user", "User", "pull_request")

        self.assertEqual(len(files), 299)
        expected = {*delta, "nested.txt"}
        with patch.object(api, "get", side_effect=docs.__getitem__) as read:
            self.assertEqual(
                eligibility.changed_paths(api, candidate),
                sorted(expected - {"new-001", "nested/é"}),
            )
        read.assert_called_once_with(COMPARE)

        files.insert(1, withheld)
        self.assertEqual(len(files), 300)
        with patch.object(api, "get", side_effect=docs.__getitem__) as read:
            self.assertEqual(eligibility.changed_paths(api, candidate), sorted(expected))
        self.assertEqual([call.args[0] for call in read.call_args_list], list(docs))

        files[0] = {**copied, "previous_filename": "not-in-base"}
        with (
            patch.object(api, "get", side_effect=docs.__getitem__),
            self.assertRaisesRegex(
                eligibility.EligibilityError, "disagrees with its immutable trees"
            ),
        ):
            eligibility.changed_paths(api, candidate)

    def test_saturated_comparison_refuses_bad_ancestry_or_rows_before_any_tree_read(self) -> None:
        docs, _ = saturated_fixture()
        original = docs[COMPARE]
        for override in (
            {"status": "diverged"},
            {"status": None},
            {"url": None},
            {"url": original["url"].replace(TESTED, "f" * 40)},
            {"behind_by": False},
            {"behind_by": 1},
            {"ahead_by": 0},
            {"base_commit": {"sha": TESTED}},
            {"merge_base_commit": {"sha": TESTED}},
            {"files": [*original["files"], original["files"][0]]},
        ):
            with self.subTest(override=list(override)):
                with patch.object(
                    self.reads, "json", return_value={**original, **override}
                ) as read:
                    with self.assertRaises(subject.AcquisitionError):
                        subject.changed_paths(BASE, TESTED, self.reads.json)
                read.assert_called_once_with(COMPARE)
        for last in (
            None,
            {**original["files"][0]},
            {**original["files"][-1], "filename": "../foreign"},
            {**original["files"][-1], "previous_filename": "../foreign"},
            {**original["files"][-1], "previous_filename": "renamed"},
            {**original["files"][-1], "status": "added"},
            {**original["files"][-1], "sha": "wrong"},
        ):
            with self.subTest(last=last):
                with patch.object(
                    self.reads,
                    "json",
                    return_value={**original, "files": [*original["files"][:-1], last]},
                ) as read:
                    with self.assertRaises(subject.AcquisitionError):
                        subject.changed_paths(BASE, TESTED, self.reads.json)
                read.assert_called_once_with(COMPARE)

    def test_saturated_comparison_refuses_incomplete_or_inconsistent_inventories(self) -> None:
        docs, _ = saturated_fixture()
        last = next(reversed(docs))
        after = docs[last]["tree"]
        for override in (
            {"truncated": True},
            {"truncated": 0},
            {"sha": "f" * 40},
            {"tree": after[:-1]},  # An omitted leaf even with truncated=false.
            {"tree": [row for row in after if row["path"] != "nested"]},
            {"tree": [*after, after[-1]]},
            {"tree": [*after[:-1], {**after[-1], "path": "nested/../escape"}]},
            {"tree": [*after[:-1], {**after[-1], "mode": "160000"}]},
            {"tree": [*after[:-1], {**after[-1], "sha": "f" * 40}]},
        ):
            read = {**docs, last: {**docs[last], **override}}.__getitem__
            with self.subTest(override=list(override)), self.assertRaises(subject.AcquisitionError):
                subject.changed_paths(BASE, TESTED, read)
        with (
            patch.object(subject, "MAX_TREE_ENTRIES", 300),
            self.assertRaisesRegex(subject.AcquisitionError, "incomplete, truncated or unbound"),
        ):
            subject.changed_paths(BASE, TESTED, docs.__getitem__)
        for revision in BASE, TESTED:
            commit = f"git/commits/{revision}"
            for override in ({"sha": "f" * 40}, {"tree": None}, {"tree": {"sha": "branch"}}):
                read = {**docs, commit: {**docs[commit], **override}}.__getitem__
                with (
                    self.subTest(revision=revision, override=override),
                    self.assertRaisesRegex(subject.AcquisitionError, "exact commit"),
                ):
                    subject.changed_paths(BASE, TESTED, read)
        altered = deepcopy(docs)
        for override in (
            {"sha": "f" * 40},
            {"previous_filename": "nested.txt"},
        ):
            altered[COMPARE]["files"][-1] = {**docs[COMPARE]["files"][-1], **override}
            with (
                self.subTest(override=override),
                self.assertRaisesRegex(subject.AcquisitionError, "disagrees"),
            ):
                subject.changed_paths(BASE, TESTED, altered.__getitem__)

    def test_saturated_wrapper_propagates_the_same_budget_refusal_without_retry(self) -> None:
        docs, _ = saturated_fixture()
        api = eligibility.GitHub("Strukturpiloten/boxferry", "unused")
        candidate = eligibility.Candidate(BASE, TESTED, 1, "c" * 40, "user", "User", "pull_request")
        api.requests = 499
        with patch.object(eligibility, "build_opener") as open_api:
            response = open_api.return_value.open.return_value.__enter__.return_value
            response.read.return_value = json.dumps(docs[COMPARE]).encode()
            with self.assertRaisesRegex(
                eligibility.EligibilityError, "metadata request/time budget"
            ):
                eligibility.changed_paths(api, candidate)
        self.assertEqual(open_api.call_count, 1)
        open_api.return_value.open.assert_called_once()
        self.assertEqual(api.requests, 500)

    def test_missing_mismatched_oversize_and_nonregular_promised_blobs_refuse(self) -> None:
        for body in (None, b"tampered", b"x" * (2 * 1024 * 1024 + 1)):
            with self.subTest(body_size=None if body is None else len(body)):
                self.reads.files[BASE] = {} if body is None else {OLD: body}
                with (
                    patch.object(
                        self.reads,
                        "json",
                        return_value={
                            "truncated": False,
                            "tree": [{"path": OLD, "type": "blob", "mode": "100644", "sha": SHA}],
                        },
                    ),
                    self.assertRaises(ValueError),
                ):
                    self.materialize()
                self.assertEqual(list((self.root / BASE).iterdir()), [])
        for mode in ("120000", "160000"):
            with (
                patch.object(
                    self.reads,
                    "json",
                    return_value={
                        "truncated": False,
                        "tree": [{"path": OLD, "type": "blob", "mode": mode, "sha": SHA}],
                    },
                ),
                self.assertRaises(OperationalError),
            ):
                self.materialize()
        with patch.object(self.reads, "json", return_value={"truncated": True, "tree": []}):
            with self.assertRaises(OperationalError):
                self.materialize()

    def test_budget_and_output_parents_fail_before_any_materialization(self) -> None:
        with self.assertRaisesRegex(subject.AcquisitionError, "size budget"):
            self.materialize(max_bytes=1)
        self.assertEqual(list((self.root / BASE).iterdir()), [])
        outside = self.root / "outside"
        outside.mkdir()
        (self.root / BASE / ".github").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(subject.AcquisitionError, "unsafe parent"):
            self.materialize()
        self.assertEqual(list(outside.iterdir()), [])
        with self.assertRaises(subject.AcquisitionError):
            self.materialize(paths=("../Cargo.toml",))

    def test_wrapper_preserves_error_category_and_existing_run_budget(self) -> None:
        api = eligibility.GitHub("Strukturpiloten/boxferry", "unused")
        candidate = eligibility.Candidate(BASE, TESTED, 1, "c" * 40, "user", "User", "pull_request")
        with patch.object(api, "get", return_value={"files": []}):
            with self.assertRaisesRegex(eligibility.EligibilityError, "exact expected base"):
                eligibility.changed_paths(api, candidate)
        with patch.object(api, "get", side_effect=eligibility.EligibilityError("budget exhausted")):
            with self.assertRaisesRegex(eligibility.EligibilityError, "budget exhausted"):
                eligibility.changed_paths(api, candidate)
        self.assertEqual(api.requests, 0)

    def test_snapshot_wrapper_maps_acquisition_failure_without_changing_client_identity(
        self,
    ) -> None:
        api = eligibility.GitHub("Strukturpiloten/boxferry", "unused")
        root = self.root / "wrapper"
        root.mkdir()
        with (
            patch.object(api, "get", side_effect=self.reads.json),
            patch.object(eligibility, "file_bytes", return_value=BODY),
            patch.object(eligibility, "MAX_SNAPSHOT_BYTES", 1),
        ):
            with self.assertRaisesRegex(eligibility.EligibilityError, "size budget"):
                eligibility.snapshot(api, BASE, root, [OLD], self.cache)
        self.assertEqual(list(root.iterdir()), [])

    def test_canonical_blob_extension_preserves_default_ownership_and_safe_paths(self) -> None:
        from boxferry_ci.operational import inventory_blobs

        path = "automation/tool-artifacts.json"
        document = {
            "truncated": False,
            "tree": [
                {"path": path, "type": "blob", "mode": "100644", "sha": SHA},
                {"path": OLD, "type": "blob", "mode": "100644", "sha": SHA},
            ],
        }
        self.assertEqual(inventory_blobs(document), {OLD: SHA})
        self.assertEqual(inventory_blobs(document, extra_paths=(path,)), {path: SHA, OLD: SHA})
        for unsafe in ("", "/absolute", "../escape", "a/./b", "a\\b", "a/../b", "a\0b"):
            with self.subTest(unsafe=unsafe), self.assertRaisesRegex(OperationalError, "unsafe"):
                inventory_blobs(document, extra_paths=(unsafe,))
        duplicate = {"truncated": False, "tree": document["tree"] * 2}
        with self.assertRaisesRegex(OperationalError, "regular immutable blob"):
            inventory_blobs(duplicate, extra_paths=(path,))

    def test_acquisition_module_has_no_service_or_execution_import(self) -> None:
        tree = ast.parse(Path(subject.__file__).read_text())
        imports = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        self.assertEqual(
            imports,
            {
                "__future__",
                "collections.abc",
                "dataclasses",
                "pathlib",
                "typing",
                "git_source",
                "operational",
                "private_api_delta",
            },
        )
        self.assertEqual(
            {
                alias.name
                for node in ast.walk(tree)
                if isinstance(node, ast.Import)
                for alias in node.names
            },
            {"hashlib", "re"},
        )
        contract = ast.parse(Path(private_api_delta.__file__).read_text())
        self.assertEqual(
            {node.module for node in ast.walk(contract) if isinstance(node, ast.ImportFrom)},
            {"__future__", "contracts"},
        )
        self.assertEqual(
            {
                alias.name
                for node in ast.walk(contract)
                if isinstance(node, ast.Import)
                for alias in node.names
            },
            {"hashlib", "re", "tomllib"},
        )


if __name__ == "__main__":
    unittest.main()
