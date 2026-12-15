"""End-to-end inert Git/API snapshot tests; Git and HTTP transports are synthetic."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import socket
import tarfile
import tempfile
import unittest
from collections.abc import Callable, Mapping
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from email.message import Message
from http.client import HTTPResponse
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch
from urllib.error import HTTPError

from boxferry_ci import __main__ as cli
from boxferry_ci import dependencies, eligibility
from boxferry_ci.operational import OperationalError, SnapshotCache

BASE, HEAD = "a" * 40, "b" * 40
REPOSITORY = "Strukturpiloten/boxferry"
NOW = datetime(2026, 11, 3, 12, tzinfo=UTC)
OLD = ".github/workflows/old.yml"
NEW = ".github/workflows/new.yml"
FEATURE = ".devcontainer/devcontainer.json"
LOCK = ".devcontainer/devcontainer-lock.json"
IMAGE = "automation/renovate-runtime.json"
MANIFEST = json.dumps(
    {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "size": 1,
            "digest": "sha256:" + "d" * 64,
        },
        "layers": [],
    },
    separators=(",", ":"),
).encode()
DIGEST = "sha256:" + hashlib.sha256(MANIFEST).hexdigest()


def blob_sha(data: bytes) -> str:
    return hashlib.sha1(
        b"blob " + str(len(data)).encode() + b"\0" + data, usedforsecurity=False
    ).hexdigest()


class SnapshotAPI(eligibility.GitHub):
    def __init__(self, files: dict[str, dict[str, bytes]]) -> None:
        super().__init__(REPOSITORY, "synthetic-token")
        self.files = files
        self.seen: list[str] = []
        self.truncated = False
        self.symlink = False
        self.omit = False

    def get(self, suffix: str) -> dict[str, Any]:
        self.requests += 1
        self.seen.append(suffix)
        if suffix.startswith("compare/"):
            changes = [{"filename": NEW, "previous_filename": OLD}]
            for name, data in self.files[HEAD].items():
                if name != NEW and self.files[BASE].get(name) != data:
                    changes.append({"filename": name})
            return {"merge_base_commit": {"sha": BASE}, "files": changes}
        if suffix.startswith("git/trees/"):
            revision = suffix.split("/", 2)[2].split("?", 1)[0]
            entries = [
                {
                    "path": name,
                    "mode": "120000" if self.symlink and name == IMAGE else "100644",
                    "type": "blob",
                    "sha": blob_sha(data),
                }
                for name, data in self.files[revision].items()
            ]
            return {"tree": entries, "truncated": self.truncated}
        if suffix.startswith("contents/"):
            name, revision = suffix.removeprefix("contents/").split("?ref=", 1)
            data = self.files[revision].get(name)
            if self.omit and name == IMAGE:
                raise eligibility.MissingResource(suffix)
            if data is not None:
                return {
                    "type": "file",
                    "size": len(data),
                    "encoding": "base64",
                    "content": base64.b64encode(data).decode(),
                }
        raise eligibility.MissingResource(suffix)


class OperationalSnapshots(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.repository = self.root / "candidate"
        self.repository.mkdir()
        metadata = {"id": "github-cli", "version": "1.1.0"}
        encoded_metadata = json.dumps(metadata).encode()
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w") as stream:
            member = tarfile.TarInfo("devcontainer-feature.json")
            member.size = len(encoded_metadata)
            stream.addfile(member, io.BytesIO(encoded_metadata))
        config, layer = b"{}", archive.getvalue()

        def digest(content: bytes) -> str:
            return "sha256:" + hashlib.sha256(content).hexdigest()

        manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.devcontainers",
                    "size": len(config),
                    "digest": digest(config),
                },
                "layers": [
                    {
                        "mediaType": "application/vnd.devcontainers.layer.v1+tar",
                        "size": len(layer),
                        "digest": digest(layer),
                    }
                ],
                "annotations": {"dev.containers.metadata": json.dumps(metadata)},
            }
        ).encode()
        self.feature_blobs = {digest(body): body for body in (manifest, config, layer)}
        feature_digest = digest(manifest)
        feature = "ghcr.io/devcontainers/features/github-cli:1.1.0"
        declared = json.dumps({"features": {feature: {"version": "2.103.2"}}}).encode()
        lock = json.dumps(
            {
                "features": {
                    feature: {
                        "version": "1.1.0",
                        "resolved": "ghcr.io/devcontainers/features/github-cli@" + feature_digest,
                        "integrity": feature_digest,
                    }
                }
            }
        ).encode()
        workflow = b"---\njobs:\n  check:\n    runs-on: ubuntu-24.04\n"
        self.files = {
            BASE: {
                OLD: workflow,
                FEATURE: declared,
                LOCK: lock,
                "scripts/exploit.py": b"raise RuntimeError('never execute candidate')\n",
            }
        }
        self.files[HEAD] = deepcopy(self.files[BASE])
        del self.files[HEAD][OLD]
        self.files[HEAD][NEW] = workflow.replace(b"24.04", b"26.04")
        self.files[HEAD][IMAGE] = json.dumps(
            {"image": "ghcr.io/example/tool:1.0.0@" + DIGEST}
        ).encode()
        self.files[HEAD][FEATURE] = declared.replace(b"2.103.2", b"2.104.0")
        self.git_calls: list[tuple[str, ...]] = []
        self.http_calls: list[tuple[str, dict[str, str]]] = []

    def http(self, url: str, headers: Mapping[str, str] | None = None) -> bytes:
        import urllib.error
        from email.message import Message

        values = dict(headers or {})
        self.http_calls.append((url, values))
        if "/token?" in url:
            return b'{"token":"synthetic-pull-token"}'
        if "Authorization" not in values:
            raise urllib.error.HTTPError(url, 401, "anonymous pull", Message(), None)
        if url.rsplit("/", 1)[1] in self.feature_blobs:
            return self.feature_blobs[url.rsplit("/", 1)[1]]
        if url.endswith("/manifests/" + DIGEST):
            return MANIFEST
        raise AssertionError("snapshot test attempted an unexpected metadata endpoint")

    def git(self, root: Path, *args: str) -> bytes | None:
        self.assertEqual(root, self.repository)
        self.git_calls.append(args)
        if args[:3] == ("ls-tree", "-r", "-z"):
            return b"".join(
                b"100644 blob " + blob_sha(data).encode() + b"\t" + name.encode() + b"\0"
                for name, data in sorted(self.files[args[3]].items())
            )
        if args[0] == "show":
            revision, name = args[1].split(":", 1)
            return self.files[revision].get(name)
        raise AssertionError("unexpected Git command")

    def candidate(self) -> eligibility.Candidate:
        return eligibility.Candidate(BASE, HEAD, 17, HEAD, "maintainer", "User", "pull_request")

    def test_cli_git_inventory_reaches_guard_without_candidate_execution(self) -> None:
        output = self.root / "report.json"
        original = dependencies.check_dependencies

        def evaluate(
            base: Path, head: Path, *, state: dict[str, Any] | None = None
        ) -> dict[str, Any]:
            return original(base, head, now=NOW, state=state, fetch_request=self.http)

        with (
            patch.object(cli, "git", side_effect=self.git),
            patch("boxferry_ci.dependencies.check_dependencies", side_effect=evaluate),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            code = cli.main(
                [
                    "dependencies",
                    "--repository-root",
                    str(self.repository),
                    "--base",
                    BASE,
                    "--head",
                    HEAD,
                    "--output",
                    str(output),
                ]
            )
        self.assertEqual(code, 1)
        report = json.loads(output.read_text())
        self.assertEqual(report["status"], "waiting")
        self.assertEqual(
            {item["ecosystem"] for item in report["results"]}, {"oci", "github-runners"}
        )
        self.assertTrue(any(args == ("show", BASE + ":" + OLD) for args in self.git_calls))
        self.assertTrue(any(args == ("show", HEAD + ":" + LOCK) for args in self.git_calls))
        self.assertFalse(any("exploit.py" in " ".join(args) for args in self.git_calls))
        self.assertEqual(len(self.http_calls), 8)

    def test_cli_directory_mode_has_no_author_exemption_or_git_trust_flag(self) -> None:
        roots = {BASE: self.root / "base", HEAD: self.root / "head"}
        for revision, root in roots.items():
            root.mkdir()
            for name, body in self.files[revision].items():
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(body)
        output = self.root / "directory-report.json"
        original = dependencies.check_dependencies

        def evaluate(
            base: Path, head: Path, *, state: dict[str, Any] | None = None
        ) -> dict[str, Any]:
            return original(base, head, now=NOW, state=state, fetch_request=self.http)

        with (
            patch("boxferry_ci.dependencies.check_dependencies", side_effect=evaluate),
            patch.object(
                cli, "git", side_effect=AssertionError("directory mode must not invoke Git")
            ),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            code = cli.main(
                [
                    "dependencies",
                    "--base",
                    str(roots[BASE]),
                    "--head",
                    str(roots[HEAD]),
                    "--output",
                    str(output),
                ]
            )
        self.assertEqual(code, 1)
        report = json.loads(output.read_text())
        self.assertEqual(report["status"], "waiting")
        self.assertFalse(report["first_party_exempt"])

    def test_api_inventory_shares_transport_budget_and_feature_counterparts(self) -> None:
        api = SnapshotAPI(self.files)
        with patch("boxferry_ci.dependencies.fetch_metadata", side_effect=self.http):
            report = eligibility.evaluate(
                api, self.candidate(), {"schema_version": 1, "first_seen": {}}, NOW
            )
        self.assertEqual(report["status"], "waiting")
        self.assertEqual(report["retry_at"], "2026-11-06T12:00:00Z")
        self.assertFalse(report["first_party_exempt"])
        self.assertTrue(any(path.startswith("contents/" + LOCK) for path in api.seen))
        self.assertFalse(any(path.startswith("contents/scripts/exploit.py") for path in api.seen))
        self.assertEqual(api.requests, len(api.seen) + len(self.http_calls))
        self.assertEqual(len(self.http_calls), 8)

    def test_invalid_comparison_never_reaches_dependency_policy_or_registry(self) -> None:
        for document in (
            {"merge_base_commit": {"sha": HEAD}, "files": []},
            {"merge_base_commit": {"sha": BASE}, "files": [{}] * 300},
            {"merge_base_commit": {"sha": BASE}, "files": [{"previous_filename": "../escape"}]},
            {"merge_base_commit": {"sha": BASE}, "files": [{}]},
            {"merge_base_commit": {"sha": BASE}, "files": [{"filename": None}]},
            {"merge_base_commit": {"sha": BASE}, "files": [{"filename": ""}]},
            {"merge_base_commit": {"sha": BASE}, "files": [{"previous_filename": OLD}]},
            {
                "merge_base_commit": {"sha": BASE},
                "files": [
                    {
                        "filename": NEW,
                        "previous_filename": None,
                    }
                ],
            },
        ):
            api = SnapshotAPI(self.files)
            with (
                self.subTest(document=document),
                patch.object(api, "get", return_value=document),
                patch.object(dependencies, "check_dependencies") as policy,
                patch.object(dependencies, "fetch_metadata") as registry,
            ):
                with self.assertRaises(eligibility.EligibilityError):
                    eligibility.evaluate(
                        api, self.candidate(), {"schema_version": 1, "first_seen": {}}, NOW
                    )
                policy.assert_not_called()
                registry.assert_not_called()

    def test_api_existing_selector_reused_and_renamed_is_not_new(self) -> None:
        self.files[HEAD][NEW] = self.files[BASE][OLD]
        self.files[HEAD][".github/workflows/another.yml"] = self.files[BASE][OLD]
        self.files[HEAD].pop(IMAGE)
        api = SnapshotAPI(self.files)
        with patch("boxferry_ci.dependencies.fetch_metadata", side_effect=self.http):
            report = eligibility.evaluate(
                api, self.candidate(), {"schema_version": 1, "first_seen": {}}, NOW
            )
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["results"], [])
        self.assertEqual(len(self.http_calls), 5)
        self.assertFalse(any(path.startswith("contents/" + NEW) for path in api.seen))
        self.assertEqual(sum(path.startswith("git/trees/") for path in api.seen), 2)

    def test_api_tree_truncation_and_owned_symlinks_fail_before_network(self) -> None:
        for field in ("truncated", "symlink", "omit"):
            api = SnapshotAPI(self.files)
            setattr(api, field, True)
            with self.assertRaises(ValueError):
                eligibility.evaluate(
                    api, self.candidate(), {"schema_version": 1, "first_seen": {}}, NOW
                )
        self.assertEqual(self.http_calls, [])

    def test_cli_omitted_owned_blob_is_not_a_false_green(self) -> None:
        real_git = self.git

        def incomplete(root: Path, *args: str) -> bytes | None:
            if args == ("show", HEAD + ":" + IMAGE):
                return None
            return real_git(root, *args)

        with (
            patch.object(cli, "git", side_effect=incomplete),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            code = cli.main(
                [
                    "dependencies",
                    "--repository-root",
                    str(self.repository),
                    "--base",
                    BASE,
                    "--head",
                    HEAD,
                    "--output",
                    str(self.root / "omitted.json"),
                ]
            )
        self.assertEqual(code, 1)
        self.assertEqual(self.http_calls, [])

    def test_snapshot_content_cache_has_immutable_identity_and_memory_bound(self) -> None:
        cache = SnapshotCache()
        data = b"one immutable Git blob"
        with self.assertRaises(OperationalError):
            cache.put("a" * 40, data)
        cache.put(blob_sha(data), data)
        cache.put(blob_sha(data), data)
        self.assertEqual(cache.size, len(data))
        with patch("boxferry_ci.operational.MAX_CACHE_BYTES", len(data)):
            with self.assertRaises(OperationalError):
                cache.put(blob_sha(b"different"), b"different")


if __name__ == "__main__":
    unittest.main()


class InventoryAPI(SnapshotAPI):
    def get(self, suffix: str) -> dict[str, Any]:
        if suffix.startswith("compare/"):
            self.requests += 1
            self.seen.append(suffix)
            base, tested = suffix.removeprefix("compare/").split("?", 1)[0].split("...")
            old_files, new_files = self.files[base], self.files[tested]
            return {
                "merge_base_commit": {"sha": base},
                "files": [
                    {"filename": path}
                    for path in sorted(old_files.keys() | new_files.keys())
                    if old_files.get(path) != new_files.get(path)
                ],
            }
        return super().get(suffix)


class FedoraTreeAPI(InventoryAPI):
    """Supply independently composed immutable tree objects, including leaf modes."""

    def __init__(self, files: dict[str, dict[str, bytes]], repository: str) -> None:
        super().__init__(files)
        self.repository = repository
        self.modes: dict[tuple[str, str], str] = {}
        self.hidden_path: str | None = None
        self.proof_blobs: dict[tuple[str, str], bytes] = {}
        self.absent_proof_blobs: set[tuple[str, str]] = set()
        self.unavailable_proofs: set[str] = set()
        self.reported_path: str | None = None
        self.corrupt_tree = False
        self.trees: dict[str, list[dict[str, str]]] = {}

    def tree(self, revision: str) -> str:
        directories: dict[str, list[dict[str, str]]] = {"": []}
        for path, data in self.files[revision].items():
            if (revision, path) in self.absent_proof_blobs:
                continue
            directory, _, name = path.rpartition("/")
            parent = directory
            while parent not in directories:
                directories[parent] = []
                parent = parent.rpartition("/")[0]
            directories[directory].append(
                {
                    "path": name,
                    "mode": self.modes.get((revision, path), "100644"),
                    "type": "blob",
                    "sha": blob_sha(self.proof_blobs.get((revision, path), data)),
                }
            )
        recursive = []
        for directory in sorted(directories, key=len, reverse=True):
            entries = sorted(
                directories[directory],
                key=lambda row: row["path"] + ("/" if row["type"] == "tree" else ""),
            )
            body = b"".join(
                f"{row['mode'].lstrip('0')} {row['path']}\0".encode() + bytes.fromhex(row["sha"])
                for row in entries
            )
            sha = hashlib.sha1(f"tree {len(body)}\0".encode() + body, usedforsecurity=False)
            recursive.extend(
                {**row, "path": f"{directory}/{row['path']}" if directory else row["path"]}
                for row in entries
            )
            if not directory:
                root = sha.hexdigest()
                self.trees[root] = recursive
                return root
            parent, _, name = directory.rpartition("/")
            directories[parent].append(
                {"path": name, "mode": "040000", "type": "tree", "sha": sha.hexdigest()}
            )
        raise AssertionError("fixture requires a root tree")

    def get(self, suffix: str) -> dict[str, Any]:
        if suffix.startswith("git/commits/"):
            self._charge_request()
            self.seen.append(suffix)
            revision = suffix.removeprefix("git/commits/")
            if revision in self.unavailable_proofs:
                raise eligibility.ServiceUnavailable("fixture tree proof unavailable")
            return {"sha": revision, "tree": {"sha": self.tree(revision)}}
        if suffix.startswith("git/trees/"):
            oid = suffix.removeprefix("git/trees/").split("?", 1)[0]
            if oid in self.trees:
                self._charge_request()
                self.seen.append(suffix)
                tree = self.trees[oid]
                return {
                    "sha": oid,
                    "tree": tree[:-1] if self.corrupt_tree else tree,
                    "truncated": False,
                }
        response = super().get(suffix)
        if suffix.startswith("compare/"):
            if self.reported_path is not None:
                response["files"] = [{"filename": self.reported_path}]
            else:
                response["files"] = [
                    row for row in response["files"] if row["filename"] != self.hidden_path
                ]
        return response


class FedoraAgeSnapshots(unittest.TestCase):
    """Exercise trusted candidate snapshots and the PR/queue age policy together."""

    repository = "Strukturpiloten/podman-lens"
    path = "scripts/native-runtime-pins.sh"
    image = "registry.fedoraproject.org/fedora"
    manifest_url = "https://registry.fedoraproject.org/v2/fedora/manifests/"
    queue = "c" * 40

    def setUp(self) -> None:
        self.old_pins = self.pins("sha256:" + "1" * 64)
        self.manifest = (
            b'{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json",'
            b'"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json",'
            b'"platform":{"os":"linux","architecture":"amd64"},"size":572,"digest":"sha256:'
            + b"3" * 64
            + b'"}]}'
        )
        self.digest = "sha256:" + hashlib.sha256(self.manifest).hexdigest()
        self.new_pins = self.pins(self.digest)
        self.files = {
            BASE: {self.path: self.old_pins},
            HEAD: {self.path: self.new_pins},
            self.queue: {self.path: self.new_pins},
        }
        self.state: dict[str, Any] = {"schema_version": 1, "first_seen": {}}

    def pins(self, digest: str) -> bytes:
        return (
            "#!/usr/bin/env bash\n"
            "readonly PODMAN_NATIVE_RPM_BUILD=6.1.9-1.fc45\n"
            'readonly PODMAN_NATIVE_VERSION="v${PODMAN_NATIVE_RPM_BUILD%%-*}"\n'
            'readonly PODMAN_NATIVE_RPM_RELEASE="${PODMAN_NATIVE_RPM_BUILD#*-}"\n'
            f"readonly PODMAN_NATIVE_RPM_SHA256={'8' * 64}\n"
            f"# renovate: datasource=docker depName={self.image}\n"
            f"readonly PODMAN_NATIVE_BASE_IMAGE={self.image}:45@{digest}\n"
        ).encode()

    def evaluate(
        self,
        *,
        now: datetime = NOW,
        scope: str = "pull_request",
        tested: str = HEAD,
        api: SnapshotAPI | None = None,
        historical: bool = False,
    ) -> dict[str, Any]:
        if api is None:
            api = InventoryAPI(self.files)
            api.repository = self.repository
        candidate = eligibility.Candidate(BASE, tested, 184, HEAD, "renovate[bot]", "Bot", scope)
        return eligibility.evaluate(api, candidate, self.state, now, historical=historical)

    def test_exact_pr_and_queue_waive_only_age_and_verify_each_manifest(self) -> None:
        api = FedoraTreeAPI(self.files, self.repository)
        queued = self.manifest.replace(b'"size":572', b'"size":574')
        queued_digest = "sha256:" + hashlib.sha256(queued).hexdigest()
        self.files[self.queue][self.path] = self.pins(queued_digest)
        for scope, tested, digest, manifest in (
            ("pull_request", HEAD, self.digest, self.manifest),
            ("merge_group", self.queue, queued_digest, queued),
        ):
            with (
                self.subTest(scope=scope),
                patch.object(eligibility, "registry_fetch", return_value=manifest) as fetch,
            ):
                first = self.evaluate(api=api, scope=scope, tested=tested)
                self.assertEqual(first["status"], "pass")
                self.assertEqual(first["base_sha"], BASE)
                self.assertEqual(first["candidate_sha"], tested)
                self.assertEqual(first["source_head_sha"], HEAD)
                self.assertEqual(first["scope"], scope)
                self.assertFalse(first["first_party_exempt"])
                self.assertFalse(first["retry_eligible"])
                self.assertIsNone(first["retry_at"])
                (row,) = first["results"]
                self.assertEqual(row["path"], self.path)
                self.assertEqual(row["integrity"], [digest])
                self.assertEqual(row["age_evidence"], "manifest-first-seen")
                self.assertEqual(row["age_policy"], "podman-fedora-45-digest-only")
                self.assertEqual(
                    row["tag_evidence"], {"reference": self.image + ":45", "digest": digest}
                )
                self.assertIn(
                    "The canonical tag and exact index were verified.", eligibility.summary(first)
                )
                self.assertEqual(row["evidence_at"], "2026-11-03T12:00:00Z")
                self.assertEqual(
                    first["state"]["first_seen"][row["artifact_key"]], row["evidence_at"]
                )
                self.assertEqual(
                    [call.args[1] for call in fetch.call_args_list],
                    [self.manifest_url + digest, self.manifest_url + "45"],
                )
                self.assertEqual(fetch.call_args_list[0].args[2], fetch.call_args_list[1].args[2])
                self.state = first["state"]
                fetch.reset_mock()
                # The digest remains available even when the canonical tag has moved.
                moved = manifest.replace(b'"schemaVersion":2,', b'"schemaVersion":2, ')
                fetch.side_effect = [manifest, moved]
                second = self.evaluate(api=api, scope=scope, tested=tested)
                self.assertEqual(second["status"], "failure")
                (refusal,) = second["results"]
                self.assertNotIn("age_policy", refusal)
                self.assertNotIn("tag_evidence", refusal)
                self.assertEqual(
                    refusal["reason"],
                    "canonical Fedora 45 tag bytes differ from the pinned SHA-256",
                )
                self.assertEqual(second["state"], self.state)
                self.assertEqual(fetch.call_count, 2)

    def test_unavailable_tag_does_not_seed_state_or_reuse_a_digest_only_observation(self) -> None:
        for scope, tested in (("pull_request", HEAD), ("merge_group", self.queue)):
            with self.subTest(scope=scope):
                self.state = {"schema_version": 1, "first_seen": {}}
                api = FedoraTreeAPI(self.files, self.repository)
                unavailable = HTTPError(self.manifest_url + "45", 503, "fixture", Message(), None)
                with patch.object(
                    eligibility, "registry_fetch", side_effect=[self.manifest, unavailable]
                ):
                    missing = self.evaluate(api=api, scope=scope, tested=tested)
                self.assertEqual(missing["status"], "failure")
                self.assertEqual(missing["state"]["first_seen"], {})
                self.assertEqual(
                    missing["results"][0]["reason"],
                    "canonical Fedora 45 tag manifest HTTP status 503",
                )
                self.assertTrue(missing["retry_eligible"])  # Original transient failure policy.
                with patch.object(
                    eligibility, "registry_fetch", return_value=self.manifest
                ) as fetch:
                    old = self.evaluate(scope=scope, tested=tested)
                    fetch.assert_called_once()
                self.assertEqual(old["status"], "waiting")
                self.state = old["state"]
                with patch.object(
                    eligibility, "registry_fetch", side_effect=[self.manifest, unavailable]
                ) as fetch:
                    refusal = self.evaluate(api=api, scope=scope, tested=tested)
                self.assertEqual(refusal["status"], "failure")
                self.assertEqual(refusal["state"], self.state)
                self.assertEqual(fetch.call_count, 2)

    def test_matching_bytes_without_one_linux_amd64_manifest_do_not_qualify(self) -> None:
        original = json.loads(self.manifest)
        media_type = "application/vnd.oci.image.manifest.v1+json"
        non_index = {
            "schemaVersion": 2,
            "mediaType": media_type,
            "config": {"mediaType": media_type, "size": 1, "digest": "sha256:" + "a" * 64},
            "layers": [],
        }
        for manifest in (
            non_index,
            json.loads(self.manifest.replace(b"amd64", b"arm64")),
            {**original, "manifests": original["manifests"] * 2},
        ):
            payload = json.dumps(manifest).encode()
            self.files[HEAD][self.path] = self.pins("sha256:" + hashlib.sha256(payload).hexdigest())
            with (
                self.subTest(manifest=manifest),
                patch.object(eligibility, "registry_fetch", return_value=payload) as fetch,
            ):
                report = self.evaluate(api=FedoraTreeAPI(self.files, self.repository))
                self.assertEqual(report["status"], "failure")
                self.assertEqual(report["state"]["first_seen"], {})
                self.assertNotIn("age_policy", report["results"][0])
                # The tag cannot supply missing index or architecture proof.
                fetch.assert_called_once()

    def test_nonisolated_content_and_unproved_scope_retain_the_delay(self) -> None:
        for control in (
            "companion",
            "hidden companion",
            "RPM change",
            "RPM checksum change",
            "extra comment",
            "file mode",
            "already executable",
            "bad tree hash",
            "historical",
        ):
            for scope, tested in (("pull_request", HEAD), ("merge_group", self.queue)):
                with (
                    self.subTest(control=control, scope=scope),
                    patch.object(
                        eligibility, "registry_fetch", return_value=self.manifest
                    ) as fetch,
                ):
                    files = deepcopy(self.files)
                    api = FedoraTreeAPI(files, self.repository)
                    if control in ("companion", "hidden companion"):
                        files[tested]["Cargo.lock"] = b"# fixture companion\n"
                        if control == "hidden companion":
                            api.hidden_path = "Cargo.lock"
                    if control == "RPM change":
                        files[tested][self.path] = self.new_pins.replace(b"6.1.9-1", b"6.1.9-2")
                    if control == "RPM checksum change":
                        files[tested][self.path] = self.new_pins.replace(b"8" * 64, b"9" * 64)
                    if control == "extra comment":
                        files[tested][self.path] += b"# fixture companion\n"
                    if control in ("file mode", "already executable"):
                        api.modes[tested, self.path] = "100755"
                        if control == "already executable":
                            api.modes[BASE, self.path] = "100755"
                    if control == "bad tree hash":
                        api.corrupt_tree = True
                    report = self.evaluate(
                        api=api, scope=scope, tested=tested, historical=control == "historical"
                    )
                    self.assertEqual(report["status"], "waiting")
                    self.assertEqual(
                        report["results"][0]["reason"], "72-hour operational observation hold"
                    )
                    self.assertNotIn("age_policy", report["results"][0])
                    fetch.assert_called_once()
                    self.assertEqual(fetch.call_args.args[1], self.manifest_url + self.digest)
                    self.assertEqual(
                        any(call.startswith("git/commits/") for call in api.seen),
                        control not in ("companion", "historical"),
                    )

    def test_verified_pin_contradiction_cannot_use_an_old_ordinary_age(self) -> None:
        with patch.object(eligibility, "registry_fetch", return_value=self.manifest):
            self.state = self.evaluate()["state"]
        now = NOW + timedelta(hours=73)
        for scope, tested in (("pull_request", HEAD), ("merge_group", self.queue)):
            with self.subTest(scope=scope), patch.object(eligibility, "registry_fetch") as fetch:
                # Without an optional proof the coherent, mature snapshot can pass normally.
                unavailable = self.evaluate(scope=scope, tested=tested, now=now)
                self.assertEqual(unavailable["status"], "pass")
                self.assertNotIn("tag_evidence", unavailable["results"][0])
                for revision in (BASE, tested):
                    for hidden in (False, True):
                        with self.subTest(revision=revision, hidden=hidden):
                            files = deepcopy(self.files)
                            api = FedoraTreeAPI(files, self.repository)
                            api.proof_blobs[revision, self.path] = self.pins("sha256:" + "f" * 64)
                            if hidden:
                                files[tested]["README.md"] = b"# fixture companion\n"
                                api.hidden_path = "README.md"
                            with self.assertRaisesRegex(
                                eligibility.EligibilityError,
                                "exact Fedora pin snapshot disagrees with verified Git tree",
                            ):
                                self.evaluate(api=api, scope=scope, tested=tested, now=now)
                fetch.assert_not_called()

    def test_one_unavailable_tree_does_not_discard_a_verified_pin_contradiction(self) -> None:
        for scope, tested in (("pull_request", HEAD), ("merge_group", self.queue)):
            for contradicted, unavailable in ((BASE, tested), (tested, BASE)):
                for fault in ("wrong bytes", "absent", "nonregular"):
                    with (
                        self.subTest(scope=scope, contradicted=contradicted, fault=fault),
                        patch.object(eligibility, "registry_fetch") as fetch,
                    ):
                        files = deepcopy(self.files)
                        # The acquired snapshots falsely agree, which would produce an empty pass.
                        verified_pin = files[contradicted][self.path]
                        files[contradicted][self.path] = files[unavailable][self.path]
                        api = FedoraTreeAPI(files, self.repository)
                        api.reported_path = self.path
                        api.unavailable_proofs.add(unavailable)
                        if fault == "wrong bytes":
                            api.proof_blobs[contradicted, self.path] = verified_pin
                        if fault == "absent":
                            api.absent_proof_blobs.add((contradicted, self.path))
                        if fault == "nonregular":
                            api.modes[contradicted, self.path] = "120000"
                        with self.assertRaisesRegex(
                            eligibility.EligibilityError,
                            "exact Fedora pin snapshot disagrees with verified Git tree",
                        ):
                            self.evaluate(api=api, scope=scope, tested=tested)
                        self.assertEqual(
                            [call for call in api.seen if call.startswith("git/commits/")],
                            [f"git/commits/{BASE}"]
                            + ([f"git/commits/{tested}"] if contradicted == tested else []),
                        )
                        fetch.assert_not_called()

            for unavailable in (BASE, tested):
                with (
                    self.subTest(scope=scope, coherent_unavailable=unavailable),
                    patch.object(
                        eligibility, "registry_fetch", return_value=self.manifest
                    ) as fetch,
                ):
                    api = FedoraTreeAPI(self.files, self.repository)
                    api.unavailable_proofs.add(unavailable)
                    report = self.evaluate(api=api, scope=scope, tested=tested)
                    self.assertEqual(report["status"], "waiting")
                    self.assertNotIn("tag_evidence", report["results"][0])
                    self.assertEqual(fetch.call_args.args[1], self.manifest_url + self.digest)
                    self.assertEqual(
                        [call for call in api.seen if call.startswith("git/commits/")],
                        [f"git/commits/{BASE}", f"git/commits/{tested}"],
                    )

    def test_truncated_chunked_tag_body_returns_a_scoped_retryable_failure(self) -> None:
        class FakeSocket:
            def makefile(self, _mode: str) -> io.BytesIO:
                return io.BytesIO(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                    b"Connection: close\r\n\r\n6\r\nhi"
                )

        self.state["first_seen"]["a" * 64] = "2026-11-03T11:00:00Z"
        for scope, tested in (("pull_request", HEAD), ("merge_group", self.queue)):
            api = FedoraTreeAPI(self.files, self.repository)
            response = HTTPResponse(cast(socket.socket, FakeSocket()))
            response.begin()
            with (
                self.subTest(scope=scope),
                patch.object(dependencies.urllib.request, "build_opener") as opener,
            ):
                open_call = opener.return_value.open
                open_call.side_effect = [io.BytesIO(self.manifest), response]
                report = self.evaluate(api=api, scope=scope, tested=tested)
                self.assertEqual(report["status"], "failure")
                self.assertEqual(report["scope"], scope)
                self.assertEqual(report["candidate_sha"], tested)
                self.assertTrue(report["retry_eligible"])
                self.assertEqual(report["retry_at"], "2026-11-03T13:00:00Z")
                self.assertEqual(report["state"], self.state)
                (row,) = report["results"]
                self.assertEqual(
                    row["reason"], "canonical Fedora 45 tag manifest acquisition: IncompleteRead"
                )
                self.assertNotIn("tag_evidence", row)
                self.assertEqual(
                    [call.args[0].full_url for call in open_call.call_args_list],
                    [self.manifest_url + self.digest, self.manifest_url + "45"],
                )
                self.assertTrue(
                    all(call.kwargs["timeout"] == 20 for call in open_call.call_args_list)
                )
                self.assertEqual(api.requests, len(api.seen) + 2)

    def test_mixed_oci_update_retains_both_holds(self) -> None:
        self.files[HEAD][IMAGE] = json.dumps(
            {"image": f"ghcr.io/example/tool:1.0.0@{DIGEST}"}
        ).encode()
        api = FedoraTreeAPI(self.files, self.repository)
        with patch.object(
            eligibility,
            "registry_fetch",
            side_effect=lambda _api, url, _headers: (
                self.manifest if url.startswith(self.manifest_url) else MANIFEST
            ),
        ):
            report = self.evaluate(api=api)
        self.assertEqual(report["status"], "waiting")
        self.assertEqual(
            {row["path"]: row["status"] for row in report["results"]},
            {self.path: "waiting", IMAGE: "waiting"},
        )

    def test_initial_declaration_retains_age_and_unchanged_pin_gets_no_exception(self) -> None:
        self.files[HEAD][self.path] = self.old_pins
        api = FedoraTreeAPI(self.files, self.repository)
        with patch.object(eligibility, "registry_fetch") as fetch:
            self.assertEqual(self.evaluate(api=api)["results"], [])
            fetch.assert_not_called()
        del self.files[BASE][self.path]
        with patch.object(eligibility, "registry_fetch", return_value=self.manifest):
            self.files[HEAD][self.path] = self.new_pins
            initial = self.evaluate(api=api)
        self.assertEqual(initial["status"], "waiting")
        self.assertNotIn("age_policy", initial["results"][0])

    def test_exact_pr_and_queue_hold_matures_at_72_hours(self) -> None:
        api = InventoryAPI(self.files)
        api.repository = self.repository
        with patch.object(eligibility, "registry_fetch", return_value=self.manifest) as fetch:
            report = self.evaluate(api=api)
            fetch.assert_called_once()
            self.assertEqual(
                fetch.call_args.args[1],
                self.manifest_url + self.digest,
            )
            self.assertIn(
                "application/vnd.oci.image.index.v1+json", fetch.call_args.args[2]["Accept"]
            )
            fetch.reset_mock()
            fresh_queue = self.evaluate(scope="merge_group", tested=self.queue)
            fetch.assert_called_once()
        self.assertIn(f"contents/{self.path}?ref={BASE}", api.seen)
        self.assertIn(f"contents/{self.path}?ref={HEAD}", api.seen)
        self.assertEqual(report["candidate_sha"], HEAD)
        self.assertEqual(report["base_sha"], BASE)
        self.assertEqual(report["scope"], "pull_request")
        self.assertEqual(fresh_queue["candidate_sha"], self.queue)
        self.assertEqual(fresh_queue["source_head_sha"], HEAD)
        self.assertEqual(fresh_queue["scope"], "merge_group")
        self.assertEqual(report["status"], "waiting")
        self.assertEqual(fresh_queue["status"], "waiting")
        self.assertEqual(report["results"], fresh_queue["results"])
        result = report["results"][0]
        material = [
            "boxferry-operational-v1",
            "oci",
            "registry.fedoraproject.org",
            "fedora",
            self.digest,
        ]
        key = hashlib.sha256(json.dumps(material, separators=(",", ":")).encode()).hexdigest()
        self.assertEqual(result["artifact_key"], key)
        self.assertEqual(result["name"], self.image)
        self.assertEqual(result["integrity"], [self.digest])
        self.assertEqual(result["age_evidence"], "manifest-first-seen")
        self.assertTrue(result["artifact_immutable"])
        self.assertEqual(report["state"]["first_seen"], {key: "2026-11-03T12:00:00Z"})
        self.assertEqual(report["retry_at"], "2026-11-06T12:00:00Z")
        self.assertTrue(report["retry_eligible"])

        self.state = report["state"]
        boundary = NOW + timedelta(hours=72)
        with patch.object(eligibility, "registry_fetch") as fetch:
            for scope, tested in (("pull_request", HEAD), ("merge_group", self.queue)):
                with self.subTest(scope=scope):
                    before = self.evaluate(
                        now=boundary - timedelta(microseconds=1), scope=scope, tested=tested
                    )
                    self.assertEqual(before["status"], "waiting")
                    mature = self.evaluate(now=boundary, scope=scope, tested=tested)
                    self.assertEqual(mature["status"], "pass")
                    self.assertEqual(mature["results"][0]["artifact_key"], key)
            fetch.assert_not_called()

    def test_replacement_digest_starts_its_own_observation(self) -> None:
        with patch.object(eligibility, "registry_fetch", return_value=self.manifest):
            first = self.evaluate()
        self.state = first["state"]
        replacement = self.manifest.replace(b'"size":572', b'"size":573')
        replacement_digest = "sha256:" + hashlib.sha256(replacement).hexdigest()
        self.files[HEAD][self.path] = self.pins(replacement_digest)
        with patch.object(eligibility, "registry_fetch", return_value=replacement) as fetch:
            report = self.evaluate(now=NOW + timedelta(hours=80))
            fetch.assert_called_once()
        self.assertEqual(report["status"], "waiting")
        self.assertEqual(report["results"][0]["integrity"], [replacement_digest])
        self.assertNotEqual(
            report["results"][0]["artifact_key"], first["results"][0]["artifact_key"]
        )
        self.assertEqual(len(report["state"]["first_seen"]), 2)
        self.assertEqual(report["retry_at"], "2026-11-09T20:00:00Z")

    def test_missing_wrong_or_malformed_manifest_cannot_seed_state(self) -> None:
        api = FedoraTreeAPI(self.files, self.repository)
        missing = HTTPError("https://registry.fedoraproject.org", 404, "missing", Message(), None)
        for label, response, error in (("missing", b"", missing), ("wrong digest", b"{}", None)):
            with (
                self.subTest(label=label),
                patch.object(
                    eligibility, "registry_fetch", return_value=response, side_effect=error
                ),
            ):
                report = self.evaluate(api=api)
                self.assertEqual(report["status"], "failure")
                self.assertEqual(report["state"]["first_seen"], {})
        malformed = self.manifest.replace(b'"schemaVersion":2', b'"schemaVersion":1')
        self.files[HEAD][self.path] = self.pins("sha256:" + hashlib.sha256(malformed).hexdigest())
        with patch.object(eligibility, "registry_fetch", return_value=malformed):
            report = self.evaluate(api=api)
        self.assertEqual(report["status"], "failure")
        self.assertEqual(report["state"]["first_seen"], {})

    def test_malformed_or_future_observation_is_refused(self) -> None:
        api = FedoraTreeAPI(self.files, self.repository)
        with patch.object(eligibility, "registry_fetch", return_value=self.manifest):
            result = self.evaluate(api=api)
        key = result["results"][0]["artifact_key"]
        for observed in ("invalid", "2026-11-04T12:00:00Z"):
            with (
                self.subTest(observed=observed),
                patch.object(eligibility, "registry_fetch") as fetch,
            ):
                self.state["first_seen"][key] = observed
                report = self.evaluate(api=api)
                self.assertEqual(report["status"], "failure")
                fetch.assert_not_called()

    def test_invalid_prior_declaration_cannot_authorize_an_exception(self) -> None:
        for old in (
            self.old_pins.replace(b"fedora:45@", b"fedora:44@"),
            self.pins("sha256:malformed"),
        ):
            self.files[BASE][self.path] = old
            with self.subTest(old=old), patch.object(eligibility, "registry_fetch") as fetch:
                report = self.evaluate(api=FedoraTreeAPI(self.files, self.repository))
                self.assertEqual(report["status"], "failure")
                self.assertEqual(report["state"]["first_seen"], {})
                fetch.assert_not_called()

    def test_candidate_configuration_or_comparison_cannot_remove_coverage(self) -> None:
        class EmptyComparison(InventoryAPI):
            def get(self, suffix: str) -> dict[str, Any]:
                response = super().get(suffix)
                if suffix.startswith("compare/"):
                    response["files"] = []
                return response

        self.files[HEAD][".github/renovate.json"] = b'{"enabled": false}'
        api = EmptyComparison(self.files)
        api.repository = self.repository
        with patch.object(eligibility, "registry_fetch", return_value=self.manifest):
            self.assertEqual(self.evaluate(api=api)["status"], "waiting")
        without_pin = self.new_pins.rsplit(b"readonly PODMAN_NATIVE_BASE_IMAGE=", 1)[0]
        for changed in (
            without_pin,
            self.new_pins.replace(b"fedora:45@", b"fedora:46@"),
            self.new_pins.replace(b"registry.fedoraproject.org", b"registry.example.org"),
            self.new_pins.replace(b"/fedora", b"/other"),
            self.new_pins.replace(self.digest.encode(), b"sha256:malformed"),
            self.new_pins.replace(b"datasource=docker", b"datasource=disabled"),
            self.new_pins + self.new_pins,
            b": <<'FAKE'\n" + self.new_pins + b"FAKE\n",
        ):
            with (
                self.subTest(changed=changed),
                patch.object(eligibility, "registry_fetch") as fetch,
            ):
                self.files[HEAD][self.path] = changed
                self.assertEqual(self.evaluate(api=api)["status"], "failure")
                fetch.assert_not_called()
        self.files[HEAD]["scripts/moved-pins.sh"] = self.files[HEAD].pop(self.path)
        self.files[self.queue] = self.files[HEAD].copy()
        with patch.object(eligibility, "registry_fetch") as fetch:
            self.assertEqual(self.evaluate(api=api)["status"], "failure")
            self.assertEqual(
                self.evaluate(scope="merge_group", tested=self.queue)["status"], "failure"
            )
            fetch.assert_not_called()

    def test_same_digest_at_another_path_does_not_hide_age_for_the_owned_pin(self) -> None:
        other = json.dumps({"image": f"{self.image}:45@{self.digest}"}).encode()
        self.files[BASE][IMAGE] = self.files[HEAD][IMAGE] = other
        with patch.object(eligibility, "registry_fetch", return_value=self.manifest) as fetch:
            report = self.evaluate()
            fetch.assert_called_once()
        self.assertEqual(report["status"], "waiting")
        self.assertEqual(len(report["results"]), 1)
        self.assertEqual(report["results"][0]["path"], self.path)

    def test_other_runtime_pins_and_repositories_are_outside_this_reader(self) -> None:
        self.files[HEAD][self.path] = self.old_pins.replace(b"6.1.9-1", b"6.1.9-2")
        self.files[HEAD]["scripts/kind-vm-image.json"] = b"ignored by this reader"
        with patch.object(eligibility, "registry_fetch") as fetch:
            unchanged = self.evaluate()
            self.assertEqual(unchanged["status"], "pass")
            self.assertEqual(unchanged["results"], [])
            self.files[HEAD][self.path] = self.new_pins
            other = InventoryAPI(self.files)
            report = self.evaluate(api=other)
            self.assertEqual(report["status"], "pass")
            self.assertEqual(report["results"], [])
            self.assertFalse(
                any(self.path in path for path in other.seen if path.startswith("contents/"))
            )
            fetch.assert_not_called()


class GitInventorySnapshots(unittest.TestCase):
    """Exact Git inventory acquisition precedes every metadata/observation effect."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = "automation/tool-artifacts.json"
        self.row = {
            "tool": "git",
            "provider": "kernel.org",
            "currentVersion": "2.49.8",
            "filename": "git-2.49.8.tar.xz",
            "url": "https://www.kernel.org/pub/software/scm/git/git-2.49.8.tar.xz",
            "sha256": "6" * 64,
        }
        self.legacy = json.dumps({"schema": 1, "provenance": {}, "assets": []}).encode()
        self.future = json.dumps(
            {
                "schema": 2,
                "provenance": {},
                "assets": [],
                "sources": [self.row],
            }
        ).encode()
        self.files = {BASE: {self.path: self.legacy}, HEAD: {self.path: self.future}}
        self.metadata = (
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
            + "6" * 64
            + "  git-2.49.8.tar.xz\n"
            "-----BEGIN PGP SIGNATURE-----\n\nZmFrZQ==\n=abcd\n"
            "-----END PGP SIGNATURE-----\n"
        ).encode()

    @staticmethod
    def candidate() -> eligibility.Candidate:
        return eligibility.Candidate(BASE, HEAD, 17, HEAD, "maintainer", "User", "pull_request")

    def evaluate(self, api: SnapshotAPI) -> dict[str, Any]:
        return eligibility.evaluate(
            api, self.candidate(), {"schema_version": 1, "first_seen": {}}, NOW
        )

    def test_initial_introduction_materializes_both_exact_revisions_before_checksum(self) -> None:
        api = InventoryAPI(self.files)
        original = dependencies.check_dependencies

        def inspect(
            base: Path,
            head: Path,
            *,
            now: datetime,
            state: dict[str, Any],
            context: dependencies.DependencyContext,
            fetch: dependencies.Fetch,
            fetch_request: dependencies.FetchRequest,
        ) -> dict[str, Any]:
            self.assertEqual((base / self.path).read_bytes(), self.legacy)
            self.assertEqual((head / self.path).read_bytes(), self.future)
            self.assertEqual(sum(path.startswith("git/trees/") for path in api.seen), 2)
            return original(
                base,
                head,
                now=now,
                state=state,
                context=context,
                fetch=fetch,
                fetch_request=fetch_request,
            )

        with (
            patch.object(dependencies, "check_dependencies", side_effect=inspect),
            patch.object(eligibility, "registry_fetch", return_value=self.metadata) as metadata,
        ):
            result = self.evaluate(api)
        self.assertEqual(result["status"], "waiting")
        self.assertEqual(result["results"][0]["age_evidence"], "artifact-first-seen")
        metadata.assert_called_once_with(
            api, "https://www.kernel.org/pub/software/scm/git/sha256sums.asc"
        )
        for revision in (BASE, HEAD):
            self.assertIn(f"contents/{self.path}?ref={revision}", api.seen)

    def test_unchanged_inventory_is_authenticated_and_reuses_one_content_blob(self) -> None:
        for revision in (BASE, HEAD):
            self.files[revision][self.path] = self.future
            self.files[revision][OLD] = b"---\njobs:\n  check:\n    runs-on: ubuntu-24.04\n"
        self.files[HEAD]["README.md"] = b"irrelevant change\n"
        api = InventoryAPI(self.files)
        original = dependencies.check_dependencies

        def inspect(
            base: Path,
            head: Path,
            *,
            now: datetime,
            state: dict[str, Any],
            context: dependencies.DependencyContext,
            fetch: dependencies.Fetch,
            fetch_request: dependencies.FetchRequest,
        ) -> dict[str, Any]:
            for root in (base, head):
                self.assertEqual((root / self.path).read_bytes(), self.future)
                self.assertEqual((root / OLD).read_bytes(), self.files[BASE][OLD])
                self.assertFalse((root / "README.md").exists())
            return original(
                base,
                head,
                now=now,
                state=state,
                context=context,
                fetch=fetch,
                fetch_request=fetch_request,
            )

        with (
            patch.object(dependencies, "check_dependencies", side_effect=inspect),
            patch.object(eligibility, "registry_fetch") as metadata,
        ):
            self.assertEqual(self.evaluate(api)["status"], "pass")
        metadata.assert_not_called()
        self.assertEqual(sum(path.startswith(f"contents/{self.path}?") for path in api.seen), 1)
        self.assertEqual(sum(path.startswith("git/trees/") for path in api.seen), 2)

    def test_historical_absence_on_both_sides_and_initial_file_addition_are_supported(self) -> None:
        self.files[BASE] = {}
        self.files[HEAD] = {}
        with patch.object(eligibility, "registry_fetch") as metadata:
            self.assertEqual(self.evaluate(InventoryAPI(self.files))["status"], "pass")
        metadata.assert_not_called()
        self.files[HEAD][self.path] = self.future
        with patch.object(eligibility, "registry_fetch", return_value=self.metadata):
            self.assertEqual(self.evaluate(InventoryAPI(self.files))["status"], "waiting")

    def test_removed_or_renamed_canonical_file_and_contradictory_comparison_refuse(self) -> None:
        for renamed in (None, "automation/renamed-tools.json"):
            self.files[HEAD] = {} if renamed is None else {renamed: self.future}
            with (
                self.subTest(renamed=renamed),
                patch.object(eligibility, "registry_fetch") as metadata,
                self.assertRaisesRegex(eligibility.EligibilityError, "canonical tool inventory"),
            ):
                self.evaluate(InventoryAPI(self.files))
            metadata.assert_not_called()
        self.files[BASE] = {}
        self.files[HEAD] = {}
        api = InventoryAPI(self.files)
        original = api.get

        def contradictory(suffix: str) -> dict[str, Any]:
            if suffix.startswith("compare/"):
                return {"merge_base_commit": {"sha": BASE}, "files": [{"filename": self.path}]}
            return original(suffix)

        with (
            patch.object(api, "get", side_effect=contradictory),
            patch.object(eligibility, "registry_fetch") as metadata,
            self.assertRaisesRegex(eligibility.EligibilityError, "canonical tool inventory"),
        ):
            self.evaluate(api)
        metadata.assert_not_called()

    def test_acquisition_failures_never_contact_metadata_or_create_first_seen_state(self) -> None:
        for fault in (
            "missing",
            "tampered",
            "symlink",
            "wrong-sha",
            "truncated",
            "oversized",
            "short-content",
            "encoding",
            "budget",
        ):
            api = InventoryAPI(self.files)
            original = api.get

            def broken(
                suffix: str,
                fault: str = fault,
                read: Callable[[str], dict[str, Any]] = original,
            ) -> dict[str, Any]:
                if fault == "budget":
                    raise eligibility.EligibilityError("existing request/deadline budget exhausted")
                value = read(suffix)
                if suffix == f"git/trees/{HEAD}?recursive=1":
                    if fault == "truncated":
                        value["truncated"] = True
                    entry = next(item for item in value["tree"] if item["path"] == self.path)
                    if fault == "symlink":
                        entry["mode"] = "120000"
                    if fault == "wrong-sha":
                        entry["sha"] = "f" * 40
                if suffix == f"contents/{self.path}?ref={HEAD}":
                    if fault == "missing":
                        raise eligibility.MissingResource(suffix)
                    if fault == "tampered":
                        data = self.future + b" "
                        value.update(size=len(data), content=base64.b64encode(data).decode())
                    if fault == "oversized":
                        value["size"] = 2 * 1024 * 1024 + 1
                    if fault == "short-content":
                        value["size"] += 1
                    if fault == "encoding":
                        value["encoding"] = "none"
                return value

            with (
                self.subTest(fault=fault),
                patch.object(api, "get", side_effect=broken),
                patch.object(eligibility, "registry_fetch") as metadata,
                self.assertRaises(ValueError),
            ):
                self.evaluate(api)
            metadata.assert_not_called()
        api = InventoryAPI(self.files)
        with (
            patch.object(eligibility, "MAX_SNAPSHOT_BYTES", 1),
            patch.object(eligibility, "registry_fetch") as metadata,
            self.assertRaisesRegex(ValueError, "size budget"),
        ):
            self.evaluate(api)
        metadata.assert_not_called()
