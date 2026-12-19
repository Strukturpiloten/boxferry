"""Acquire inert dependency snapshots using only caller-supplied read capabilities.

No client, credential, state, registry acquisition or policy result crosses this
boundary. The caller owns the empty output directory and the run-wide budget;
base and tested snapshots share the existing immutable-blob cache.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .git_source import INVENTORY
from .operational import (
    MAX_CACHE_BYTES,
    MAX_FILE_BYTES,
    MAX_TREE_ENTRIES,
    PODMAN_LENS_REPOSITORY,
    PODMAN_NATIVE_PINS,
    SnapshotCache,
    inventory_blobs,
    snapshot_paths,
    verify_snapshot_blob,
)
from .private_api_delta import LOCK_PATCH_PATH, PRODUCER_REPOSITORY

ReadJSON = Callable[[str], dict[str, Any]]
ReadRegularFile = Callable[[str, str], bytes | None]
TreeEntries = dict[str, tuple[str, str]]
_COMPARE_FILE_CAP = 300
_TREE_TYPES = {
    "040000": "tree",
    "100644": "blob",
    "100755": "blob",
    "120000": "blob",
    "160000": "commit",
}


class AcquisitionError(ValueError):
    """Unavailable or inconsistent immutable snapshot evidence."""


@dataclass(frozen=True)
class Materialization:
    """Files actually materialized, without an eligibility or policy decision."""

    paths: tuple[str, ...]
    bytes_written: int


class HistoricalSnapshotCache(SnapshotCache):
    """Keep content for two reads of one graph, checking each fresh tree."""

    def __init__(self) -> None:
        super().__init__()
        self._inventories: dict[str, dict[str, tuple[str, str]]] = {}
        self.require_cached = False
        self._optional_bodies: set[str] = set()

    def verify_inventory(self, head: str, tree: dict[str, Any], blobs: dict[str, str]) -> None:
        # inventory_blobs has already checked that every selected row is
        # unique, bounded, and one regular blob at its exact path.
        current = {
            entry["path"]: (entry["mode"], blobs[entry["path"]])
            for entry in tree["tree"]
            if entry["path"] in blobs
        }
        if self._inventories.setdefault(head, current) != current:
            raise AcquisitionError("historical dependency snapshot inventory changed")

    def get(self, sha: str) -> bytes | None:
        data = super().get(sha)
        if data is not None:
            # Reuse the same digest verification as a newly downloaded blob.
            self.put(sha, data)
        elif self.require_cached:
            # The cold reproof reserved no reacquisition for verified blobs.
            raise AcquisitionError("cold retained reproof lost a verified snapshot blob")
        return data

    def put_snapshot_blob(self, sha: str, data: bytes, *, optional: bool) -> None:
        if optional and sha not in self.contents:
            if self.size + len(data) > MAX_CACHE_BYTES:
                verify_snapshot_blob(sha, data)
                return
            self.put(sha, data)
            self._optional_bodies.add(sha)
            return
        if not optional:
            while (
                sha not in self.contents
                and self.size + len(data) > MAX_CACHE_BYTES
                and self._optional_bodies
            ):
                self.size -= len(self.contents.pop(self._optional_bodies.pop()))
            self.keep_required(sha)
        self.put(sha, data)

    def keep_required(self, sha: str) -> None:
        """A blob shared with a required input retains its original cache priority."""
        self._optional_bodies.discard(sha)

    def clear(self) -> None:
        self.contents.clear()
        self.size = 0
        self._inventories.clear()
        self._optional_bodies.clear()


def _revision(value: str) -> None:
    if re.fullmatch(r"[a-f0-9]{40}", value) is None:
        raise AcquisitionError("candidate snapshot requires an exact immutable revision")


def _path(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value.startswith("/")
        or any(part in {"", ".", ".."} for part in value.split("/"))
        or "\\" in value
        or "\0" in value
    ):
        raise AcquisitionError("candidate metadata contains an unsafe repository path")
    return value


def _commit_tree(commit: object, revision: str) -> str:
    tree = (
        commit.get("tree") if isinstance(commit, dict) and commit.get("sha") == revision else None
    )
    sha = tree.get("sha") if isinstance(tree, dict) else None
    if not isinstance(sha, str) or re.fullmatch(r"[a-f0-9]{40}", sha) is None:
        raise AcquisitionError("candidate Git tree does not bind the exact commit")
    return sha


def _verified_tree(
    tree_sha: str, read_json: ReadJSON, *, include_trees: bool = False
) -> TreeEntries:
    """Rebuild each Git tree object from its immediate entries before using any leaves."""
    document = read_json(f"git/trees/{tree_sha}?recursive=1")
    if not isinstance(document, dict):
        raise AcquisitionError("candidate Git tree response is malformed")
    entries = document.get("tree")
    if (
        document.get("sha") != tree_sha
        or document.get("truncated") is not False
        or not isinstance(entries, list)
        or len(entries) > MAX_TREE_ENTRIES
    ):
        raise AcquisitionError("candidate Git tree is incomplete, truncated or unbound")
    objects = {"": tree_sha}
    children: dict[str, list[tuple[bytes, bytes]]] = {}
    leaves = {}
    for row in entries:
        if not isinstance(row, dict):
            raise AcquisitionError("candidate Git tree entry is malformed")
        path = _path(row.get("path"))
        mode, sha = row.get("mode"), row.get("sha")
        if (
            path in leaves
            or path in objects
            or not isinstance(mode, str)
            or mode not in _TREE_TYPES
            or row.get("type") != _TREE_TYPES[mode]
            or not isinstance(sha, str)
            or re.fullmatch(r"[a-f0-9]{40}", sha) is None
        ):
            raise AcquisitionError("candidate Git tree entry is malformed or repeated")
        parent, _, name = path.rpartition("/")
        try:
            encoded = name.encode("utf-8")
        except UnicodeEncodeError as error:
            raise AcquisitionError("candidate Git tree contains an unrepresentable path") from error
        is_tree = mode == "040000"
        key = encoded + (b"/" if is_tree else b"")
        entry = mode.lstrip("0").encode("ascii") + b" " + encoded + b"\0" + bytes.fromhex(sha)
        children.setdefault(parent, []).append((key, entry))
        if is_tree:
            objects[path] = sha
        else:
            leaves[path] = (mode, sha)
    if children.keys() - objects.keys():
        raise AcquisitionError("candidate Git tree is missing an authoritative parent tree")
    for path, expected in objects.items():
        body = b"".join(entry for _, entry in sorted(children.get(path, [])))
        header = f"tree {len(body)}\0".encode("ascii")
        if hashlib.sha1(header + body, usedforsecurity=False).hexdigest() != expected:
            raise AcquisitionError("candidate Git tree does not reconstruct its immutable object")
    if include_trees:
        leaves.update({path: ("040000", sha) for path, sha in objects.items() if path})
    return leaves


def fedora_pin_tree(revision: str, read_json: ReadJSON) -> TreeEntries:
    """Prove one side independently, including whether the canonical pin is absent."""
    _revision(revision)
    return _verified_tree(
        _commit_tree(read_json(f"git/commits/{revision}"), revision), read_json, include_trees=True
    )


def isolated_fedora_pin_change(before: TreeEntries, after: TreeEntries) -> bool:
    """Use two verified trees to prove that only the canonical pin file changed."""
    old, new = before.get(PODMAN_NATIVE_PINS), after.get(PODMAN_NATIVE_PINS)
    changed = {path for path in before.keys() | after.keys() if before.get(path) != after.get(path)}
    return (
        old is not None
        and new is not None
        and old[0] == new[0] == "100644"
        and changed == {PODMAN_NATIVE_PINS, PODMAN_NATIVE_PINS.rpartition("/")[0]}
    )


def _saturated_paths(
    base: str,
    tested: str,
    comparison: dict[str, Any],
    files: list[object],
    read_json: ReadJSON,
) -> tuple[str, ...]:
    base_commit = comparison.get("base_commit")
    ahead = comparison.get("ahead_by")
    # Bind the returned comparison to both revisions. Never follow its URLs.
    url = comparison.get("url")
    if (
        base == tested
        or not isinstance(url, str)
        or not url.endswith(f"/compare/{base}...{tested}")
        or comparison.get("status") != "ahead"
        or type(ahead) is not int
        or ahead <= 0
        or type(comparison.get("behind_by")) is not int
        or comparison["behind_by"] != 0
        or not isinstance(base_commit, dict)
        or base_commit.get("sha") != base
    ):
        raise AcquisitionError(
            "saturated candidate comparison does not establish exact base ancestry"
        )
    rows = {}
    renamed = set()
    for item in files:
        if not isinstance(item, dict):
            raise AcquisitionError("saturated candidate changed-file metadata is malformed")
        path = _path(item.get("filename"))
        status, sha = item.get("status"), item.get("sha")
        has_previous = "previous_filename" in item
        previous = _path(item["previous_filename"]) if has_previous else None
        if (
            path in rows
            or status not in ("added", "removed", "modified", "changed", "renamed", "copied")
            or has_previous != (status in ("renamed", "copied"))
            or previous == path
            or (status == "renamed" and previous in renamed)
            or not isinstance(sha, str)
            or re.fullmatch(r"[a-f0-9]{40}", sha) is None
        ):
            raise AcquisitionError(
                "saturated candidate changed-file metadata is malformed or repeated"
            )
        if status == "renamed":
            renamed.add(previous)
        rows[path] = (status, sha, previous)

    before = _verified_tree(_commit_tree(read_json(f"git/commits/{base}"), base), read_json)
    after = _verified_tree(_commit_tree(read_json(f"git/commits/{tested}"), tested), read_json)
    changed = {path for path in before.keys() | after.keys() if before.get(path) != after.get(path)}
    for path, (status, sha, previous) in rows.items():
        old, new = before.get(path), after.get(path)
        reported = old if status == "removed" else new
        if (
            path not in changed
            or reported is None
            or sha != reported[1]
            or (status == "removed" and new is not None)
            or (status in ("added", "renamed", "copied") and old is not None)
            or (status in ("modified", "changed") and old is None)
            or (previous is not None and previous not in before)
            or (status == "renamed" and previous in after)
        ):
            raise AcquisitionError(
                "saturated candidate comparison disagrees with its immutable trees"
            )
    # A reported copy can name an unchanged source outside the tree delta.
    changed.update(previous for _, _, previous in rows.values() if previous is not None)
    return tuple(sorted(changed))


def changed_paths(base: str, tested: str, read_json: ReadJSON) -> tuple[str, ...]:
    """Bind a complete comparison to the independently trusted base and tested SHA."""
    _revision(base)
    _revision(tested)
    comparison = read_json(f"compare/{base}...{tested}?per_page=100")
    merge_base = comparison.get("merge_base_commit")
    if not isinstance(merge_base, dict) or merge_base.get("sha") != base:
        raise AcquisitionError("candidate comparison does not bind the exact expected base")
    files = comparison.get("files")
    if not isinstance(files, list) or len(files) > _COMPARE_FILE_CAP:
        raise AcquisitionError("candidate changed-file metadata is missing or may be truncated")
    if len(files) == _COMPARE_FILE_CAP:
        return _saturated_paths(base, tested, comparison, files, read_json)
    paths: set[str] = set()
    for item in files:
        if not isinstance(item, dict):
            raise AcquisitionError("candidate changed-file metadata is malformed")
        paths.add(_path(item.get("filename")))
        if "previous_filename" in item:
            paths.add(_path(item["previous_filename"]))
    return tuple(sorted(paths))


def snapshot_inventory(
    tree: dict[str, Any], repository: str | None
) -> tuple[dict[str, str], tuple[str, ...]]:
    extra = (
        (INVENTORY, PODMAN_NATIVE_PINS) if repository == PODMAN_LENS_REPOSITORY else (INVENTORY,)
    )
    if repository == PRODUCER_REPOSITORY:
        extra += (LOCK_PATCH_PATH,)
    return inventory_blobs(tree, extra_paths=extra), extra


def snapshot_selection(
    paths: Sequence[str],
    lock_paths: Sequence[str],
    blobs: dict[str, str],
    extra: Sequence[str],
    *,
    operational: set[str] | None = None,
) -> tuple[set[str], set[str]]:
    manifests = {
        path
        for path in paths
        if path == "Cargo.toml" or re.fullmatch(r"crates/[^/]+/Cargo.toml", path)
    }
    if operational is None:
        operational = snapshot_paths(paths)
    operational.update(snapshot_paths(list(blobs)))
    operational.update(path for path in extra if path in blobs)
    selected = {_path(path) for path in lock_paths} | manifests | {"Cargo.toml"} | operational
    return operational, selected


def materialize(
    head: str,
    destination: Path,
    paths: Sequence[str],
    *,
    read_json: ReadJSON,
    read_regular_file: ReadRegularFile,
    cache: SnapshotCache,
    lock_paths: Sequence[str],
    max_bytes: int,
    repository: str | None = None,
) -> Materialization:
    """Read bounded regular metadata at one exact revision; never execute its bytes."""
    _revision(head)
    validated = tuple(_path(path) for path in paths)
    operational = snapshot_paths(validated)
    # Always acquire the canonical inventory, including unchanged rows. The full
    # tree shares the caller's existing run-wide request/deadline budget.
    optional_locks = (
        set(lock_paths) - {"Cargo.lock"} if isinstance(cache, HistoricalSnapshotCache) else set()
    )
    tree = read_json(f"git/trees/{head}?recursive=1")
    blobs, extra = snapshot_inventory(tree, repository)
    if isinstance(cache, HistoricalSnapshotCache):
        # Locks already belong to the separate, fixed dependency inputs. Do not
        # count them against the existing operational inventory file bound.
        lock_rows = [row for row in tree["tree"] if row["path"] in optional_locks]
        blobs.update(
            inventory_blobs(
                {"truncated": False, "tree": lock_rows}, extra_paths=tuple(optional_locks)
            )
        )
        parents = {
            str(parent)
            for path in optional_locks & blobs.keys()
            for parent in Path(path).parents
            if parent != Path(".")
        }
        seen = set()
        for row in tree["tree"]:
            if row["path"] in parents:
                if row["path"] in seen or (row.get("mode"), row.get("type")) != ("040000", "tree"):
                    raise AcquisitionError("historical optional lock has an unsafe parent")
                seen.add(row["path"])
        if seen != parents:
            raise AcquisitionError("historical optional lock lacks its parent tree")
        cache.verify_inventory(head, tree, blobs)
    operational, selected = snapshot_selection(
        validated, lock_paths, blobs, extra, operational=operational
    )
    pending: dict[str, bytes] = {}
    total = 0
    if (
        repository == PRODUCER_REPOSITORY
        and LOCK_PATCH_PATH in validated
        and LOCK_PATCH_PATH not in blobs
        and read_regular_file(LOCK_PATCH_PATH, head) is not None
    ):
        raise AcquisitionError("private tool lock patch read contradicts its absence from the tree")
    for path in sorted(selected):
        sha = blobs.get(path)
        if path in operational and sha is None:
            continue
        data = cache.get(sha) if sha is not None else None
        if data is None:
            data = read_regular_file(path, head)
            if data is None:
                if sha is not None:
                    raise AcquisitionError(
                        "owned operational blob is missing from its exact snapshot"
                    )
                continue
            if path in optional_locks and sha is None:
                raise AcquisitionError(
                    "historical optional lock contradicts its absence from the tree"
                )
            if not isinstance(data, bytes) or len(data) > MAX_FILE_BYTES:
                raise AcquisitionError("candidate metadata file is not a bounded regular file")
            if sha is not None:
                if isinstance(cache, HistoricalSnapshotCache):
                    cache.put_snapshot_blob(sha, data, optional=path in optional_locks)
                else:
                    cache.put(sha, data)
        elif isinstance(cache, HistoricalSnapshotCache) and path not in optional_locks:
            assert sha is not None
            cache.keep_required(sha)
        total += len(data)
        if total > max_bytes:
            raise AcquisitionError("candidate dependency snapshot exceeds its size budget")
        pending[path] = data
    # Validate every output before writing, including preexisting local symlinks.
    if destination.is_symlink() or not destination.is_dir():
        raise AcquisitionError("dependency snapshot requires an owned regular directory")
    for path in pending:
        target = destination / path
        if target.exists() or target.is_symlink():
            raise AcquisitionError("dependency snapshot output already exists")
        for parent in target.parents:
            if parent == destination:
                break
            if parent.is_symlink() or (parent.exists() and not parent.is_dir()):
                raise AcquisitionError("dependency snapshot output contains an unsafe parent")
    for path, data in pending.items():
        target = destination / path
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as output:
            output.write(data)
    return Materialization(tuple(pending), total)


def validate_pair(
    base: Path,
    tested: Path,
    paths: Sequence[str],
    *,
    repository: str | None = None,
) -> None:
    """Distinguish historical absence from a removed/contradictory current input."""
    before, after = (base / INVENTORY).is_file(), (tested / INVENTORY).is_file()
    if (before and not after) or (INVENTORY in paths and not before and not after):
        raise AcquisitionError("canonical tool inventory is missing from the tested snapshot")
    if repository == PRODUCER_REPOSITORY:
        snapshots = [root / LOCK_PATCH_PATH for root in (base, tested)]
        if LOCK_PATCH_PATH in paths and not any(path.is_file() for path in snapshots):
            raise AcquisitionError(
                "changed private tool lock patch is absent from both exact trees"
            )
        if LOCK_PATCH_PATH not in paths:
            before, after = (path.read_bytes() if path.is_file() else None for path in snapshots)
            if before != after:
                raise AcquisitionError(
                    "private tool lock patch difference is missing from inventory"
                )
