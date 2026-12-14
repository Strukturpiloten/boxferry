"""Validate native private comparator receipts without exporting build files or paths."""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from . import locked_semver_inputs as inputs
from .contracts import ContractError
from .runner import RunResult

READBACK = "locked-baseline readback "
REJECTION = "locked-baseline current witness rejected "
RETAINED = "note: retained witness artifacts in "
READBACK_NAME = "locked-baseline-readback.json"
SHA256 = re.compile(r"[a-f0-9]{64}")
RUN_DIR = re.compile(r"run-[A-Za-z0-9]{6}")
LINT = re.compile(r"[a-z0-9_]+")


def require(condition: object, message: str) -> None:
    if not condition:
        raise ContractError(message)


def object_json(text: str) -> dict[str, Any]:
    def unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
        document = dict(items)
        require(len(document) == len(items), "duplicate native evidence field")
        return document

    result = json.loads(text, object_pairs_hook=unique)
    require(isinstance(result, dict), "native evidence is not an object")
    return result


def plain(path: Path, *, directory: bool = False) -> Path:
    require(
        path.resolve(strict=True) == path and (path.is_dir() if directory else path.is_file()),
        "native evidence path is not a plain file or directory",
    )
    return path


def evidence_text(path: Path) -> str:
    with plain(path).open("rb") as stream:
        raw = stream.read(4 * 1024 * 1024 + 1)
    require(len(raw) <= 4 * 1024 * 1024, "native evidence file exceeds its read bound")
    return raw.decode()


def projection(baseline: bytes, root: str) -> bytes:
    return (
        baseline
        + (
            f'\n[[package]]\nname = "{root}"\nversion = "0.0.0"\n'
            f'dependencies = ["{inputs.PACKAGE}"]\n'
        ).encode()
    )


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def readback(row: dict[str, Any], context: str, baseline: bytes) -> Path:
    require(
        row.keys()
        == {"context", "target", "manifest", "original", "derived", "graph", "target_graph"}
        and row["context"] == context
        and row["target"] == inputs.TARGET
        and isinstance(row["manifest"], str)
        and all(
            isinstance(row[key], str) and SHA256.fullmatch(row[key])
            for key in ("original", "derived", "graph", "target_graph")
        )
        and row["original"] == inputs.BASELINE_LOCK_SHA == sha(baseline)
        and row["derived"] == sha(projection(baseline, context)),
        "native baseline graph or projected lock digest differs",
    )
    manifest = Path(row["manifest"])
    require(manifest.is_absolute() and ".." not in manifest.parts, "invalid native manifest path")
    return manifest


def dependency(config: dict[str, Any], source: Path) -> dict[str, Any]:
    deps = config["dependencies"]
    require(isinstance(deps, dict) and len(deps) == 1, "unexpected placeholder dependency set")
    # Witness scripts can alias an actual package to its Rust crate name.
    name, selected = next(iter(deps.items()))
    require(
        isinstance(selected, dict)
        and selected.get("package", name) == inputs.PACKAGE
        and selected.get("path") == str(source),
        "native dependency does not bind the authenticated source",
    )
    return selected


def all_features(manifest: dict[str, Any]) -> set[str]:
    """Mirror the pinned upstream local-project selection of explicit and implicit features."""
    dependencies = dict(manifest.get("dependencies", {}))
    for _, target in sorted(manifest.get("target", {}).items()):
        dependencies.update(target.get("dependencies", {}))
    implicit = {
        name
        for name, value in dependencies.items()
        if isinstance(value, dict) and value.get("optional") is True
    }
    features = manifest.get("features", {})
    suppressed = {
        member[4:]
        for members in features.values()
        for member in members
        if member.startswith("dep:")
    }
    return set(features) | (implicit - suppressed)


def placeholder(manifest: Path, source: Path, *, locked: bool) -> dict[str, Any]:
    config = tomllib.loads(evidence_text(manifest))
    workspace = config.get("workspace", {})
    require(
        config["package"]["name"] == "placeholder"
        and config["package"]["version"] == "0.0.0"
        and workspace.get("resolver") == ("3" if locked else None),
        "native placeholder root or resolver differs",
    )
    dep = dependency(config, source)
    authored = tomllib.loads(evidence_text(source / "Cargo.toml"))
    selected = dep.get("features", [])
    require(
        isinstance(selected, list)
        and all(isinstance(feature, str) for feature in selected)
        and len(selected) == len(set(selected))
        and set(selected) == all_features(authored)
        and dep.get("default-features", True) is True,
        "native placeholder features differ from the selected manifest",
    )
    return authored


Package = tuple[str, str]


def fresh_lock(
    raw: str, root: Package
) -> tuple[dict[Package, str | None], dict[Package, set[Package]]]:
    lock = tomllib.loads(raw)
    require(lock["version"] == 4, "unexpected fresh current lock format")
    checksums: dict[Package, str | None] = {}
    packages = {}
    by_name: dict[str, set[Package]] = {}
    for package in lock["package"]:
        key = package["name"], package["version"]
        require(key not in packages, "duplicate package identity in fresh current lock")
        packages[key] = package
        by_name.setdefault(key[0], set()).add(key)
        if "source" in package:
            require(
                package["source"] == inputs.REGISTRY and SHA256.fullmatch(package["checksum"]),
                "unexpected registry entry in fresh current lock",
            )
            checksums[key] = package["checksum"]
        else:
            checksums[key] = None
    placeholder = ("placeholder", "0.0.0")
    require(
        {key for key, checksum in checksums.items() if checksum is None} == {root, placeholder},
        "fresh current lock does not bind the authenticated package",
    )
    edges = {}
    for key, package in packages.items():
        linked = set()
        for reference in package.get("dependencies", []):
            name, *version = reference.split()
            require(
                len(version) < 2 or version[1:] == [f"({inputs.REGISTRY})"],
                "fresh lock contains an unexpected dependency source",
            )
            options = by_name.get(name, set())
            if version:
                options = {option for option in options if option[1] == version[0]}
            require(len(options) == 1, "fresh lock contains an unresolved or ambiguous edge")
            linked.update(options)
        edges[key] = linked
    require(edges[placeholder] == {root}, "fresh current lock does not bind the generated root")
    pending, reached = [placeholder], set()
    while pending:
        identity = pending.pop()
        if identity not in reached:
            reached.add(identity)
            pending.extend(edges[identity])
    require(reached == packages.keys(), "fresh lock contains packages outside the selected graph")
    return checksums, edges


def registry_digest(cargo_home: Path, key: Package, expected: str) -> str:
    name, version = key
    require(
        re.fullmatch(r"[a-zA-Z0-9_-]+", name) and re.fullmatch(r"[a-zA-Z0-9.+-]+", version),
        "invalid current registry archive identity",
    )
    archives = list(cargo_home.glob(f"registry/cache/*/{name}-{version}.crate"))
    require(len(archives) == 1, "current registry archive evidence unavailable or ambiguous")
    actual = inputs.digest(plain(archives[0]))
    require(actual == expected, "current registry archive checksum differs from the fresh lock")
    return actual


def direct_requirements(manifest: dict[str, Any]) -> dict[tuple[str, str | None, str | None], dict]:
    declared = {}
    for target, section in [(None, manifest), *manifest.get("target", {}).items()]:
        for table, kind in (("dependencies", None), ("build-dependencies", "build")):
            for alias, spec in section.get(table, {}).items():
                declared[alias.replace("-", "_"), kind, target] = (
                    {"version": spec, "package": alias}
                    if isinstance(spec, str)
                    else {"package": alias, **spec}
                )
    return declared


def current_graph(
    metadata: dict[str, Any],
    manifest_path: Path,
    source: Path,
    manifest: dict[str, Any],
    raw: str,
    target_dir: Path,
    cargo_home: Path,
) -> str:
    """Bind the platform-filtered locked resolver edges to the exact fresh lock and archives."""
    root = inputs.PACKAGE, manifest["package"]["version"]
    placeholder = ("placeholder", "0.0.0")
    checksums, lock_edges = fresh_lock(raw, root)
    graph = metadata["resolve"]
    selected = graph["root"]
    packages = {item["id"]: item for item in metadata["packages"]}
    nodes = {item["id"]: item for item in graph["nodes"]}
    require(
        metadata["version"] == 1
        and metadata["workspace_root"] == str(manifest_path.parent)
        and metadata["target_directory"] == str(target_dir)
        and metadata["workspace_members"] == [selected]
        and len(packages) == len(metadata["packages"])
        and len(nodes) == len(graph["nodes"])
        and nodes.keys() <= packages.keys()
        and selected in nodes,
        "offline current metadata context differs from the generated placeholder",
    )
    active = {pk: (packages[pk]["name"], packages[pk]["version"]) for pk in nodes}
    require(
        len(set(active.values())) == len(active)
        and active[selected] == placeholder
        and root in active.values(),
        "offline current metadata does not bind the exact local roots",
    )
    require(
        set(active.values()) <= checksums.keys(),
        "offline current metadata package identity is absent from the fresh lock",
    )
    declarations = direct_requirements(manifest)
    normalized = {}
    for pk, node in nodes.items():
        key = active[pk]
        package = packages[pk]
        expected = checksums[key]
        if key in (placeholder, root):
            path = manifest_path if key == placeholder else source / "Cargo.toml"
            require(
                package["source"] is None and package["manifest_path"] == str(path),
                "offline current metadata local source differs",
            )
        else:
            require(
                package["source"] == inputs.REGISTRY and expected, "unsupported metadata source"
            )
            assert expected is not None
            registry_digest(cargo_home, key, expected)
        features = node["features"]
        require(
            all(isinstance(value, str) for value in features)
            and len(set(features)) == len(features)
            and (key != root or set(features) == all_features(manifest)),
            "offline current metadata feature selection differs",
        )
        links = node["deps"]
        require(
            {edge["pkg"] for edge in links} == set(node["dependencies"])
            and {active[edge["pkg"]] for edge in links} <= lock_edges[key]
            and (key != placeholder or [active[edge["pkg"]] for edge in links] == [root]),
            "offline current metadata edge is absent from the fresh lock",
        )
        identities = set()
        for edge in links:
            versioned = active[edge["pkg"]]
            require(edge["dep_kinds"], "offline metadata edge lacks a kind")
            for kind in edge["dep_kinds"]:
                identity = edge["name"], kind["kind"], kind["target"]
                record = (*identity, *versioned)
                require(record not in identities, "duplicate offline metadata edge")
                identities.add(record)
                if key == root:
                    spec = declarations.get(identity, {})
                    pin = re.fullmatch(
                        r"=\s*(\d+\.\d+\.\d+(?:-[\w.-]+)?)\s*", spec.get("version", "")
                    )
                    require(
                        spec.get("package") == versioned[0]
                        and (pin is None or pin[1] == versioned[1].split("+", 1)[0]),
                        "offline current direct dependency differs from the authenticated manifest",
                    )
        normalized[key] = [expected, sorted(features), sorted(identities, key=repr)]
    pending, reached = [selected], set()
    while pending:
        pk = pending.pop()
        if pk not in reached:
            reached.add(pk)
            pending.extend(nodes[pk]["dependencies"])
    require(
        reached == nodes.keys(), "offline metadata includes packages outside the current closure"
    )
    payload = [(key, normalized[key]) for key in sorted(normalized)]
    return sha(json.dumps([inputs.TARGET, payload], separators=(",", ":")).encode())


Witness = tuple[str, str, str, str]


def key_for(path: Path, root: Path, name: str) -> Witness:
    parts = path.relative_to(root).parts
    require(
        len(parts) == 7
        and parts[0] == "tmp"
        and RUN_DIR.fullmatch(parts[1])
        and parts[2:4] == ("artifacts", inputs.PACKAGE.replace("-", "_"))
        and LINT.fullmatch(parts[4])
        and re.fullmatch(r"0|[1-9][0-9]*", parts[5])
        and parts[6] == name,
        "unexpected native witness identity or layout",
    )
    return parts[1], parts[3], parts[4], parts[5]


def confirm(line: str, root: Path) -> Witness:
    diagnostic = object_json(line)
    current = Path(diagnostic["manifest_path"])
    message = diagnostic["message"]
    require(
        diagnostic["reason"] == "compiler-message"
        and diagnostic["target"]["src_path"] == str(current)
        and diagnostic["package_id"] == f"path+{current.as_uri()}#current@0.0.0"
        and message["level"] == "error"
        and message["code"]["code"] in {"E0425", "E0599"}
        and any(
            span["is_primary"] is True and span["file_name"] in {"current.rs", str(current)}
            for span in message["spans"]
        ),
        "native current witness lacks an attributable compiler rejection",
    )
    return key_for(current, root, "current.rs")


def script_source(script: Path, source: Path) -> None:
    markers = evidence_text(script).split("\n---\n")
    require(len(markers) == 3, "unexpected native witness script manifest")
    dependency(tomllib.loads(markers[1]), source)


def children(path: Path) -> list[Path]:
    if not path.exists() and not path.is_symlink():
        return []
    return sorted(plain(path, directory=True).iterdir())


def attest_bundle(
    run: Path,
    rows: Mapping[Witness, dict[str, Any]],
    confirmed: set[Witness],
    baseline: Path,
    candidate: Path,
    lock: bytes,
    versions: Mapping[str, str],
) -> set[Witness]:
    manifest = tomllib.loads(evidence_text(run / "manifest.toml"))
    require(
        type(manifest["format_version"]) is int
        and manifest["format_version"] == 1
        and manifest["run_id"] == run.name[4:]
        and manifest["crate_name"] == inputs.PACKAGE
        and manifest["artifact_root"] == "artifacts"
        and manifest["internal_rust_version"] == inputs.CHANNEL
        and manifest["internal_cargo_version"] == versions.get("cargo")
        and manifest["internal_rustc_version"] == versions.get("rustc"),
        "native witness bundle manifest differs from execution",
    )
    purposes = {
        "not_confirmed_by_witness": "required_for_correctness",
        "consistency_check_mismatch": "consistency_check",
    }
    counts = {"not_confirmed_by_witness": 0, "consistency_check_mismatches": 0}
    retained: set[Witness] = set()
    artifacts = manifest["artifacts"]
    require(isinstance(artifacts, list) and artifacts, "native witness bundle is empty")
    for entry in artifacts:
        rel = Path(entry["artifact_dir"])
        parts = rel.parts
        lint = entry["lint_id"]
        require(
            len(parts) == 4
            and parts[:3] == ("artifacts", inputs.PACKAGE.replace("-", "_"), lint)
            and LINT.fullmatch(lint)
            and re.fullmatch(r"0|[1-9][0-9]*", parts[3])
            and entry["crate_name"] == inputs.PACKAGE,
            "native retained witness identity differs from its manifest",
        )
        key = run.name, parts[1], lint, parts[3]
        outcome = entry["status"]
        require(
            key in rows
            and key not in retained
            and key not in confirmed
            and outcome in purposes
            and entry["purpose"] == purposes[outcome]
            and entry["build_target"] == inputs.TARGET
            and type(entry["baseline_exit_code"]) is int
            and entry["baseline_exit_code"] == 0
            and type(entry["current_exit_code"]) is int
            and entry["current_exit_code"] == 0,
            "native retained witness lacks unique successful execution evidence",
        )
        for field, name in (
            ("witness_path", "witness.rs"),
            ("baseline_path", "baseline.rs"),
            ("current_path", "current.rs"),
            ("query_result_path", "query-result.toml"),
            ("baseline_stdout_path", "baseline.stdout.txt"),
            ("baseline_stderr_path", "baseline.stderr.txt"),
            ("current_stdout_path", "current.stdout.txt"),
            ("current_stderr_path", "current.stderr.txt"),
            ("baseline_lockfile_path", "baseline-lockfile/Cargo.lock"),
        ):
            require(
                entry.get(field) == (rel / name).as_posix(), "native witness file identity differs"
            )
            plain(run / rel / name)
        files = run / rel
        query = tomllib.loads(evidence_text(files / "query-result.toml"))
        require(
            query["crate_name"] == inputs.PACKAGE
            and query["lint_id"] == lint
            and type(query["result_index"]) is int
            and str(query["result_index"]) == parts[3]
            and query["purpose"] == purposes[outcome],
            "native witness query identity differs",
        )
        script_source(files / "baseline.rs", baseline)
        script_source(files / "current.rs", candidate)
        baseline_lock = files / "baseline-lockfile" / "Cargo.lock"
        sidecar = baseline_lock.with_name(READBACK_NAME)
        require(
            entry.get("current_lockfile_path") is None
            and not (files / "current-lockfile").exists()
            and not (files / "current-lockfile").is_symlink()
            and evidence_text(baseline_lock).encode() == projection(lock, "baseline")
            and object_json(evidence_text(sidecar)) == rows[key],
            "retained witness lock or readback differs",
        )
        cargo = [
            object_json(line) for line in evidence_text(files / "current.cargo.jsonl").splitlines()
        ]
        require(
            bool(cargo)
            and [item.get("success") for item in cargo if item.get("reason") == "build-finished"]
            == [True]
            and cargo[-1]["reason"] == "build-finished",
            "retained current witness lacks successful Cargo output",
        )
        plain(files / "current.cargo.stderr")
        retained.add(key)
        field = (
            "consistency_check_mismatches" if outcome == "consistency_check_mismatch" else outcome
        )
        counts[field] += 1
    counts.update(
        confirmed_breaking=sum(key[0] == run.name for key in confirmed),
        consistency_check_errors=0,
        required_witness_errors=0,
    )
    require(
        all(
            type(manifest.get(name)) is int and manifest[name] == count
            for name, count in counts.items()
        ),
        "native witness manifest counts differ from validated evidence",
    )
    on_disk = {
        (run.name, package.name, lint.name, plain(case, directory=True).name)
        for package in children(run / "artifacts")
        for lint in children(package)
        for case in children(lint)
    }
    require(on_disk == retained, "native retained witness bundle inventory differs")
    return retained


def witnesses(
    lines: list[str],
    rows: dict[Witness, dict[str, Any]],
    root: Path,
    status: int | None,
    baseline: Path,
    candidate: Path,
    lock: bytes,
    versions: Mapping[str, str],
) -> tuple[int, int]:
    confirmed: set[Witness] = set()
    for line in lines:
        if line.startswith(REJECTION):
            key = confirm(line.removeprefix(REJECTION), root)
            require(
                status == 100 and key in rows and key not in confirmed,
                "native witness rejection lacks a matching unique locked baseline or break",
            )
            confirmed.add(key)
    require(
        not any(line.startswith("note: retained witness artifacts in:") for line in lines),
        "multiple native witness roots are unsupported",
    )
    reports = [line.removeprefix(RETAINED) for line in lines if line.startswith(RETAINED)]
    runs = children(root / "run-results")
    require(
        len(runs) <= 1
        and reports == [str(run) for run in runs]
        and all(RUN_DIR.fullmatch(run.name) for run in runs),
        "native retained witness report disagrees with disk inventory",
    )
    require(
        not any(
            (run / "artifacts").exists() or (run / "artifacts").is_symlink()
            for run in children(root / "tmp")
        ),
        "native witness files remained provisional",
    )
    retained = set()
    for run in runs:
        retained.update(attest_bundle(run, rows, confirmed, baseline, candidate, lock, versions))
    require(rows.keys() == confirmed | retained, "native witness readback lacks execution evidence")
    return len(confirmed), len(retained)


def graph_readbacks(
    result: RunResult,
    target: Path,
    baseline: Path,
    candidate: Path,
    versions: Mapping[str, str],
    read_metadata: Callable[[Path], dict[str, Any]],
    cargo_home: Path,
) -> dict[str, Any]:
    lines = result.stderr.splitlines() + result.stdout.splitlines()
    rows = [object_json(line.removeprefix(READBACK)) for line in lines if line.startswith(READBACK)]
    primary = [row for row in rows if row.get("context") == "placeholder"]
    require(len(primary) == 1, "private comparator requires one native graph readback")
    chosen = primary[0]
    lock = evidence_text(baseline / "Cargo.lock").encode()
    manifest = readback(chosen, "placeholder", lock)
    scoped = target / "semver-checks"
    require(
        manifest.parent.parent == scoped
        and manifest.parent.name.startswith("local-")
        and manifest.name == "Cargo.toml",
        "unexpected native baseline placeholder layout",
    )
    placeholder(manifest, baseline, locked=True)
    require(
        evidence_text(manifest.with_name("Cargo.lock")).encode() == projection(lock, "placeholder")
        and object_json(evidence_text(manifest.with_name(READBACK_NAME))) == chosen,
        "private comparator baseline placeholder evidence differs",
    )
    current = [path for path in scoped.glob("local-*/Cargo.toml") if path != manifest]
    require(len(current) == 1, "private comparator requires a fresh current placeholder")
    manifest = current[0]
    lockfile = manifest.with_name("Cargo.lock")
    staged = candidate / "Cargo.toml"
    before = [evidence_text(path) for path in (manifest, lockfile, staged)]
    authored = placeholder(manifest, candidate, locked=False)
    metadata = read_metadata(manifest)
    require(
        all(
            evidence_text(path) == old
            for path, old in zip((manifest, lockfile, staged), before, strict=True)
        ),
        "offline metadata changed its current comparison inputs",
    )
    current = current_graph(metadata, manifest, candidate, authored, before[1], target, cargo_home)
    witness_root = scoped / "semver-checks/witnesses"
    witness_rows = {}
    for row in rows:
        if row is chosen:
            continue
        key = key_for(readback(row, "baseline", lock), witness_root, "baseline.rs")
        require(
            key not in witness_rows
            and all(row[name] == chosen[name] for name in ("graph", "target_graph")),
            "native witness graph disagrees with its unique baseline readback",
        )
        witness_rows[key] = row
    confirmed, retained = witnesses(
        lines,
        witness_rows,
        witness_root,
        result.returncode,
        baseline,
        candidate,
        lock,
        versions,
    )
    return {
        "graph": chosen["graph"],
        "target_graph": chosen["target_graph"],
        "baseline_projection": chosen["derived"],
        "current_projection": sha(before[1].encode()),
        "current_target_graph": current,
        "locked_witness_readbacks": confirmed + retained,
        "confirmed_witnesses": confirmed,
        "retained_witnesses": retained,
    }
