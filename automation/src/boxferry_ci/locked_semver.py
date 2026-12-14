"""Private, per-run source build and audit for the reviewed locked Git comparison."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import tarfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import cargo_tools
from . import locked_semver_inputs as inputs
from .contracts import ContractError
from .dependencies import check_dependencies, fetch_metadata
from .locked_semver_evidence import graph_readbacks, object_json, require
from .private_api_delta import LOCK_PATCH_PATH, LOCK_PATCH_SHA, lock_delta
from .runner import RunCancelled, RunResult, run

LICENSES = {
    "git-version": ("0.3.9", "BSD-2-Clause"),
    "git-version-macro": ("0.3.9", "BSD-2-Clause"),
    "ring": ("0.17.14", "ISC"),
    "rustls-webpki": ("0.103.16", "ISC"),
    "subtle": ("2.6.1", "BSD-3-Clause"),
    "untrusted": ("0.9.0", "ISC"),
}
POLICY_SHA = "f0d89355573ac7dd87c1b92c9e8bc2d65efc4c644bbe5b9d2279aacc7753fe79"
NOTICE_SHA = "8273cbf1e0899e0472323a32022b421a3a3f6a29617f2a2aec26ed1a13621abb"
GRAPH_SHA = "d8c38cdb82951898374f609a72118428703d349802792b14b02b277bee562bee"
NATIVE_PATCH = "cargo-semver-checks-0.50.0.patch"


def checksum(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def tool_source(tool: Path) -> str:
    files = {}
    for path in sorted(tool.rglob("*")):
        require(not path.is_symlink(), "private tool source contains a symlink")
        if path.is_file():
            files[path.relative_to(tool).as_posix()] = (path.stat().st_mode, inputs.digest(path))
        else:
            require(path.is_dir(), "private tool source contains a nonregular entry")
    return checksum(files)


def command(
    work: Path,
    env: Mapping[str, str],
    argv: tuple[str, ...],
    stage: str,
    *,
    timeout: int = 900,
) -> RunResult:
    result = run(argv, cwd=work, environment=env, stage=stage, timeout_seconds=timeout)
    if result.status == "cancelled":
        raise RunCancelled(stage)
    return result


def checked(
    work: Path,
    env: Mapping[str, str],
    argv: tuple[str, ...],
    stage: str,
) -> RunResult:
    result = command(work, env, argv, stage)
    require(result.status == "success", f"private comparator {stage} failed ({result.status})")
    return result


def private_environment(work: Path) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    for directory in (work, *work.parents):
        config = directory / ".cargo"
        require(not config.exists() and not config.is_symlink(), "ambient Cargo configuration")
    rustup = shutil.which("rustup")
    require(rustup, "private comparator requires the selected rustup toolchain")
    assert rustup is not None
    home, cargo_home = work / "home", work / "cargo-home"
    home.mkdir(mode=0o700)
    cargo_home.mkdir(mode=0o700)
    selection_env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "RUSTUP_HOME": os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup")),
        "RUSTUP_AUTO_INSTALL": "0",
        "LC_ALL": "C",
    }
    compiler = checked(
        work,
        selection_env,
        (rustup, "which", "--toolchain", inputs.CHANNEL, "cargo"),
        "compiler selection",
    )
    toolchain = Path(compiler.stdout.strip()).resolve(strict=True).parent
    environment = {
        "PATH": f"{toolchain}:/usr/bin:/bin:{Path(rustup).absolute().parent}",
        "HOME": str(home),
        "CARGO_HOME": str(cargo_home),
        "CARGO_TARGET_DIR": str(work / "tool-target"),
        "RUSTUP_AUTO_INSTALL": "0",
        "CARGO_TERM_COLOR": "never",
        "RUSTDOCFLAGS": "-D warnings",
        "LC_ALL": "C",
    }
    identities, versions = {}, {}
    for name in ("cargo", "rustc", "rustdoc"):
        executable = toolchain / name
        require(not executable.is_symlink() and executable.is_file(), "compiler file unavailable")
        version = checked(work, environment, (str(executable), "--version"), "compiler identity")
        require(version.stdout.split()[:2] == [name, inputs.CHANNEL], "unexpected Rust version")
        versions[name] = version.stdout.strip()
        identities[str(executable)] = inputs.digest(executable)
    host = checked(work, environment, (str(toolchain / "rustc"), "-vV"), "compiler host")
    require(f"host: {inputs.TARGET}" in host.stdout.splitlines(), "unqualified compiler host")
    return environment, identities, versions


def extract_tool(work: Path, selector: cargo_tools.Selection) -> Path:
    version = selector.version
    filename = f"{selector.package}-{version}"
    raw = fetch_metadata(f"https://static.crates.io/crates/{selector.package}/{filename}.crate")
    require(hashlib.sha256(raw).hexdigest() == inputs.ARCHIVE_SHA, "unqualified upstream archive")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        members = archive.getmembers()
        names = {member.name for member in members}
        require(
            len(members) == len(names) <= 1000
            and sum(member.size for member in members) <= 16 * 1024 * 1024
            and all(
                Path(member.name).parts[0] == filename
                and ".." not in Path(member.name).parts
                and (member.isfile() or member.isdir())
                for member in members
            ),
            "private comparator archive contains unsupported inputs",
        )
        archive.extractall(work, members=members, filter="data")
    tool = work / filename
    vcs = json.loads((tool / ".cargo_vcs_info.json").read_bytes())
    require(
        vcs == {"git": {"sha1": inputs.UPSTREAM_COMMIT}, "path_in_vcs": ""},
        "upstream revision differs",
    )
    inputs.verified(tool / "LICENSE-MIT", inputs.digest(inputs.DATA / "upstream-MIT.txt"))
    return tool


def verify_age(work: Path, delta: Path) -> list[object]:
    # Reuse the trusted reader for a synthetic empty prior snapshot on every build.
    before, after = work / "age-base", work / "age-tested"
    before.mkdir()
    target = after / LOCK_PATCH_PATH
    target.parent.mkdir(parents=True)
    shutil.copyfile(delta, target)
    decision = check_dependencies(before, after)
    require(
        decision["status"] == "pass"
        and len(decision["results"]) == 6
        and not decision["first_party_exempt"]
        and all(row["age_evidence"] == "registry-publication" for row in decision["results"]),
        f"private tool dependency age or integrity check is {decision['status']}",
    )
    return decision["results"]


def graph_identity(metadata: dict[str, Any]) -> str:
    root = metadata["resolve"]["root"]
    require(metadata["workspace_members"] == [root], "private tool requires its single root")
    packages = {
        package["id"]: json.dumps(
            [
                package["name"],
                package["version"],
                package["source"],
                package["id"] == root,
            ]
        )
        for package in metadata["packages"]
    }
    require(
        len(packages) == len(set(packages.values())) == len(metadata["packages"]),
        "repeated private tool metadata package",
    )
    nodes = metadata["resolve"]["nodes"]
    require(
        len(nodes) == len(packages) and {node["id"] for node in nodes} == packages.keys(),
        "private tool metadata packages and graph differ",
    )
    return checksum(
        {
            packages[node["id"]]: {
                "features": sorted(node["features"]),
                "edges": sorted(
                    repr(
                        (
                            edge["name"],
                            packages[edge["pkg"]],
                            sorted(
                                (kind["kind"] or "", kind["target"] or "")
                                for kind in edge["dep_kinds"]
                            ),
                        )
                    )
                    for edge in node["deps"]
                ),
            }
            for node in nodes
        }
    )


def verify_graph(metadata: dict[str, Any]) -> str:
    graph = graph_identity(metadata)
    require(graph == GRAPH_SHA, "private comparator Linux package graph drift")
    return graph


def verify_archives(env: Mapping[str, str], metadata: dict[str, Any], lock: Path) -> str:
    records = inputs.registry_packages(lock)
    resolved: dict[str, str] = {}
    cargo_home = Path(env["CARGO_HOME"])
    for package in metadata["packages"]:
        name, version = package["name"], package["version"]
        if package["id"] == metadata["resolve"]["root"]:
            require(package["source"] is None and name == "cargo-semver-checks", "wrong tool root")
            continue
        require(package["source"] == inputs.REGISTRY, "private tool source drift")
        expected = records[name, version]["checksum"]
        filename = f"{name}-{version}.crate"
        archives = list(cargo_home.glob(f"registry/cache/*/{filename}"))
        require(len(archives) == 1, "private tool registry archive unavailable or ambiguous")
        inputs.verified(archives[0], expected)
        resolved[filename] = expected
    for line in inputs.verified(inputs.DATA / "notices.tsv", NOTICE_SHA).read_text().splitlines():
        name, path, expected = line.split("\t")
        version, _ = LICENSES[name]
        notices = list(cargo_home.glob(f"registry/src/*/{name}-{version}/{path}"))
        require(len(notices) == 1, "private tool notice unavailable or ambiguous")
        inputs.verified(notices[0], expected)
    require(len(resolved) == 338, "private tool crate closure differs from reviewed closure")
    return checksum(resolved)


def audit(
    work: Path,
    env: dict[str, str],
    tool: Path,
    metadata: Path,
    auditor: cargo_tools.Selection,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    tool_records = inputs.registry_packages(tool / "Cargo.lock")
    policy = inputs.verified(inputs.DATA / "deny.toml", POLICY_SHA).read_bytes()
    for name, (version, _license) in LICENSES.items():
        require((name, version) in tool_records, "reviewed tool license identity differs")
    config = work / "private-deny.toml"
    config.write_bytes(policy)
    auditor_env = {key: value for key, value in env.items() if key != "CARGO_TARGET_DIR"}
    # This installer selects the ordinary exact auditor under a private per-run prefix.
    try:
        installed = cargo_tools.install(auditor, work / "auditor", work, environment=auditor_env)
    except ContractError:
        raise ContractError("private comparator auditor installation failed") from None
    executable = Path(installed["executable"])
    summaries: dict[str, Any] = {}
    receipt = {
        "policy": inputs.digest(config),
        "auditor": inputs.digest(executable),
        "scopes": summaries,
    }
    evidence["dependency_audit"] = receipt
    for label, scope in (("build-runtime", ("--exclude-dev",)), ("test-inclusive", ())):
        output = command(
            work,
            env,
            (
                str(executable),
                "--metadata-path",
                str(metadata),
                "--manifest-path",
                str(tool / "Cargo.toml"),
                "--config",
                str(config),
                "--locked",
                "--all-features",
                "--target",
                inputs.TARGET,
                "--format",
                "json",
                *scope,
                "check",
                "advisories",
                "bans",
                "licenses",
                "sources",
                "--show-stats",
            ),
            "dependency policy",
        )
        warnings, totals = [], []
        for line in output.stderr.splitlines() + output.stdout.splitlines():
            item = json.loads(line)
            fields = item.get("fields", {})
            if item.get("type") == "diagnostic" and fields.get("severity") == "warning":
                warnings.append({key: fields[key] for key in ("code", "message")})
                if fields["code"] == "yanked":
                    warnings[-1]["crates"] = [graph["Krate"] for graph in fields["graphs"]]
            if item.get("type") == "summary":
                totals.append(fields)
        summaries[label] = {"exit": output.returncode, "warnings": warnings, "totals": totals}
        require(
            output.status == "success"
            and len(totals) == 1
            and totals[0].keys() == {"advisories", "bans", "licenses", "sources"}
            and all(category["errors"] == 0 for category in totals[0].values()),
            f"private comparator {label} dependency policy failed",
        )
    return receipt


@dataclass(frozen=True)
class Build:
    work: Path
    executable: Path
    environment: dict[str, str]
    receipt: dict[str, Any]
    anchor: str
    compilers: dict[str, str]
    lock: Path

    def verify(self) -> None:
        prior = inputs.verified(self.work / "build-receipt.json", self.anchor)
        require(
            json.loads(prior.read_bytes()) == self.receipt,
            "private comparator prior receipt differs",
        )
        inputs.verified(self.executable, self.receipt["binary"])
        inputs.verified(self.lock, inputs.TOOL_LOCK_SHA)
        require(
            tool_source(self.lock.parent) == self.receipt["source"], "private tool source drift"
        )
        for path, expected in self.compilers.items():
            inputs.verified(Path(path), expected)


def build(
    work: Path,
    selector: cargo_tools.Selection,
    auditor: cargo_tools.Selection,
    evidence: dict[str, Any],
) -> Build:
    require(
        selector.rust_channel == auditor.rust_channel == inputs.CHANNEL,
        "unqualified Rust selection",
    )
    require(auditor.version == "0.20.2", "unqualified private comparator auditor")
    environment, compilers, versions = private_environment(work)
    tool = extract_tool(work, selector)
    lock = inputs.verified(tool / "Cargo.lock", inputs.STOCK_LOCK_SHA)
    original = inputs.registry_packages(lock)
    patch = inputs.verified(inputs.DATA / NATIVE_PATCH, inputs.SOURCE_PATCH_SHA)
    delta = inputs.verified(inputs.DATA / Path(LOCK_PATCH_PATH).name, LOCK_PATCH_SHA)
    age = verify_age(work, delta)
    for source in (patch, delta):
        checked(
            work,
            environment,
            ("/usr/bin/patch", "--batch", "--fuzz=0", "-p1", "-d", str(tool), "-i", str(source)),
            "reviewed patch application",
        )
    inputs.verified(lock, inputs.TOOL_LOCK_SHA)
    source_sha = tool_source(tool)
    registry = inputs.registry_packages(lock)
    changed = {key: row["checksum"] for key, row in registry.items() if original.get(key) != row}
    require(changed == lock_delta(delta.read_bytes()), "unaccounted private-tool lock change")
    output = checked(
        work,
        environment,
        (
            "cargo",
            "metadata",
            "--locked",
            "--all-features",
            "--format-version",
            "1",
            "--filter-platform",
            inputs.TARGET,
            "--manifest-path",
            str(tool / "Cargo.toml"),
        ),
        "locked graph resolution",
    )
    metadata = json.loads(output.stdout_bytes)
    graph = verify_graph(metadata)
    archives = verify_archives(environment, metadata, lock)
    metadata_path = work / "metadata.json"
    metadata_path.write_bytes(output.stdout_bytes)
    audit_receipt = audit(work, environment, tool, metadata_path, auditor, evidence)
    checked(
        work,
        environment,
        (
            "cargo",
            "build",
            "--locked",
            "--offline",
            "--bin",
            selector.package,
            "--manifest-path",
            str(tool / "Cargo.toml"),
        ),
        "locked source build",
    )
    inputs.verified(lock, inputs.TOOL_LOCK_SHA)
    require(verify_archives(environment, metadata, lock) == archives, "tool closure archive drift")
    executable = Path(environment["CARGO_TARGET_DIR"]) / "debug" / selector.package
    require(not executable.is_symlink() and executable.is_file(), "private comparator missing")
    version = checked(
        work,
        environment,
        (str(executable), selector.subcommand, "--version"),
        "executable identity",
    )
    require(version.stdout.strip() == f"{selector.package} {selector.version}", "wrong comparator")
    receipt = {
        "target": inputs.TARGET,
        "rust": selector.rust_channel,
        "version": selector.version,
        "archive": inputs.ARCHIVE_SHA,
        "revision": inputs.UPSTREAM_COMMIT,
        "patch": inputs.SOURCE_PATCH_SHA,
        "lock_patch": LOCK_PATCH_SHA,
        "stock_lock": inputs.STOCK_LOCK_SHA,
        "lock": inputs.TOOL_LOCK_SHA,
        "compiler": {Path(path).name: sha for path, sha in compilers.items()},
        "compiler_versions": versions,
        "graph": graph,
        "archives": archives,
        "binary": inputs.digest(executable),
        "age": age,
        "audit": audit_receipt,
        "source": source_sha,
    }
    prior = work / "build-receipt.json"
    with prior.open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, sort_keys=True)
    installed = Build(work, executable, environment, receipt, inputs.digest(prior), compilers, lock)
    installed.verify()
    return installed


def compare(installed: Build, baseline: Path, candidate: Path, result: dict[str, Any]) -> int:
    installed.verify()
    result.update(build=installed.receipt, build_sha256=installed.anchor)
    target = installed.work / "compare-target"
    cargo_home = installed.work / "compare-cargo-home"
    cargo_home.mkdir(mode=0o700)
    environment = dict(
        installed.environment, CARGO_HOME=str(cargo_home), CARGO_TARGET_DIR=str(target)
    )
    native = command(
        installed.work,
        environment,
        (
            str(installed.executable),
            "semver-checks",
            "check-release",
            "--all-features",
            "--release-type",
            "minor",
            "--target",
            inputs.TARGET,
            "--package",
            inputs.PACKAGE,
            "--manifest-path",
            str(candidate / "Cargo.toml"),
            "--baseline-root",
            str(baseline),
            "--baseline-lock-sha256",
            inputs.BASELINE_LOCK_SHA,
        ),
        "locked Git API comparison",
        timeout=1200,
    )
    result["raw_exit"] = native.returncode
    installed.verify()
    result["build_readback"] = installed.anchor
    if native.returncode not in {0, 100} or native.status not in {"success", "failed"}:
        result["failure"] = "native comparator infrastructure"
        yanked = re.search(
            r'for the requirement `([a-z0-9_-]+) = "=(\d+\.\d+\.\d+(?:[-+][\w.-]+)?)"`'
            r"\n  version \2 is yanked",
            native.stderr,
        )
        if yanked and str(candidate) in native.stderr:
            result["yanked_current"] = {"package": yanked[1], "version": yanked[2]}
        return 101

    def current_metadata(manifest: Path) -> dict[str, Any]:
        resolved = command(
            manifest.parent,
            environment,
            (
                "cargo",
                "metadata",
                "--offline",
                "--locked",
                "--format-version",
                "1",
                "--filter-platform",
                inputs.TARGET,
                "--manifest-path",
                str(manifest),
            ),
            "offline current graph readback",
            timeout=60,
        )
        require(
            resolved.status == "success" and resolved.returncode == 0,
            "offline current graph readback failed",
        )
        return object_json(resolved.stdout)

    result.update(
        graph_readbacks(
            native,
            target,
            baseline,
            candidate,
            installed.receipt["compiler_versions"],
            current_metadata,
            cargo_home,
        )
    )
    if native.returncode == 100:
        result["lints"] = re.findall(
            r"^--- failure ([a-z0-9_]+):", native.stderr + native.stdout, re.M
        )
        require(result["lints"], "native comparator break lacks a lint identity")
        return 100
    return 0
