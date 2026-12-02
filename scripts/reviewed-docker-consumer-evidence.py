#!/usr/bin/env python3
"""Read-only trusted validator for sanitized native-volume and inert receipts.

This module never imports a candidate validator, invokes a runtime or turns build
identity receipts into authorization. The trusted-main manifest is mandatory.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys


SPEC = importlib.util.spec_from_file_location(
    "reviewed_docker_authorization", Path(__file__).with_name("reviewed-docker-consumer-authorization.py"))
assert SPEC is not None and SPEC.loader is not None
auth = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(auth)


def encoded(value) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def identity(value) -> str:
    # Existing native writer's identity convention deliberately has no newline.
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def runtime_source_binding(pair):
    """Sanitized reviewed source identity, never evidence of runtime execution."""
    dependency = pair["docker_lens"]
    auth.entry(dependency, "Strukturpiloten/docker-lens")
    files = {name: dependency["files"][name] for name in sorted(auth.outer_runtime_files(dependency))}
    auth.sha(dependency["revision"], auth.SHA)
    auth.sha(dependency["source_sha256"])
    for digest in files.values():
        auth.sha(digest)
    binding = {"qualification": "reviewed-source-identity-only", "engine": auth.POLICY["outer_engine"],
               "docker_lens_revision": dependency["revision"], "docker_lens_source_sha256": dependency["source_sha256"],
               "files": files, "closure_sha256": identity(files)}
    if "outer_runtime_schema" in dependency:
        binding["outer_runtime_schema"] = dependency["outer_runtime_schema"]
    return binding


def runtime_closure_argument(pair) -> str:
    binding = runtime_source_binding(pair)
    files = binding["files"]
    if "outer_runtime_schema" in binding:
        return encoded({"schema": binding["outer_runtime_schema"], "files": files}).decode().strip()
    return encoded(files).decode().strip()


OUTER_PROJECTION_PREFIX = b"OUTER-RUNTIME-OBSERVATION "
PREREQUISITE_PREFIX = b"RUNNER-PREREQUISITE "
OUTER_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9_.-]+)?\Z")


def validate_outer_runtime(value):
    auth.keys(value, ("qualification", "engine", "runner", "runner_image_version", "client_version",
                      "server_version", "rootful", "local", "native_qualified"))
    auth.require(value["qualification"] == "test-only-outer-prerequisite-observation"
                 and value["engine"] == "docker" and value["runner"] == "ubuntu-24.04"
                 and value["rootful"] is True and value["local"] is True and value["native_qualified"] is False)
    auth.require(type(value["runner_image_version"]) is str
                 and re.fullmatch(r"[0-9]{8}\.[0-9]+\.[0-9]+", value["runner_image_version"]) is not None)
    for field in ("client_version", "server_version"):
        auth.require(type(value[field]) is str and len(value[field]) <= 128
                     and OUTER_VERSION.fullmatch(value[field]) is not None)


def outer_runtime_from_log(raw: bytes, lane: str):
    """Whole successful private log, never a first-match or native stdout claim."""
    auth.require(type(raw) is bytes and 0 < len(raw) <= 16 * 1024 * 1024)
    auth.require(lane in auth.LANES)
    lines = [line for line in raw.split(b"\n") if OUTER_PROJECTION_PREFIX.rstrip() in line]
    auth.require(len(lines) == 1 and lines[0].startswith(OUTER_PROJECTION_PREFIX)
                 and len(lines[0]) <= 2048 and raw.endswith(b"\n"))
    # Only the final harness-owned handoff can emit this exact trailing pair.
    auth.require(len(raw.split(b"\n")) >= 3 and raw.split(b"\n")[-3] == lines[0]
                 and re.fullmatch(rb"VOLUME-ONLY REHEARSAL CHECKS-PASSED: lane=" + lane.encode() + rb" fixtures=6 volumes=23 cleanup=verified acceptance=pending-reviewed-native-evidence; no container/image workload or six-application acceptance",
                                  raw.split(b"\n")[-2]) is not None)
    value = json.loads(lines[0][len(OUTER_PROJECTION_PREFIX):], object_pairs_hook=auth.no_duplicates)
    validate_outer_runtime(value)
    auth.require(lines[0] == OUTER_PROJECTION_PREFIX + encoded(value).rstrip(b"\n"))
    return value


def validate_runner_prerequisite(value, lane, expected_context):
    """Independent closed current-attempt validation, without candidate imports."""
    auth.require(lane in auth.LANES)
    required = lane == "upstream-rootless"
    auth.keys(value, ("required", "receipt") if required else ("required",))
    auth.require(value["required"] is required)
    if not required:
        return
    receipt = value["receipt"]
    fields = ("schema", "prerequisite", "outcome", "candidate", "label", "profile_sha256",
              "parser_sha256", "abi_sha256", "parser_version", "cleanup", "consumer", "workflow_run", "attempt")
    auth.keys(receipt, fields)
    auth.require(type(receipt["schema"]) is int and receipt["schema"] == 1
                 and all(type(receipt[key]) is str for key in fields if key != "schema")
                 and receipt["consumer"] == "boxferry-reviewed-docker-consumer"
                 and receipt["prerequisite"] == auth.POLICY["upstream_rootless_prerequisite"]
                 and receipt["candidate"] == expected_context["lens_sha"]
                 and receipt["workflow_run"] == str(expected_context["run_id"])
                 and receipt["attempt"] == str(expected_context["run_attempt"])
                 and receipt["outcome"] == "verified" and receipt["label"] == "verified"
                 and receipt["cleanup"] == "removed" and receipt["parser_version"] == "4.0.1")
    auth.sha(receipt["candidate"], auth.SHA)
    for field in ("workflow_run", "attempt"):
        auth.require(re.fullmatch(r"[1-9][0-9]{0,19}", receipt[field]) is not None)
    for field in ("profile_sha256", "parser_sha256", "abi_sha256"):
        auth.sha(receipt[field])


def runner_prerequisite_from_log(raw: bytes, lane: str, expected_context):
    outer_runtime_from_log(raw, lane)
    auth.require(type(raw) is bytes and 0 < len(raw) <= 16 * 1024 * 1024 and raw.endswith(b"\n"))
    lines = raw.split(b"\n")
    selected = [line for line in lines if PREREQUISITE_PREFIX.rstrip() in line]
    auth.require(len(selected) == 1 and selected[0].startswith(PREREQUISITE_PREFIX)
                 and len(selected[0]) <= 8192 and len(lines) >= 4 and lines[-4] == selected[0])
    value = json.loads(selected[0][len(PREREQUISITE_PREFIX):], object_pairs_hook=auth.no_duplicates)
    validate_runner_prerequisite(value, lane, expected_context)
    auth.require(selected[0] == PREREQUISITE_PREFIX + encoded(value).rstrip(b"\n"))
    return value


def build_command(lens: Path, profile: str) -> list[str]:
    auth.require(profile in {"volume-fixtures", "host-metadata"})
    example, features = ("docker-volume-fixture-rehearsal", "compose,docker") if profile == "volume-fixtures" else (
        "docker-host-metadata", "docker")
    return ["cargo", "build", "--locked", "--package", "boxferry", "--example", example,
            "--no-default-features", "--features", features, "--jobs", "2",
            "--config", f'patch.crates-io.docker-lens.path="{lens}"']


def build_receipt(pair, lens: Path, profile: str, binary_sha: str):
    box, dependency = pair["boxferry"], pair["docker_lens"]
    auth.sha(binary_sha)
    return {
        "schema_version": 2, "boxferry_revision": box["revision"],
        "boxferry_source_sha256": box["source_sha256"], "boxferry_lock_sha256": box["lock_sha256"],
        "docker_lens_revision": dependency["revision"], "docker_lens_source_sha256": dependency["source_sha256"],
        "docker_lens_lock_sha256": dependency["lock_sha256"], "build_command": build_command(lens, profile),
        "override_identity": {"kind": "cargo-crates-io-patch", "package": "docker-lens", "path": str(lens),
                              "revision": dependency["revision"], "source_sha256": dependency["source_sha256"]},
        "binary_sha256": binary_sha,
    }


def sanitized_build(pair, lens: Path, profile: str, binary_sha: str):
    receipt = build_receipt(pair, lens, profile, binary_sha)
    # No host path, command arguments or native payload is uploaded.
    return {"profile": profile, "receipt_schema": 2, "binary_sha256": binary_sha,
            "receipt_sha256": hashlib.sha256(encoded(receipt)).hexdigest(),
            **{key: receipt[key] for key in ("boxferry_revision", "boxferry_source_sha256", "boxferry_lock_sha256",
                                             "docker_lens_revision", "docker_lens_source_sha256", "docker_lens_lock_sha256")}}


def context(pair, manifest_sha: str, trusted_sha: str, run_id: int, attempt: int):
    auth.sha(manifest_sha)
    auth.sha(trusted_sha, auth.SHA)
    auth.positive(run_id)
    auth.positive(attempt)
    return {"repository": "Strukturpiloten/boxferry", "workflow_sha": trusted_sha,
            "run_id": run_id, "run_attempt": attempt, "manifest_sha256": manifest_sha,
            "box_pr": pair["boxferry"]["pr"], "box_sha": pair["boxferry"]["revision"],
            "lens_pr": pair["docker_lens"]["pr"], "lens_sha": pair["docker_lens"]["revision"]}


def native_catalogue(files):
    """Parse only the exact approved image/catalogue/record inputs, without imports."""
    names = {"debian11-rootful": "DEBIAN_ROOTFUL_IMAGE", "debian11-rootless": "DEBIAN_ROOTLESS_IMAGE",
             "upstream-rootful": "UPSTREAM_ROOTFUL_IMAGE", "upstream-rootless": "UPSTREAM_ROOTLESS_IMAGE",
             "fixture": "FIXTURE_IMAGE"}
    assignments = re.findall(r"(?m)^([A-Z_]+)='([^'\n]+)'$", files["scripts/native-conformance.sh"].decode())
    selected = [(key, value) for key, value in assignments if key in names.values()]
    auth.require(len(selected) == 5 and len(dict(selected)) == 5)
    images = dict(selected)
    auth.require(all(re.fullmatch(r"[a-z0-9.-]+(?:/[a-z0-9._-]+)+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}", value)
                     for value in images.values()) and len(set(images.values())) == 5)
    catalogue = {lane: images[key] for lane, key in names.items()}
    declarations = re.findall(r"(?ms)^const RECORDS: .*? = \[(.*?)^\];", files["src/reviewed_catalog.rs"].decode())
    auth.require(len(declarations) == 1)
    pattern = re.compile(
        r'\(\s*NativeEvidenceLane::(Debian11Rootful|Debian11Rootless|UpstreamRootful|UpstreamRootless),\s*'
        r'"([0-9a-f]{64})",\s*include_str!\(\s*"\.\./docs/evidence/reviewed/sha256/\2\.json"\s*\),\s*\),')
    matches = list(pattern.finditer(declarations[0]))
    auth.require(len(matches) == 4 and not pattern.sub("", declarations[0]).strip())
    lanes = dict(zip(("Debian11Rootful", "Debian11Rootless", "UpstreamRootful", "UpstreamRootless"), auth.LANES, strict=True))
    profiles = {}
    for match in matches:
        lane, digest = lanes[match[1]], match[2]
        auth.require(lane not in profiles)
        raw = files[f"docs/evidence/reviewed/sha256/{digest}.json"]
        auth.require(hashlib.sha256(raw).hexdigest() == digest)
        record = json.loads(raw, object_pairs_hook=auth.no_duplicates)
        auth.require(type(record.get("schema_version")) is int and record["schema_version"] == 1 and record.get("lane") == lane)
        source = record["identity"]
        if lane.startswith("debian11-"):
            build = source["build"]
            auth.require(build["kind"] == "debian-package" and build["distribution"] == "debian11" and build["package_name"] == "docker.io")
            target_build = {"kind": "debian_package", "revision": build["package_revision"]}
        else:
            auth.require(source["build"] == {"kind": "upstream"})
            target_build = {"kind": "upstream"}
        profiles[lane] = {
            "kind": "target", "build": target_build, "engine_release": source["engine_release"],
            "advertised_api_version": source["advertised_api"], "acquisition_api_version": source["acquisition_api"],
            "rendering_api_version": source["rendering_api"], "daemon_mode": source["mode"], "evidence_sha256": digest,
        }
    auth.require(set(profiles) == set(auth.LANES))
    catalogue["profiles"] = profiles
    return catalogue


def validate_inert(value):
    auth.keys(value, ("kind", "binary_sha256", "tests"))
    auth.require(value["kind"] == "inert-only-no-runtime")
    auth.sha(value["binary_sha256"])
    auth.require(type(value["tests"]) is list and len(value["tests"]) == 2)
    for row, name in zip(value["tests"], auth.INERT_TESTS, strict=True):
        auth.keys(row, ("name", "selected", "passed", "failed", "ignored"))
        auth.require(row["name"] == name)
        for field, expected in (("selected", 1), ("passed", 1), ("failed", 0), ("ignored", 0)):
            auth.require(type(row[field]) is int and row[field] == expected)


def validate_volume(value, *, lane, pair, lens, builds, files, box_files):
    """Validate uploaded completed evidence, never call its runtime writer."""
    auth.keys(value, ("schema", "scope", "lane", "outer_run", "volume_run", "volume_prefix", "api_version",
                      "candidate", "native", "observed", "manifest_sha256", "fixtures", "result", "volumes", "closure"))
    auth.require(type(value["schema"]) is int and value["schema"] == 1 and value["scope"] == "volume-only"
                 and value["lane"] == lane and value["result"] == "checks-passed")
    token = value["outer_run"]
    auth.require(type(token) is str and re.fullmatch(r"[A-Za-z0-9]{8}", token) is not None
                 and value["volume_run"] == f"bf-{token.lower()}" and value["volume_prefix"] == f"bf-volume-{token.lower()}")
    auth.sha(value["manifest_sha256"])
    producer = builds["volume-fixtures"]
    expected_candidate = {"receipt_schema": 2, "receipt_sha256": producer["receipt_sha256"], "build_profile": "volume-fixtures",
                          **{key: producer[key] for key in ("boxferry_revision", "boxferry_source_sha256", "boxferry_lock_sha256",
                                                            "docker_lens_revision", "docker_lens_source_sha256",
                                                            "docker_lens_lock_sha256", "binary_sha256")}}
    auth.require(value["candidate"] == expected_candidate)
    catalogue = native_catalogue(files)
    target = catalogue["profiles"][lane]
    expected_native = {"native_script_sha256": pair["docker_lens"]["files"]["scripts/native-conformance.sh"],
                       "catalogue_sha256": identity(catalogue), "target": target}
    auth.require(value["native"] == expected_native and value["api_version"] == target["rendering_api_version"])
    observed = value["observed"]
    auth.keys(observed, ("release", "api", "package"))
    auth.require(observed["release"] in {target["engine_release"], target["engine_release"].removesuffix("+dfsg1")}
                 and observed["api"] == target["advertised_api_version"]
                 and observed["package"] == target["build"].get("revision", ""))
    auth.require(type(value["fixtures"]) is list and len(value["fixtures"]) == 6)
    expected_outcomes = []
    for row, (name, owner, volumes) in zip(value["fixtures"], auth.FIXTURES, strict=True):
        auth.keys(row, ("id", "source_sha256", "artifact_sha256", "volume_count"))
        path = f"fixtures/conformance/{name}-application/compose.yaml"
        auth.require(row["id"] == name and row["source_sha256"] == hashlib.sha256(box_files[path]).hexdigest()
                     and type(row["volume_count"]) is int and row["volume_count"] == len(volumes))
        auth.sha(row["artifact_sha256"])
        for volume in volumes:
            body = {"Name": f"{value['volume_prefix']}-{volume}", "Labels": {
                "io.boxferry.live-run": value["volume_run"], "io.boxferry.application": f"{value['volume_prefix']}-{owner}"}}
            expected_outcomes.append(identity(body))
    auth.require(len(expected_outcomes) == 23 and type(value["volumes"]) is list and len(value["volumes"]) == 23)
    for row, digest in zip(value["volumes"], expected_outcomes, strict=True):
        auth.keys(row, ("identity_sha256", "cleanup", "absence"))
        auth.require(row["identity_sha256"] == digest and row["cleanup"] in {"removed", "already-absent"}
                     and row["absence"] == "verified")
    closure = value["closure"]
    auth.keys(closure, ("outer", "storage", "disposable", "interruption"))
    auth.require(closure["interruption"] == "none")
    for field, kind, name in (("outer", "container", f"bf-docker-core-{token}"),
                              ("storage", "volume", f"bf-docker-core-data-{token}")):
        auth.require(closure[field] == {"ownership_sha256": identity({"kind": kind, "name": name, "run": token}),
                                      "absence": "verified"})
    auth.keys(closure["disposable"], ("identity_sha256", "absence"))
    auth.sha(closure["disposable"]["identity_sha256"])
    auth.require(closure["disposable"]["absence"] == "verified")


def validate_lane(consumer, volume, *, expected_context, lane, pair, lens, files, box_files):
    auth.keys(consumer, ("schema", "scope", "lane", "result", "context", "builds", "inert", "volume_proof_sha256",
                         "source_binding", "outer_runtime", "runner_prerequisite"))
    auth.require(consumer["source_binding"] == runtime_source_binding(pair))
    validate_outer_runtime(consumer["outer_runtime"])
    validate_runner_prerequisite(consumer["runner_prerequisite"], lane, expected_context)
    auth.sha(consumer["volume_proof_sha256"])
    auth.require(consumer["volume_proof_sha256"] == hashlib.sha256(encoded(volume)).hexdigest())
    auth.keys(consumer["context"], expected_context)
    for field in ("run_id", "run_attempt", "box_pr", "lens_pr"):
        auth.positive(consumer["context"][field])
    auth.require(type(consumer["schema"]) is int and consumer["schema"] == 2
                 and consumer["scope"] == auth.POLICY["scope"] and consumer["lane"] == lane
                 and consumer["result"] == "checks-passed" and consumer["context"] == expected_context)
    builds = consumer["builds"]
    auth.keys(builds, ("volume-fixtures", "host-metadata"))
    for profile, build in builds.items():
        auth.sha(build.get("binary_sha256") if type(build) is dict else None)
        auth.require(build == sanitized_build(pair, lens, profile, build["binary_sha256"]))
    validate_inert(consumer["inert"])
    validate_volume(volume, lane=lane, pair=pair, lens=lens, builds=builds, files=files, box_files=box_files)


def artifact_name(lane, expected_context):
    auth.require(lane in auth.LANES)
    return (f"reviewed-docker-consumer-{lane}-{expected_context['box_sha']}-{expected_context['lens_sha']}-"
            f"{expected_context['run_id']}-{expected_context['run_attempt']}")


def aggregate(root: Path, *, expected_context, pair, lens, files, box_files):
    auth.require(root.is_absolute() and root.resolve(strict=True) == root)
    names = {artifact_name(lane, expected_context) for lane in auth.LANES}
    auth.require(set(path.name for path in root.iterdir()) == names)
    seen_runs = set()
    for lane in auth.LANES:
        directory = root / artifact_name(lane, expected_context)
        auth.require(directory.is_dir() and directory.resolve(strict=True) == directory
                     and set(path.name for path in directory.iterdir()) == {"consumer.json", "volume-proof.json"})
        consumer = auth.document(directory / "consumer.json", 128 * 1024)
        raw_volume = auth.read(directory / "volume-proof.json", 16 * 1024)
        volume = json.loads(raw_volume, object_pairs_hook=auth.no_duplicates)
        auth.require(raw_volume == encoded(volume))
        auth.require(type(volume) is dict and type(volume.get("outer_run")) is str
                     and volume["outer_run"] not in seen_runs)
        seen_runs.add(volume["outer_run"])
        validate_lane(consumer, volume, expected_context=expected_context, lane=lane,
                      pair=pair, lens=lens, files=files, box_files=box_files)


def validate_expiry_decision(value, *, owner_pid, owner_start, guard_pid, guard_start, guard_source):
    auth.keys(value, ("schema", "decision", "owner_pid", "owner_start", "guard_pid", "guard_start",
        "custody_sha256", "guard_source_sha256", "lease_binding_sha256", "lease_sequence", "lease_cutoff",
        "lease_wall_cutoff", "execution_deadline", "cleanup_deadline", "decided_boottime", "decided_wall_ms",
        "owner_alive", "cancelled"))
    auth.require(type(value["schema"]) is int and value["schema"] == 1
                 and value["decision"] == "guard-selected-lease-expiry"
                 and value["owner_alive"] is True and value["cancelled"] is False
                 and type(value["lease_sequence"]) is int and value["lease_sequence"] == 2)
    for key, expected in (("owner_pid", owner_pid), ("owner_start", owner_start), ("guard_pid", guard_pid),
                          ("guard_start", guard_start), ("guard_source_sha256", guard_source)):
        auth.require(value[key] == expected)
    for key in ("custody_sha256", "guard_source_sha256", "lease_binding_sha256"):
        auth.sha(value[key])
    for key in ("lease_wall_cutoff", "execution_deadline", "cleanup_deadline", "decided_wall_ms"):
        auth.positive(value[key])
    for key in ("lease_cutoff", "decided_boottime"):
        auth.require(type(value[key]) in (int, float) and 0 < value[key] < value["cleanup_deadline"])
    auth.require(value["lease_cutoff"] < value["execution_deadline"] < value["cleanup_deadline"]
                 <= value["execution_deadline"] + 120
                 and value["decided_boottime"] < value["execution_deadline"]
                 and (value["decided_boottime"] >= value["lease_cutoff"]
                      or value["decided_wall_ms"] >= value["lease_wall_cutoff"]))


def validate_mechanism(value, *, trusted, revision, run_id, attempt, case, actors):
    """A closed mechanism record cannot qualify a driver or application."""
    auth.keys(value, ("schema", "scope", "result", "case", "context", "sdk", "observations",
                      "applications_accepted", "full_driver", "target_recreation", "native_qualified"))
    auth.require(type(value["schema"]) is int and value["schema"] == 1
                 and value["scope"] == "paperless-custody-mechanism" and value["result"] == "checks-passed"
                 and case in auth.CUSTODY_CASES and value["case"] == case
                 and type(value["applications_accepted"]) is int and value["applications_accepted"] == 0
                 and value["full_driver"] is False and value["target_recreation"] is False
                 and value["native_qualified"] is False)
    expected_box, _files = auth.custody_main_source(trusted, revision)
    auth.require(value["sdk"] == auth.custody_helper_policy(trusted))
    context_value = value["context"]
    auth.keys(context_value, ("run_id", "attempt", "workflow_sha", "box", "actors", "checked_at", "job"))
    auth.require(context_value["run_id"] == run_id and context_value["attempt"] == attempt
                 and context_value["workflow_sha"] == revision and context_value["box"] == expected_box
                 and context_value["job"] == "lanes")
    auth.keys(context_value["actors"], ("GITHUB_ACTOR", "GITHUB_TRIGGERING_ACTOR"))
    auth.require(context_value["actors"] == actors)
    auth.require(all(type(actor) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", actor) is not None
                     for actor in context_value["actors"].values()))
    auth.require(type(context_value["checked_at"]) is int and context_value["checked_at"] > 0)
    observed = value["observations"]
    auth.keys(observed, ("owner_pid", "owner_start", "guard_pid", "guard_start", "inner_peer", "role_objects", "view", "callbacks",
                        "close_before_removal", "owner_exited", "guard_exited", "core_absent", "storage_absent",
                        "private_absent", "calls", "read_bytes", "calls_upper_bound", "read_bytes_upper_bound",
                        "uncertain_attempt", "allowance_reused", "expiry_decision"))
    for key in ("owner_pid", "owner_start", "guard_pid", "guard_start"):
        auth.positive(observed[key])
    auth.require(observed["owner_pid"] != observed["guard_pid"])
    if case == "expiry":
        validate_expiry_decision(observed["expiry_decision"], owner_pid=observed["owner_pid"],
            owner_start=observed["owner_start"], guard_pid=observed["guard_pid"], guard_start=observed["guard_start"],
            guard_source=context_value["box"]["files"]["scripts/lib/docker-application-contract.py"])
    else:
        auth.require(observed["expiry_decision"] is None)
    auth.require(type(observed["callbacks"]) is list and 2 <= len(observed["callbacks"]) <= 4)
    for callback in observed["callbacks"]:
        auth.keys(callback, ("pid", "start", "sid"))
        for integer in callback.values():
            auth.positive(integer)
        auth.require(callback["sid"] == observed["owner_pid"]
                     and callback["pid"] not in {observed["owner_pid"], observed["guard_pid"]})
    auth.require(len({callback["pid"] for callback in observed["callbacks"]}) == len(observed["callbacks"]))
    auth.keys(observed["inner_peer"], ("pid", "start", "uid", "gid"))
    for integer in observed["inner_peer"].values():
        auth.positive(integer)
    roles = ("data", "media", "consume", "export", "pgdata", "redisdata")
    auth.keys(observed["role_objects"], roles)
    for identity in observed["role_objects"].values():
        auth.require(type(identity) is list and len(identity) == 2
                     and all(type(item) is int and item > 0 for item in identity))
    auth.require(len({tuple(identity) for identity in observed["role_objects"].values()}) == 6)
    auth.keys(observed["view"], ("root", "user_namespace", "mount_namespace", "graph", "outer_graph"))
    for identity in observed["view"].values():
        auth.require(type(identity) is list and len(identity) == 2
                     and all(type(item) is int and item > 0 for item in identity))
    auth.require(observed["view"]["graph"] == observed["view"]["outer_graph"]
                 and observed["view"]["graph"] not in observed["role_objects"].values())
    auth.require(all(observed[key] is True for key in ("close_before_removal", "owner_exited", "guard_exited",
                     "core_absent", "storage_absent", "private_absent")))
    auth.require(type(observed["calls"]) is int and 0 < observed["calls"] <= 256
                 and type(observed["read_bytes"]) is int and 0 < observed["read_bytes"] <= 16 * 1024 * 1024
                 and type(observed["calls_upper_bound"]) is int
                 and observed["calls"] <= observed["calls_upper_bound"] <= 256
                 and type(observed["read_bytes_upper_bound"]) is int
                 and observed["read_bytes"] <= observed["read_bytes_upper_bound"] <= 16 * 1024 * 1024
                 and observed["uncertain_attempt"] is (case != "positive") and observed["allowance_reused"] is False)


def main():
    if "--mechanism" in sys.argv[1:]:
        parser = argparse.ArgumentParser(description="Validate one main-only custody mechanism record")
        parser.add_argument("--mechanism", action="store_true", required=True)
        parser.add_argument("--trusted-root", type=Path, required=True)
        parser.add_argument("--trusted-sha", required=True)
        parser.add_argument("--artifacts", type=Path, required=True)
        parser.add_argument("--run-id", required=True)
        parser.add_argument("--attempt", required=True)
        parser.add_argument("--case", choices=auth.CUSTODY_CASES, required=True)
        args = parser.parse_args()
        auth.require(set(path.name for path in args.artifacts.iterdir()) == {"mechanism.json"})
        validate_mechanism(auth.document(args.artifacts / "mechanism.json", 128 * 1024),
            trusted=args.trusted_root, revision=args.trusted_sha, run_id=args.run_id, attempt=args.attempt,
            case=args.case, actors={name: os.environ.get(name, "") for name in ("GITHUB_ACTOR", "GITHUB_TRIGGERING_ACTOR")})
        return
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("trusted-root", "box-root", "lens-root", "verifier-root", "artifacts", "bindings"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("box-pr", "lens-pr", "run-id", "attempt"):
        parser.add_argument("--" + name, type=int, required=True)
    for name in ("box-sha", "lens-sha", "trusted-sha"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    pair, digest = auth.authorize(args.trusted_root, args.box_pr, args.box_sha, args.lens_pr, args.lens_sha)
    auth.require(auth.git(args.trusted_root, "rev-parse", "HEAD") == args.trusted_sha)
    box_files = auth.verify_source(args.box_root, pair["boxferry"])
    lens_files = auth.verify_source(args.lens_root, pair["docker_lens"])
    # Fresh aggregate tree: no source-side module is imported and no runtime is invoked.
    args.verifier_root.mkdir(mode=0o700)
    auth.copy_closure(box_files, args.verifier_root / "boxferry")
    auth.copy_closure(lens_files, args.verifier_root / "docker-lens")
    expected = context(pair, digest, args.trusted_sha, args.run_id, args.attempt)
    aggregate(args.artifacts, expected_context=expected, pair=pair, lens=args.lens_root,
              files=lens_files, box_files=box_files)
    transfer_spec = importlib.util.spec_from_file_location(
        "reviewed_aggregate_transfer", Path(__file__).with_name("reviewed-docker-consumer-transfer.py"))
    assert transfer_spec is not None and transfer_spec.loader is not None
    transfer = importlib.util.module_from_spec(transfer_spec)
    transfer_spec.loader.exec_module(transfer)
    transfer.validate_results(args.bindings, expected_context=expected, pair=pair,
                              lens=args.lens_root, results=args.artifacts)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, RecursionError, subprocess.SubprocessError):
        raise SystemExit("reviewed Docker consumer evidence rejected") from None
