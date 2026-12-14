"""Approved immutable inputs for the private KubernetesLens development comparator."""

from __future__ import annotations

import hashlib
import tomllib
from pathlib import Path
from typing import Any

from .contracts import ContractError
from .private_api_delta import REGISTRY

DATA = Path(__file__).with_name("locked_semver_data")
SOURCE_PATCH_SHA = "b8b11f96d5bf4df2fe80f1b30ccba47974de51f099cad16aa7986f5c15d7d86a"
ARCHIVE_SHA = "19851f36d06d163d810113105ad062d6e086f065ca2612d157fbfeabfb3e67fd"
UPSTREAM_COMMIT = "4297e8b5f6306531375ba2ba332171e5792b4c38"
STOCK_LOCK_SHA = "531a685647e40d502e007333b297897724c475aa37a3793395e4a82788d675e9"
TOOL_LOCK_SHA = "d0e95c02c9c0832930d934e26cf95b7a6d7e209582d7218cb36a90c31bf604d8"
BASELINE_LOCK_SHA = "b8cdbc0b4bd8e03ed4ebe3002ac9bdf74f260d68d00d9fcfea1fac8d8f2cfaea"
BASELINES = frozenset(
    {
        "0b6b3474d8a3b84e4f29f7dc5480d471af2c0062",
        "ef5b6b193bd8d1268cbb5778c7987235e1e65db1",
    }
)
REPOSITORY = "Strukturpiloten/kubernetes-lens"
PACKAGE = "kubernetes-lens"
POLICY_PATH = "scripts/validation-policy.json"
POLICY_BLOB = "20ba250f5b68133bd9ef4fdefa876eab10f86721"
TARGET = "x86_64-unknown-linux-gnu"
CHANNEL = "1.98.1"
MODE = "private-locked-git"


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verified(path: Path, expected: str) -> Path:
    if path.is_symlink() or not path.is_file() or digest(path) != expected:
        raise ContractError(f"reviewed private tool input differs: {path.name}")
    return path


def registry_packages(lock: Path) -> dict[tuple[str, str], dict[str, Any]]:
    packages = {}
    for row in tomllib.loads(lock.read_text())["package"]:
        if "source" not in row:
            continue
        key = row["name"], row["version"]
        if row["source"] != REGISTRY or key in packages:
            raise ContractError("unsupported private comparator lock source or duplicate identity")
        packages[key] = row
    return packages
