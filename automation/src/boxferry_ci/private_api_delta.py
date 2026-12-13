"""Inert admission contract for the reviewed private Cargo lock delta.

The protected BoxFerry reader acquires one optional regular patch from each exact
Git tree and decodes only the approved bytes. Its registry records retain the
ordinary 72-hour, checksum and yank checks. No executable or license policy is
part of this prerequisite.
"""

from __future__ import annotations

import hashlib
import re
import tomllib

from .contracts import ContractError

PRODUCER_REPOSITORY = "Strukturpiloten/boxferry"
LOCK_PATCH_PATH = "automation/src/boxferry_ci/locked_semver_data/proposed-tool-lock-v2.patch"
LOCK_PATCH_SHA = "cc629e690c40f225643cd9aa29c63e12a57bf40dc564c06725d907a7227950c6"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def lock_delta(raw: bytes) -> dict[tuple[str, str], str]:
    """Read registry entries from the approved inert lock patch without running patch or Cargo."""
    if hashlib.sha256(raw).hexdigest() != LOCK_PATCH_SHA:
        raise ContractError("private comparator lock patch is outside the trusted admission scope")
    introduced = {}
    for hunk in re.split(r"^@@ .*\n", raw.decode(), flags=re.MULTILINE)[1:]:
        # Each reviewed hunk contains one package's identity and possibly part of an array.
        # The exact patch hash bounds this decoder to the reviewed input shape.
        lines = [
            line[1:]
            for line in hunk.splitlines()
            if line.startswith((" ", "+"))
            and line[1:].startswith(("name = ", "version = ", "source = ", "checksum = "))
        ]
        package = tomllib.loads("\n".join(lines))
        if (
            set(package) != {"name", "version", "source", "checksum"}
            or package["source"] != REGISTRY
        ):
            raise ContractError("private comparator lock delta is not a canonical registry input")
        introduced[(package["name"], package["version"])] = package["checksum"]
    if len(introduced) != 6:
        raise ContractError("private comparator lock delta does not identify six registry versions")
    return introduced
