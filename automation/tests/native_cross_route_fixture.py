"""Portable construction of one simulated approval for both native retry routes."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_routes
from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_native_retained_policy as retained


def encode(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def approved_files(
    common: dict[str, Any],
    epoch: dict[str, Any],
    *,
    ordinary_protection: str,
    retained_policy: dict[str, Any] | None = None,
    retained_protection: str | None = None,
) -> dict[str, bytes]:
    """Seal before the ordinary opening and carry exact bytes through the retained opening."""
    record = {**common, "protection": ordinary_protection, "epoch": epoch}
    record.pop("owner_evidence", None)
    record["owner_evidence"] = policy._digest(record)
    raw = encode(record)
    approval = {
        "owner_evidence": record["owner_evidence"],
        "source_inventory": record["source_inventory"],
        "record": hashlib.sha256(raw).hexdigest(),
    }
    files = {
        policy.PATH: raw,
        policy._EPOCH_PATH: encode(epoch),
        policy._APPROVAL_PATH: encode({**approval, "schema": "boxferry.native-retry-approval.v1"}),
    }
    if retained_policy is not None:
        assert retained_protection is not None
        files[retained.POLICY_PATH] = encode(
            {
                **retained_policy,
                "protection": retained_protection,
                "cutover": approval["record"],
                "shared_history": approval,
            }
        )
    return files


def protections(api: core.GitHub) -> tuple[str, str]:
    """Use exactly the existing live-shaped rules and bypass reads for both commitments."""
    facts, rules = recovery.protection_with_rules(api, "main")
    return retry_routes._digest((rules, facts["required_ci_binding"])), retry_routes._digest(facts)
