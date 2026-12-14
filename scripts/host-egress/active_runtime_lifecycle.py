#!/usr/bin/env python3
"""Read the durable Agent Managed activation receipt from its host-backed volume.

This is a fail-closed provenance reader. It does not infer an activation from
Mihomo health, a config file hash, or Server telemetry alone.
"""
from __future__ import annotations

import json
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from active_runtime_config import ActiveRuntimeConfig, RuntimeConfigError, _read_protected_file


class ActiveLifecycleError(ValueError):
    pass


_REQUEST_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MAX_STATE_BYTES = 64 * 1024


@dataclass(frozen=True)
class ActiveRuntimeLifecycle:
    container_id: str
    request_id: str
    generation: int
    runtime_config_sha256: str
    state_path: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "container_id": self.container_id,
            "request_id": self.request_id,
            "generation": self.generation,
            "runtime_config_sha256": self.runtime_config_sha256,
            "state_path": self.state_path,
        }


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ActiveLifecycleError(f"duplicate lifecycle JSON member: {key}")
        result[key] = value
    return result


def read_active_runtime_lifecycle(
    active_config: ActiveRuntimeConfig, *, require_root: bool = True
) -> ActiveRuntimeLifecycle:
    """Bind request ID and generation to the exact active mounted config.

    The lifecycle file is adjacent to MIHOMO_HOME/config.yaml and is written
    atomically by the Agent. It is accepted only in fully activated Managed
    mode, with all durable generation counters and config digests agreeing.
    """
    if not isinstance(active_config, ActiveRuntimeConfig):
        raise ActiveLifecycleError("active config must be a validated provenance snapshot")
    state_path = Path(active_config.host_path).parent / ".s5m-runtime-state.json"
    try:
        raw, info = _read_protected_file(
            state_path, max_bytes=_MAX_STATE_BYTES, require_root=require_root
        )
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise ActiveLifecycleError("Agent lifecycle state must not be readable or writable by group/other")
        state = json.loads(raw, object_pairs_hook=_unique_object)
    except (OSError, RuntimeConfigError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ActiveLifecycleError(f"Agent lifecycle state is unavailable or unsafe: {exc}") from exc
    if not isinstance(state, dict):
        raise ActiveLifecycleError("Agent lifecycle state must be a JSON object")

    required = {
        "schema_version": 2,
        "mode": "managed",
        "policy_activated": True,
    }
    for key, expected in required.items():
        if state.get(key) != expected or type(state.get(key)) is not type(expected):
            raise ActiveLifecycleError(f"Agent lifecycle state is not fully activated Managed mode: {key}")

    generation_fields = (
        "generation", "applied_generation", "acknowledged_generation",
        "activated_generation", "last_known_good_generation",
    )
    generations = [state.get(key) for key in generation_fields]
    if any(type(value) is not int or value <= 0 for value in generations):
        raise ActiveLifecycleError("Agent lifecycle generation counters must be positive integers")
    if len(set(generations)) != 1:
        raise ActiveLifecycleError("Agent lifecycle generation counters do not agree")
    generation = generations[0]

    request_id = state.get("last_activated_request_id")
    if not isinstance(request_id, str) or not _REQUEST_ID.fullmatch(request_id):
        raise ActiveLifecycleError("Agent lifecycle active request ID is missing or invalid")

    for key in ("policy_sha256", "last_known_good_sha256"):
        value = state.get(key)
        if not isinstance(value, str) or not _SHA256.fullmatch(value):
            raise ActiveLifecycleError(f"Agent lifecycle {key} is not a lowercase SHA-256 digest")
        if value != active_config.sha256:
            raise ActiveLifecycleError(f"Agent lifecycle {key} does not match mounted active config bytes")

    return ActiveRuntimeLifecycle(
        container_id=active_config.container_id,
        request_id=request_id,
        generation=generation,
        runtime_config_sha256=active_config.sha256,
        state_path=str(state_path),
    )
