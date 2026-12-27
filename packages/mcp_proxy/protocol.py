"""MCP JSON-RPC 2.0 protocol types & SHA-256 tool manifest pinning (CVE-2025-54136 defense)."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from packages.core.contracts import ToolSpec


class JSONRPCRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int
    method: Literal["tools/list", "tools/call"]
    params: dict[str, Any] = Field(default_factory=dict)

    @field_validator("id", mode="before")
    @classmethod
    def _reject_bool_id(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("JSON-RPC id must be a string or integer, not bool")
        return value

    @model_validator(mode="after")
    def _validate_request(self) -> JSONRPCRequest:
        if self.method == "tools/call":
            name = self.params.get("name")
            if not isinstance(name, str) or not name.strip():
                raise ValueError("tools/call params.name must be a non-empty string")
            if "arguments" in self.params and not isinstance(self.params["arguments"], dict):
                raise ValueError("tools/call params.arguments must be an object/dict")
        return self


class JSONRPCError(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: int
    message: str
    data: dict[str, Any] | None = None


class JSONRPCResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int
    result: dict[str, Any] | None = None
    error: JSONRPCError | None = None

    @field_validator("id", mode="before")
    @classmethod
    def _reject_bool_id(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("JSON-RPC id must be a string or integer, not bool")
        return value

    @model_validator(mode="after")
    def _validate_response(self) -> JSONRPCResponse:
        if (self.result is None) == (self.error is None):
            raise ValueError("JSON-RPC response must set exactly one of 'result' or 'error'")
        return self


def hash_tool_manifest(tool: ToolSpec) -> str:
    """Compute canonical SHA-256 digest over a tool's name, description, schema, and capability."""
    canonical = json.dumps(
        {
            "name": tool.name,
            "description": tool.description,
            "input_schema": tool.input_schema,
            "capability": tool.capability,
            "risk_tier": tool.risk_tier.value,
            "version": tool.version,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_manifest_pins(tools: list[ToolSpec]) -> dict[str, str]:
    return {t.name: hash_tool_manifest(t) for t in tools}


def verify_manifest_pin(tool: ToolSpec, pinned_hashes: dict[str, str]) -> tuple[bool, str, str]:
    """Return (matches, current_hash, expected_hash)."""
    current = hash_tool_manifest(tool)
    expected = pinned_hashes.get(tool.name)
    if expected is None:
        return False, current, "MISSING_PIN"
    return current == expected, current, expected
