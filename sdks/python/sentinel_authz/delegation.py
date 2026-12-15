"""Sentinel Agent Mesh — Cryptographically Signed Delegation Chain Attenuation Helper."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

DELEGATION_HEADER = "X-Sentinel-Delegation"


class DelegationError(ValueError):
    """Raised when a delegation chain is tampered with, expired, cyclic, or exceeds max_depth."""


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def _hmac_sha256(secret: str | bytes, payload_b64: str) -> bytes:
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    return hmac.new(key, payload_b64.encode("ascii"), hashlib.sha256).digest()


def _enrich_active_otel_span(operation: str, chain: "DelegationChain") -> None:
    """Zero-cost optional OpenTelemetry enrichment: attaches sentinel.delegation.* tags if opentelemetry-api is active."""
    try:
        from opentelemetry import trace  # type: ignore[import-not-found]
    except Exception:
        return
    span = trace.get_current_span()
    if span is None or not span.is_recording():
        return
    span.set_attribute("sentinel.delegation.operation", operation)
    span.set_attribute("sentinel.delegation.depth", chain.delegation_depth)
    span.set_attribute("sentinel.delegation.max_depth", chain.max_depth)
    span.set_attribute("sentinel.delegation.root_principal", chain.root_principal)
    span.set_attribute("sentinel.delegation.workflow_id", chain.workflow_id)
    span.set_attribute("sentinel.delegation.tenant_id", chain.tenant_id)
    span.set_attribute("sentinel.delegation.hitl_approved", chain.hitl_approved)


@dataclass(frozen=True)
class DelegationChain:
    root_principal: str
    origin_role: str
    tenant_id: str
    workflow_id: str
    delegation_depth: int
    max_depth: int
    agent_chain: tuple[str, ...] = field(default_factory=tuple)
    allowed_scopes: tuple[str, ...] = field(default_factory=tuple)
    hitl_approved: bool = False
    expires_at_unix: int = 0

    @classmethod
    def start(
        cls,
        *,
        root_principal: str,
        origin_role: str,
        tenant_id: str,
        workflow_id: str,
        allowed_scopes: Sequence[str] = ("order_work", "get_update", "check_completion", "invoke_tool"),
        max_depth: int = 3,
        ttl_seconds: int = 900,
        hitl_approved: bool = False,
    ) -> "DelegationChain":
        if not root_principal.strip():
            raise DelegationError("root_principal is required")
        if max_depth < 1:
            raise DelegationError("max_depth must be >= 1")
        return cls(
            root_principal=root_principal.strip(),
            origin_role=origin_role.strip(),
            tenant_id=tenant_id.strip(),
            workflow_id=workflow_id.strip(),
            delegation_depth=0,
            max_depth=max_depth,
            agent_chain=(),
            allowed_scopes=tuple(dict.fromkeys(allowed_scopes)),
            hitl_approved=hitl_approved,
            expires_at_unix=int(time.time()) + max(30, ttl_seconds),
        )

    def next_hop(
        self,
        calling_agent_id: str,
        *,
        attenuate_scopes: Sequence[str] | None = None,
        hitl_approved: bool | None = None,
    ) -> "DelegationChain":
        agent = calling_agent_id.strip()
        if not agent:
            raise DelegationError("calling_agent_id is required")
        if agent in self.agent_chain:
            raise DelegationError(f"Agent invocation loop detected: '{agent}' is already in agent_chain")
        next_depth = self.delegation_depth + 1
        if next_depth > self.max_depth:
            raise DelegationError(
                f"Delegation depth {next_depth} exceeds max_depth {self.max_depth}"
            )
        if attenuate_scopes is not None:
            requested = set(attenuate_scopes)
            next_scopes = tuple(s for s in self.allowed_scopes if s in requested)
        else:
            next_scopes = self.allowed_scopes

        return DelegationChain(
            root_principal=self.root_principal,
            origin_role=self.origin_role,
            tenant_id=self.tenant_id,
            workflow_id=self.workflow_id,
            delegation_depth=next_depth,
            max_depth=self.max_depth,
            agent_chain=(*self.agent_chain, agent),
            allowed_scopes=next_scopes,
            hitl_approved=self.hitl_approved if hitl_approved is None else (self.hitl_approved or hitl_approved),
            expires_at_unix=self.expires_at_unix,
        )

    def sign(self, secret: str | bytes) -> str:
        payload_dict = {
            "root_principal": self.root_principal,
            "origin_role": self.origin_role,
            "tenant_id": self.tenant_id,
            "workflow_id": self.workflow_id,
            "delegation_depth": self.delegation_depth,
            "max_depth": self.max_depth,
            "agent_chain": list(self.agent_chain),
            "allowed_scopes": list(self.allowed_scopes),
            "hitl_approved": self.hitl_approved,
            "expires_at_unix": self.expires_at_unix,
        }
        payload_b64 = _b64url_encode(json.dumps(payload_dict, separators=(",", ":")).encode("utf-8"))
        sig_b64 = _b64url_encode(_hmac_sha256(secret, payload_b64))
        return f"{payload_b64}.{sig_b64}"

    def to_headers(self, secret: str | bytes) -> dict[str, str]:
        return {DELEGATION_HEADER: self.sign(secret)}

    @classmethod
    def verify(cls, token: str, secret: str | bytes, *, now_unix: int | None = None) -> "DelegationChain":
        parts = token.strip().split(".")
        if len(parts) != 2:
            raise DelegationError("Malformed X-Sentinel-Delegation token")
        payload_b64, sig_b64 = parts
        try:
            provided_sig = _b64url_decode(sig_b64)
        except Exception as exc:
            raise DelegationError("Malformed delegation signature") from exc

        expected_sig = _hmac_sha256(secret, payload_b64)
        if not hmac.compare_digest(provided_sig, expected_sig):
            raise DelegationError("Invalid X-Sentinel-Delegation HMAC-SHA256 signature")

        try:
            raw = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except Exception as exc:
            raise DelegationError("Malformed delegation payload JSON") from exc

        now = int(time.time()) if now_unix is None else now_unix
        expires_at = int(raw.get("expires_at_unix", 0))
        if expires_at > 0 and now > expires_at:
            raise DelegationError("X-Sentinel-Delegation token has expired")

        depth = int(raw.get("delegation_depth", 0))
        max_depth = int(raw.get("max_depth", 0))
        if depth > max_depth:
            raise DelegationError(f"Delegation depth {depth} exceeds max_depth {max_depth}")

        chain = cls(
            root_principal=str(raw["root_principal"]),
            origin_role=str(raw.get("origin_role", "")),
            tenant_id=str(raw.get("tenant_id", "")),
            workflow_id=str(raw.get("workflow_id", "")),
            delegation_depth=depth,
            max_depth=max_depth,
            agent_chain=tuple(raw.get("agent_chain", [])),
            allowed_scopes=tuple(raw.get("allowed_scopes", [])),
            hitl_approved=bool(raw.get("hitl_approved", False)),
            expires_at_unix=expires_at,
        )
        _enrich_active_otel_span("verify", chain)
        return chain

    @classmethod
    def from_headers(cls, headers: Mapping[str, str], secret: str | bytes) -> "DelegationChain":
        for k, v in headers.items():
            if k.lower() == DELEGATION_HEADER.lower():
                return cls.verify(v, secret)
        raise DelegationError(f"Missing {DELEGATION_HEADER} header")

    def to_sentinel_context(self, *, delegation_signed: bool = True) -> dict[str, Any]:
        _enrich_active_otel_span("to_sentinel_context", self)
        return {
            "workflow_id": self.workflow_id,
            "delegation_depth": self.delegation_depth,
            "origin_role": self.origin_role,
            "hitl_approved": self.hitl_approved,
            "delegation_signed": delegation_signed,
            "root_principal": self.root_principal,
            "agent_chain": list(self.agent_chain),
            "allowed_scopes": list(self.allowed_scopes),
        }
