from __future__ import annotations

from typing import Any, Optional

from .grpc_transport import GrpcSentinelTransport
from .http_transport import HttpSentinelTransport
from .models import AppKeyPolicy, CanRequest, SentinelClientOptions, Transport
from .telemetry import SentinelTelemetryHelper


class SentinelClient:
    """
    Official Sentinel v2 Python client with 1:1 HTTP & gRPC transport parity.
    Authenticate SDK-to-service calls with a scoped App API Key (`options.api_key`).
    """

    def __init__(self, options: SentinelClientOptions):
        self._default_app_id = options.default_app_id
        telemetry = SentinelTelemetryHelper(options)
        telemetry.log_initialized(options)
        self._transport: Any = (
            GrpcSentinelTransport(options, telemetry)
            if options.transport == Transport.GRPC
            else HttpSentinelTransport(options, telemetry)
        )

        self.authz = _AuthzSubClient(self)
        self.policies = _PoliciesSubClient(self)
        self.tenants = _TenantsSubClient(self)
        self.entities = _EntitiesSubClient(self)
        self.roles = _RolesSubClient(self)
        self.audit = _AuditSubClient(self)
        self.api_keys = _ApiKeysSubClient(self)
        self.admin = _AdminSubClient(self)
        self.playground = _PlaygroundSubClient(self)

    def _resolve_app(self, app_id: Optional[str]) -> str:
        resolved = app_id or self._default_app_id
        if not resolved:
            raise ValueError("An app_id must be provided on the call or via SentinelClientOptions.default_app_id.")
        return resolved

    def close(self) -> None:
        self._transport.close()

    def __enter__(self) -> SentinelClient:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


class _AuthzSubClient:
    def __init__(self, parent: SentinelClient): self._p = parent
    def can(self, req: CanRequest | dict[str, Any], app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.can(self._p._resolve_app(app_id), req)
    def can_batch(self, req: dict[str, Any], app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.can_batch(self._p._resolve_app(app_id), req)
    def permissions(self, req: dict[str, Any], app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.permissions(self._p._resolve_app(app_id), req)
    def explain(self, req: dict[str, Any], app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.explain(self._p._resolve_app(app_id), req)


class _PoliciesSubClient:
    def __init__(self, parent: SentinelClient): self._p = parent
    def list(self, app_id: Optional[str] = None) -> list[dict[str, Any]]:
        return self._p._transport.list_policies(self._p._resolve_app(app_id))
    def create(self, req: dict[str, Any], app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.create_policy(self._p._resolve_app(app_id), req)
    def publish_bundle(self, req: dict[str, Any], policy_id: str = "default", app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.publish_policy_bundle(self._p._resolve_app(app_id), policy_id, req)
    def list_versions(self, policy_id: str = "default", app_id: Optional[str] = None) -> list[dict[str, Any]]:
        return self._p._transport.list_policy_versions(self._p._resolve_app(app_id), policy_id)
    def get_version(self, version: int, policy_id: str = "default", app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.get_policy_version(self._p._resolve_app(app_id), policy_id, version)
    def activate_version(self, version: int, reason: str, policy_id: str = "default", app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.activate_policy_version(self._p._resolve_app(app_id), policy_id, version, reason)
    def list_activations(self, policy_id: Optional[str] = None, app_id: Optional[str] = None) -> list[dict[str, Any]]:
        return self._p._transport.list_policy_activations(self._p._resolve_app(app_id), policy_id)
    def generate(self, req: dict[str, Any], app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.generate_policy(self._p._resolve_app(app_id), req)


class _TenantsSubClient:
    def __init__(self, parent: SentinelClient): self._p = parent
    def list(self, app_id: Optional[str] = None) -> list[dict[str, Any]]:
        return self._p._transport.list_tenants(self._p._resolve_app(app_id))
    def register(self, req: dict[str, Any], app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.register_tenant(self._p._resolve_app(app_id), req)
    def assign_policy(self, tenant_id: str, req: dict[str, Any], app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.assign_tenant_policy(self._p._resolve_app(app_id), tenant_id, req)


class _EntitiesSubClient:
    def __init__(self, parent: SentinelClient): self._p = parent
    def sync(self, req: dict[str, Any], app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.sync_entities(self._p._resolve_app(app_id), req)
    def list(self, entity_type: Optional[str] = None, tenant_id: Optional[str] = None, app_id: Optional[str] = None) -> list[dict[str, Any]]:
        return self._p._transport.list_entities(self._p._resolve_app(app_id), entity_type, tenant_id)
    def register_service_principal(self, req: dict[str, Any], app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.register_service_principal(self._p._resolve_app(app_id), req)
    def list_m2m_clients(self, app_id: Optional[str] = None) -> list[dict[str, Any]]:
        return self._p._transport.list_m2m_clients(self._p._resolve_app(app_id))


class _RolesSubClient:
    def __init__(self, parent: SentinelClient): self._p = parent
    def list_grants(self, tenant_id: Optional[str] = None, app_id: Optional[str] = None) -> list[dict[str, Any]]:
        return self._p._transport.list_role_grants(self._p._resolve_app(app_id), tenant_id)
    def grant_permanent(self, principal_type: str, principal_id: str, req: dict[str, Any], app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.grant_permanent_role(self._p._resolve_app(app_id), principal_type, principal_id, req)
    def grant_temporary(self, principal_type: str, principal_id: str, req: dict[str, Any], app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.grant_temporary_role(self._p._resolve_app(app_id), principal_type, principal_id, req)
    def revoke_grant(self, principal_type: str, principal_id: str, grant_id: str, app_id: Optional[str] = None) -> bool:
        return self._p._transport.revoke_role_grant(self._p._resolve_app(app_id), principal_type, principal_id, grant_id)


class _AuditSubClient:
    def __init__(self, parent: SentinelClient): self._p = parent
    def query_app(self, tenant_id: Optional[str] = None, category: Optional[str] = None, outcome: Optional[str] = None, search: Optional[str] = None, limit: Optional[int] = None, app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.query_app_audit(self._p._resolve_app(app_id), tenant_id, category, outcome, search, limit)


class _ApiKeysSubClient:
    def __init__(self, parent: SentinelClient): self._p = parent
    def list(self, app_id: Optional[str] = None) -> list[dict[str, Any]]:
        return self._p._transport.list_api_keys(self._p._resolve_app(app_id))
    def create(self, req: dict[str, Any], app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.create_api_key(self._p._resolve_app(app_id), req)
    def register_external(self, req: dict[str, Any], app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.register_external_api_key(self._p._resolve_app(app_id), req)
    def update_policy(self, key_id: str, policy: AppKeyPolicy | dict[str, Any], app_id: Optional[str] = None) -> dict[str, Any]:
        return self._p._transport.update_api_key_policy(self._p._resolve_app(app_id), key_id, policy)
    def revoke(self, key_id: str, app_id: Optional[str] = None) -> bool:
        return self._p._transport.revoke_api_key(self._p._resolve_app(app_id), key_id)


class _AdminSubClient:
    def __init__(self, parent: SentinelClient): self._p = parent
    def list_apps(self) -> list[dict[str, Any]]: return self._p._transport.list_apps()
    def register_app(self, req: dict[str, Any]) -> dict[str, Any]: return self._p._transport.register_app(req)
    def query_global_audit(self, app_id: Optional[str] = None, tenant_id: Optional[str] = None, category: Optional[str] = None, outcome: Optional[str] = None, search: Optional[str] = None, limit: Optional[int] = None) -> dict[str, Any]:
        return self._p._transport.query_global_audit(app_id, tenant_id, category, outcome, search, limit)
    def get_system_health(self) -> dict[str, Any]: return self._p._transport.get_system_health()


class _PlaygroundSubClient:
    def __init__(self, parent: SentinelClient): self._p = parent
    def evaluate(self, req: dict[str, Any]) -> dict[str, Any]: return self._p._transport.playground_evaluate(req)
    def generate(self, req: dict[str, Any]) -> dict[str, Any]: return self._p._transport.playground_generate(req)
