from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

from .models import (
    AppKeyPolicy,
    CanRequest,
    SentinelClientOptions,
    SentinelError,
    SentinelForbiddenError,
    SentinelNotFoundError,
    SentinelRequestContext,
    SentinelUnauthorizedError,
    SentinelValidationError,
    Transport,
)
from .telemetry import SentinelTelemetryHelper


class HttpSentinelTransport:
    def __init__(self, options: SentinelClientOptions, telemetry: Optional[SentinelTelemetryHelper] = None):
        self._options = options
        self._base_url = options.endpoint.rstrip("/")
        self._telemetry = telemetry or SentinelTelemetryHelper(options)

    def _headers(self, method: str, path: str, body: Optional[str]) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self._options.api_key:
            headers["X-Api-Key"] = self._options.api_key
        if self._options.bearer_token_provider:
            token = self._options.bearer_token_provider()
            if token:
                headers["Authorization"] = f"Bearer {token}"
        if self._options.platform_admin_key:
            headers["X-Platform-Admin-Key"] = self._options.platform_admin_key
        if self._options.oauth_client_id:
            headers["X-OAuth-Client-Id"] = self._options.oauth_client_id
        if self._options.auth_headers_provider:
            headers.update(
                self._options.auth_headers_provider(
                    SentinelRequestContext(method=method, path=path, body=body, transport=Transport.HTTP)
                )
            )
        return headers

    def _request(self, method: str, path: str, body: Optional[dict[str, Any]] = None) -> Any:
        json_body = json.dumps(body) if body is not None else None
        data = json_body.encode("utf-8") if json_body is not None else None
        headers = self._headers(method, path, json_body)
        with self._telemetry.instrument(method.lower(), path, carrier=headers) as state:
            req = urllib.request.Request(
                url=f"{self._base_url}{path}",
                data=data,
                headers=headers,
                method=method,
            )
            try:
                with urllib.request.urlopen(req, timeout=self._options.timeout_seconds) as resp:
                    if resp.status == 204:
                        return None
                    raw = resp.read().decode("utf-8")
                    return json.loads(raw) if raw else None
            except urllib.error.HTTPError as e:
                state["status_code"] = e.code
                detail = e.read().decode("utf-8", errors="replace")
                if e.code == 401:
                    raise SentinelUnauthorizedError(detail) from e
                if e.code == 403:
                    raise SentinelForbiddenError(detail) from e
                if e.code == 404:
                    raise SentinelNotFoundError(detail) from e
                if e.code in (400, 422):
                    raise SentinelValidationError(detail) from e
                raise SentinelError(f"Sentinel HTTP {e.code}: {detail}", e.code) from e

    def _delete(self, path: str) -> bool:
        try:
            self._request("DELETE", path)
            return True
        except SentinelNotFoundError:
            return False

    @staticmethod
    def _qs(**params: Any) -> str:
        filtered = {k: str(v) for k, v in params.items() if v is not None and v != ""}
        return f"?{urllib.parse.urlencode(filtered)}" if filtered else ""

    # Data Plane
    def can(self, app_id: str, req: CanRequest | dict[str, Any]) -> dict[str, Any]:
        payload = req.to_dict() if isinstance(req, CanRequest) else req
        return self._request("POST", f"/api/v1/apps/{app_id}/authorize/can", payload)

    def can_batch(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/apps/{app_id}/authorize/can-batch", req)

    def permissions(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/apps/{app_id}/authorize/permissions", req)

    def explain(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/apps/{app_id}/authorize/explain", req)

    # Playground
    def playground_evaluate(self, req: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/v1/playground/evaluate", req)

    def playground_generate(self, req: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/v1/playground/generate", req)

    # Policies
    def list_policies(self, app_id: str) -> list[dict[str, Any]]:
        return self._request("GET", f"/api/v1/apps/{app_id}/policies")

    def create_policy(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/apps/{app_id}/policies", req)

    def publish_policy_bundle(self, app_id: str, policy_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/apps/{app_id}/policies/{policy_id}/bundles", req)

    def list_policy_versions(self, app_id: str, policy_id: str) -> list[dict[str, Any]]:
        return self._request("GET", f"/api/v1/apps/{app_id}/policies/{policy_id}/versions")

    def get_policy_version(self, app_id: str, policy_id: str, version: int) -> dict[str, Any]:
        return self._request("GET", f"/api/v1/apps/{app_id}/policies/{policy_id}/versions/{version}")

    def activate_policy_version(self, app_id: str, policy_id: str, version: int, reason: str) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/apps/{app_id}/policies/{policy_id}/versions/{version}/activate", {"reason": reason})

    def list_policy_activations(self, app_id: str, policy_id: Optional[str] = None) -> list[dict[str, Any]]:
        return self._request("GET", f"/api/v1/apps/{app_id}/policy-bundles/activations{self._qs(policyId=policy_id)}")

    def generate_policy(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/apps/{app_id}/policies/generate", req)

    # Tenants
    def list_tenants(self, app_id: str) -> list[dict[str, Any]]:
        return self._request("GET", f"/api/v1/apps/{app_id}/tenants")

    def register_tenant(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/apps/{app_id}/tenants", req)

    def assign_tenant_policy(self, app_id: str, tenant_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._request("PUT", f"/api/v1/apps/{app_id}/tenants/{tenant_id}/policy", req)

    # Entities & M2M
    def sync_entities(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._request("PUT", f"/api/v1/apps/{app_id}/entities", req)

    def list_entities(self, app_id: str, entity_type: Optional[str] = None, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
        return self._request("GET", f"/api/v1/apps/{app_id}/entities{self._qs(entityType=entity_type, tenantId=tenant_id)}")

    def register_service_principal(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/apps/{app_id}/service-principals", req)

    def list_m2m_clients(self, app_id: str) -> list[dict[str, Any]]:
        return self._request("GET", f"/api/v1/apps/{app_id}/m2m-clients")

    # Roles
    def list_role_grants(self, app_id: str, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
        return self._request("GET", f"/api/v1/apps/{app_id}/role-grants{self._qs(tenantId=tenant_id)}")

    def grant_permanent_role(self, app_id: str, principal_type: str, principal_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/apps/{app_id}/principals/{principal_type}/{principal_id}/roles", req)

    def grant_temporary_role(self, app_id: str, principal_type: str, principal_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/apps/{app_id}/principals/{principal_type}/{principal_id}/temporary-roles", req)

    def revoke_role_grant(self, app_id: str, principal_type: str, principal_id: str, grant_id: str) -> bool:
        return self._delete(f"/api/v1/apps/{app_id}/principals/{principal_type}/{principal_id}/role-grants/{grant_id}")

    # Audit
    def query_app_audit(self, app_id: str, tenant_id: Optional[str] = None, category: Optional[str] = None, outcome: Optional[str] = None, search: Optional[str] = None, limit: Optional[int] = None) -> dict[str, Any]:
        qs = self._qs(tenantId=tenant_id, category=category, outcome=outcome, search=search, limit=limit)
        return self._request("GET", f"/api/v1/apps/{app_id}/audit-trail{qs}")

    # App API Keys
    def list_api_keys(self, app_id: str) -> list[dict[str, Any]]:
        return self._request("GET", f"/api/v1/apps/{app_id}/api-keys")

    def create_api_key(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/apps/{app_id}/api-keys", req)

    def register_external_api_key(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/apps/{app_id}/api-keys/external", req)

    def update_api_key_policy(self, app_id: str, key_id: str, policy: AppKeyPolicy | dict[str, Any]) -> dict[str, Any]:
        p = policy.to_dict() if isinstance(policy, AppKeyPolicy) else policy
        return self._request("PUT", f"/api/v1/apps/{app_id}/api-keys/{key_id}/policy", {"policy": p})

    def revoke_api_key(self, app_id: str, key_id: str) -> bool:
        return self._delete(f"/api/v1/apps/{app_id}/api-keys/{key_id}")

    # Admin
    def list_apps(self) -> list[dict[str, Any]]:
        return self._request("GET", "/api/v1/admin/apps")

    def register_app(self, req: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/v1/admin/apps", req)

    def query_global_audit(self, app_id: Optional[str] = None, tenant_id: Optional[str] = None, category: Optional[str] = None, outcome: Optional[str] = None, search: Optional[str] = None, limit: Optional[int] = None) -> dict[str, Any]:
        qs = self._qs(appId=app_id, tenantId=tenant_id, category=category, outcome=outcome, search=search, limit=limit)
        return self._request("GET", f"/api/v1/admin/audit-trail{qs}")

    def get_system_health(self) -> dict[str, Any]:
        return self._request("GET", "/api/v1/admin/health/components")

    def close(self) -> None:
        pass
