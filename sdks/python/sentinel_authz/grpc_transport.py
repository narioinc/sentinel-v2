from __future__ import annotations

import json
from typing import Any, Optional

from .models import (
    AppKeyPolicy,
    CanRequest,
    SentinelClientOptions,
    SentinelError,
    SentinelForbiddenError,
    SentinelNotFoundError,
    SentinelUnauthorizedError,
    SentinelValidationError,
)
from .telemetry import SentinelTelemetryHelper


class GrpcSentinelTransport:
    """
    gRPC transport backed by grpcio + generated stubs from sdks/proto/authz.proto.
    Generate stubs with:
      python -m grpc_tools.protoc -I../proto --python_out=sentinel_authz/generated --grpc_python_out=sentinel_authz/generated ../proto/authz.proto
    """

    def __init__(self, options: SentinelClientOptions, telemetry: Optional[SentinelTelemetryHelper] = None):
        try:
            import grpc  # type: ignore
            from .generated import authz_pb2, authz_pb2_grpc  # type: ignore
        except ImportError as exc:
            raise ImportError(
                "gRPC transport requires 'sentinel-authz-sdk[grpc]' (grpcio + protobuf) and generated stubs."
            ) from exc

        self._grpc = grpc
        self._pb = authz_pb2
        self._options = options
        self._telemetry = telemetry or SentinelTelemetryHelper(options)

        target = (options.grpc_endpoint or options.endpoint).replace("https://", "").replace("http://", "").rstrip("/")
        use_tls = options.grpc_use_tls if options.grpc_use_tls is not None else options.endpoint.startswith("https://")
        self._channel = grpc.secure_channel(target, grpc.ssl_channel_credentials()) if use_tls else grpc.insecure_channel(target)

        self._data_plane = authz_pb2_grpc.AuthzDataPlaneStub(self._channel)
        self._control_plane = authz_pb2_grpc.AuthzControlPlaneStub(self._channel)
        self._admin = authz_pb2_grpc.AuthzAdminStub(self._channel)
        self._playground = authz_pb2_grpc.AuthzPlaygroundStub(self._channel)

    def _metadata(self) -> list[tuple[str, str]]:
        md: list[tuple[str, str]] = []
        if self._options.api_key:
            md.append(("x-api-key", self._options.api_key))
        if self._options.bearer_token_provider:
            token = self._options.bearer_token_provider()
            if token:
                md.append(("authorization", f"Bearer {token}"))
        if self._options.platform_admin_key:
            md.append(("x-platform-admin-key", self._options.platform_admin_key))
        if self._options.oauth_client_id:
            md.append(("x-oauth-client-id", self._options.oauth_client_id))
        return md

    def _exec(self, rpc_callable: Any, req: Any) -> Any:
        op = getattr(rpc_callable, "_method", b"grpc")
        if isinstance(op, bytes):
            op = op.decode("utf-8", errors="replace")
        carrier: dict[str, str] = {}
        with self._telemetry.instrument(str(op), "platform.authz.v1", carrier=carrier) as state:
            md = self._metadata()
            for k, v in carrier.items():
                md.append((k.lower(), v))
            try:
                return rpc_callable(req, metadata=md, timeout=self._options.timeout_seconds)
            except self._grpc.RpcError as exc:
                code = exc.code()
                detail = exc.details() or str(exc)
                if code == self._grpc.StatusCode.UNAUTHENTICATED:
                    state["status_code"] = 401
                    raise SentinelUnauthorizedError(detail) from exc
                if code == self._grpc.StatusCode.PERMISSION_DENIED:
                    state["status_code"] = 403
                    raise SentinelForbiddenError(detail) from exc
                if code == self._grpc.StatusCode.NOT_FOUND:
                    state["status_code"] = 404
                    raise SentinelNotFoundError(detail) from exc
                if code == self._grpc.StatusCode.INVALID_ARGUMENT:
                    state["status_code"] = 422
                    raise SentinelValidationError(detail) from exc
                state["status_code"] = 500
                raise SentinelError(f"Sentinel gRPC {code}: {detail}") from exc

    def _to_principal(self, p: dict[str, Any]) -> Any:
        return self._pb.PrincipalInput(
            type=p["type"],
            id=p["id"],
            roles=p.get("roles") or [],
            attributes_json=json.dumps(p["attributes"]) if p.get("attributes") else "",
        )

    def _to_resource(self, r: dict[str, Any]) -> Any:
        return self._pb.ResourceInput(
            type=r["type"],
            id=r["id"],
            parents=[self._pb.GrpcEntityRef(type=x["type"], id=x["id"]) for x in (r.get("parents") or [])],
            attributes_json=json.dumps(r["attributes"]) if r.get("attributes") else "",
        )

    def can(self, app_id: str, req: CanRequest | dict[str, Any]) -> dict[str, Any]:
        d = req.to_dict() if isinstance(req, CanRequest) else req
        rpc_req = self._pb.DataPlaneCanRequest(
            app_id=app_id,
            principal=self._to_principal(d["principal"]),
            action=d["action"],
            resource=self._to_resource(d["resource"]),
            context_json=json.dumps(d["context"]) if d.get("context") else "",
            additional_entities_json=json.dumps(d["additionalEntities"]) if d.get("additionalEntities") else "",
            tenant_id=d.get("tenantId") or "",
        )
        r = self._exec(self._data_plane.CheckCan, rpc_req)
        return {
            "allowed": r.allowed,
            "decision": r.decision,
            "policyVersion": r.policy_version,
            "determiningPolicies": list(r.determining_policies),
            "errors": list(r.errors),
            "evaluationDurationMs": r.evaluation_duration_ms,
            "policyId": r.policy_id,
        }

    def can_batch(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        rpc_req = self._pb.DataPlaneCanBatchRequest(
            app_id=app_id,
            principal=self._to_principal(req["principal"]),
            items=[
                self._pb.DataPlaneCanBatchItem(
                    correlation_id=i["correlationId"],
                    action=i["action"],
                    resource=self._to_resource(i["resource"]),
                )
                for i in req["items"]
            ],
            context_json=json.dumps(req["context"]) if req.get("context") else "",
            tenant_id=req.get("tenantId") or "",
        )
        r = self._exec(self._data_plane.CheckCanBatch, rpc_req)
        return {
            "policyVersion": r.policy_version,
            "results": [
                {"correlationId": x.correlation_id, "allowed": x.allowed, "determiningPolicies": list(x.determining_policies)}
                for x in r.results
            ],
            "evaluationDurationMs": r.evaluation_duration_ms,
            "policyId": r.policy_id,
        }

    def permissions(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        rpc_req = self._pb.DataPlanePermissionsRequest(
            app_id=app_id,
            principal=self._to_principal(req["principal"]),
            resource=self._to_resource(req["resource"]),
            candidate_actions=req.get("filterActions") or [],
            context_json=json.dumps(req["context"]) if req.get("context") else "",
            tenant_id=req.get("tenantId") or "",
        )
        r = self._exec(self._data_plane.GetPermissions, rpc_req)
        return {
            "policyVersion": r.policy_version,
            "permissions": list(r.allowed_actions),
            "denied": {a: {"reason": "Denied by policy"} for a in r.denied_actions},
            "evaluationDurationMs": r.evaluation_duration_ms,
            "policyId": r.policy_id,
        }

    def explain(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        rpc_req = self._pb.DataPlaneExplainRequest(
            app_id=app_id,
            principal=self._to_principal(req["principal"]),
            action=req["action"],
            resource=self._to_resource(req["resource"]),
            context_json=json.dumps(req["context"]) if req.get("context") else "",
            additional_entities_json=json.dumps(req["additionalEntities"]) if req.get("additionalEntities") else "",
            tenant_id=req.get("tenantId") or "",
        )
        return json.loads(self._exec(self._data_plane.ExplainDecision, rpc_req).explain_json)

    def _json_rpc(self, method: Any, req: Any) -> Any:
        return json.loads(self._exec(method, req).payload_json)

    def playground_evaluate(self, req: dict[str, Any]) -> dict[str, Any]:
        return self._json_rpc(self._playground.Evaluate, self._pb.JsonRpcRequest(payload_json=json.dumps(req)))

    def playground_generate(self, req: dict[str, Any]) -> dict[str, Any]:
        return self._json_rpc(self._playground.Generate, self._pb.JsonRpcRequest(payload_json=json.dumps(req)))

    def list_policies(self, app_id: str) -> list[dict[str, Any]]:
        return self._json_rpc(self._control_plane.ListPolicies, self._pb.AppScopedRequest(app_id=app_id))

    def create_policy(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._json_rpc(self._control_plane.CreatePolicy, self._pb.AppJsonRequest(app_id=app_id, payload_json=json.dumps(req)))

    def publish_policy_bundle(self, app_id: str, policy_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._json_rpc(self._control_plane.PublishPolicyBundle, self._pb.PolicyScopedJsonRequest(app_id=app_id, policy_id=policy_id, payload_json=json.dumps(req)))

    def list_policy_versions(self, app_id: str, policy_id: str) -> list[dict[str, Any]]:
        return self._json_rpc(self._control_plane.ListPolicyVersions, self._pb.PolicyScopedRequest(app_id=app_id, policy_id=policy_id))

    def get_policy_version(self, app_id: str, policy_id: str, version: int) -> dict[str, Any]:
        return self._json_rpc(self._control_plane.GetPolicyVersion, self._pb.PolicyVersionRequest(app_id=app_id, policy_id=policy_id, version=version))

    def activate_policy_version(self, app_id: str, policy_id: str, version: int, reason: str) -> dict[str, Any]:
        return self._json_rpc(self._control_plane.ActivatePolicyVersion, self._pb.PolicyVersionJsonRequest(app_id=app_id, policy_id=policy_id, version=version, payload_json=json.dumps({"reason": reason})))

    def list_policy_activations(self, app_id: str, policy_id: Optional[str] = None) -> list[dict[str, Any]]:
        return self._json_rpc(self._control_plane.ListPolicyActivations, self._pb.ListActivationsRequest(app_id=app_id, policy_id=policy_id or ""))

    def generate_policy(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._json_rpc(self._control_plane.GeneratePolicy, self._pb.AppJsonRequest(app_id=app_id, payload_json=json.dumps(req)))

    def list_tenants(self, app_id: str) -> list[dict[str, Any]]:
        return self._json_rpc(self._control_plane.ListTenants, self._pb.AppScopedRequest(app_id=app_id))

    def register_tenant(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._json_rpc(self._control_plane.RegisterTenant, self._pb.AppJsonRequest(app_id=app_id, payload_json=json.dumps(req)))

    def assign_tenant_policy(self, app_id: str, tenant_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._json_rpc(self._control_plane.AssignTenantPolicy, self._pb.TenantScopedJsonRequest(app_id=app_id, tenant_id=tenant_id, payload_json=json.dumps(req)))

    def sync_entities(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._json_rpc(self._control_plane.SyncEntities, self._pb.AppJsonRequest(app_id=app_id, payload_json=json.dumps(req)))

    def list_entities(self, app_id: str, entity_type: Optional[str] = None, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
        return self._json_rpc(self._control_plane.ListEntities, self._pb.ListEntitiesRequest(app_id=app_id, entity_type=entity_type or "", tenant_id=tenant_id or ""))

    def register_service_principal(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._json_rpc(self._control_plane.RegisterServicePrincipal, self._pb.AppJsonRequest(app_id=app_id, payload_json=json.dumps(req)))

    def list_m2m_clients(self, app_id: str) -> list[dict[str, Any]]:
        return self._json_rpc(self._control_plane.ListM2mClients, self._pb.AppScopedRequest(app_id=app_id))

    def list_role_grants(self, app_id: str, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
        return self._json_rpc(self._control_plane.ListRoleGrants, self._pb.TenantFilterRequest(app_id=app_id, tenant_id=tenant_id or ""))

    def grant_permanent_role(self, app_id: str, principal_type: str, principal_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._json_rpc(self._control_plane.GrantPermanentRole, self._pb.PrincipalScopedJsonRequest(app_id=app_id, principal_type=principal_type, principal_id=principal_id, payload_json=json.dumps(req)))

    def grant_temporary_role(self, app_id: str, principal_type: str, principal_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._json_rpc(self._control_plane.GrantTemporaryRole, self._pb.PrincipalScopedJsonRequest(app_id=app_id, principal_type=principal_type, principal_id=principal_id, payload_json=json.dumps(req)))

    def revoke_role_grant(self, app_id: str, principal_type: str, principal_id: str, grant_id: str) -> bool:
        return bool(self._exec(self._control_plane.RevokeRoleGrant, self._pb.RevokeRoleGrantRequest(app_id=app_id, principal_type=principal_type, principal_id=principal_id, grant_id=grant_id)).success)

    def query_app_audit(self, app_id: str, tenant_id: Optional[str] = None, category: Optional[str] = None, outcome: Optional[str] = None, search: Optional[str] = None, limit: Optional[int] = None) -> dict[str, Any]:
        return self._json_rpc(self._control_plane.QueryAppAuditTrail, self._pb.AuditQueryRequest(app_id=app_id, tenant_id=tenant_id or "", category=category or "", outcome=outcome or "", search=search or "", limit=limit or 200))

    def list_api_keys(self, app_id: str) -> list[dict[str, Any]]:
        return self._json_rpc(self._control_plane.ListAppApiKeys, self._pb.AppScopedRequest(app_id=app_id))

    def create_api_key(self, app_id: str, req: dict[str, Any]) -> dict[str, Any]:
        return self._json_rpc(self._control_plane.CreateAppApiKey, self._pb.AppJsonRequest(app_id=app_id, payload_json=json.dumps(req)))

    def update_api_key_policy(self, app_id: str, key_id: str, policy: AppKeyPolicy | dict[str, Any]) -> dict[str, Any]:
        p = policy.to_dict() if isinstance(policy, AppKeyPolicy) else policy
        return self._json_rpc(self._control_plane.UpdateAppApiKeyPolicy, self._pb.ApiKeyScopedJsonRequest(app_id=app_id, key_id=key_id, payload_json=json.dumps({"policy": p})))

    def revoke_api_key(self, app_id: str, key_id: str) -> bool:
        return bool(self._exec(self._control_plane.RevokeAppApiKey, self._pb.ApiKeyScopedRequest(app_id=app_id, key_id=key_id)).success)

    def list_apps(self) -> list[dict[str, Any]]:
        return self._json_rpc(self._admin.ListApps, self._pb.EmptyRpcRequest())

    def register_app(self, req: dict[str, Any]) -> dict[str, Any]:
        return self._json_rpc(self._admin.RegisterApp, self._pb.JsonRpcRequest(payload_json=json.dumps(req)))

    def query_global_audit(self, app_id: Optional[str] = None, tenant_id: Optional[str] = None, category: Optional[str] = None, outcome: Optional[str] = None, search: Optional[str] = None, limit: Optional[int] = None) -> dict[str, Any]:
        return self._json_rpc(self._admin.QueryGlobalAuditTrail, self._pb.AuditQueryRequest(app_id=app_id or "", tenant_id=tenant_id or "", category=category or "", outcome=outcome or "", search=search or "", limit=limit or 200))

    def get_system_health(self) -> dict[str, Any]:
        return self._json_rpc(self._admin.GetSystemHealth, self._pb.EmptyRpcRequest())

    def close(self) -> None:
        self._channel.close()
