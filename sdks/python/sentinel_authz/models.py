from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Optional


class Transport(str, Enum):
    HTTP = "http"
    GRPC = "grpc"


@dataclass
class SentinelRequestContext:
    method: str
    path: str
    body: Optional[str] = None
    transport: Transport = Transport.HTTP


@dataclass
class SentinelClientOptions:
    endpoint: str = "http://localhost:8080"
    grpc_endpoint: Optional[str] = None
    transport: Transport = Transport.HTTP
    default_app_id: Optional[str] = None
    api_key: Optional[str] = None
    auth_headers_provider: Optional[Callable[[SentinelRequestContext], dict[str, str]]] = None
    bearer_token_provider: Optional[Callable[[], str]] = None
    platform_admin_key: Optional[str] = None
    oauth_client_id: Optional[str] = None
    timeout_seconds: float = 5.0
    grpc_use_tls: Optional[bool] = None
    logger: Optional[Any] = None
    enable_opentelemetry: bool = False
    slow_request_threshold_ms: float = 250.0


class SentinelError(Exception):
    def __init__(self, message: str, status_code: Optional[int] = None):
        super().__init__(message)
        self.status_code = status_code


class SentinelValidationError(SentinelError):
    def __init__(self, message: str):
        super().__init__(message, 422)


class SentinelUnauthorizedError(SentinelError):
    def __init__(self, message: str):
        super().__init__(message, 401)


class SentinelForbiddenError(SentinelError):
    def __init__(self, message: str):
        super().__init__(message, 403)


class SentinelNotFoundError(SentinelError):
    def __init__(self, message: str):
        super().__init__(message, 404)


@dataclass
class EntityRef:
    type: str
    id: str

    def to_dict(self) -> dict[str, Any]:
        return {"type": self.type, "id": self.id}


@dataclass
class PrincipalInput:
    type: str
    id: str
    roles: Optional[list[str]] = None
    attributes: Optional[dict[str, Any]] = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"type": self.type, "id": self.id}
        if self.roles is not None:
            d["roles"] = self.roles
        if self.attributes is not None:
            d["attributes"] = self.attributes
        return d


@dataclass
class ResourceInput:
    type: str
    id: str
    parents: Optional[list[EntityRef]] = None
    attributes: Optional[dict[str, Any]] = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"type": self.type, "id": self.id}
        if self.parents is not None:
            d["parents"] = [p.to_dict() for p in self.parents]
        if self.attributes is not None:
            d["attributes"] = self.attributes
        return d


@dataclass
class CanRequest:
    principal: PrincipalInput
    action: str
    resource: ResourceInput
    context: Optional[dict[str, Any]] = None
    additional_entities: Optional[list[dict[str, Any]]] = None
    tenant_id: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "principal": self.principal.to_dict(),
            "action": self.action,
            "resource": self.resource.to_dict(),
        }
        if self.context is not None:
            d["context"] = self.context
        if self.additional_entities is not None:
            d["additionalEntities"] = self.additional_entities
        if self.tenant_id is not None:
            d["tenantId"] = self.tenant_id
        return d


@dataclass
class AppKeyPolicyStatement:
    effect: str  # "Allow" | "Deny"
    resources: list[str]
    actions: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {"effect": self.effect, "resources": self.resources, "actions": self.actions}


@dataclass
class AppKeyPolicy:
    statements: list[AppKeyPolicyStatement] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"statements": [s.to_dict() for s in self.statements]}
