---
id: python-fastapi-flask
title: "FastAPI & Flask Integration (Line-by-Line Guide)"
sidebar_label: "FastAPI & Flask Deep Dive"
slug: /sdks/python/fastapi-flask
---

# Integrating Sentinel SDK with FastAPI & Flask

This guide covers both **FastAPI** (modern dependency-injection APIs) and **Flask** (classic decorator-based APIs) using `sentinel-authz-sdk`, explaining every line of code and how to manage client lifecycles cleanly.

---

## Part A: FastAPI Integration (`Depends(...)` + Lifespan)

### 1. Client Lifecycle & Dependency Factory (`app/sentinel_dep.py`)

```python
import os
from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI, Header, HTTPException, Path
from sentinel_authz import (
    CanRequest,
    PrincipalInput,
    ResourceInput,
    SentinelClient,
    SentinelClientOptions,
    SentinelForbiddenError,
    SentinelUnauthorizedError,
    Transport,
)

sentinel_client: SentinelClient | None = None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global sentinel_client
    api_key = os.environ["SENTINEL_API_KEY"]
    transport = Transport.GRPC if os.environ.get("SENTINEL_TRANSPORT", "").lower() == "grpc" else Transport.HTTP
    sentinel_client = SentinelClient(
        SentinelClientOptions(
            endpoint=os.environ.get("SENTINEL_ENDPOINT", "http://sentinel-pdp:8080"),
            grpc_endpoint=os.environ.get("SENTINEL_GRPC_ENDPOINT", "sentinel-pdp:8081"),
            transport=transport,
            default_app_id=os.environ.get("SENTINEL_APP_ID", "app_global_corp_hierarchy"),
            api_key=api_key,
            timeout_seconds=5.0,
        )
    )
    try:
        yield
    finally:
        sentinel_client.close()


def get_sentinel() -> SentinelClient:
    assert sentinel_client is not None, "SentinelClient not initialized"
    return sentinel_client


def require_permission(action: str, resource_type: str):
    """FastAPI dependency factory enforcing Cedar authorization on a route."""

    def _guard(
        doc_id: str = Path(...),
        x_user_id: str = Header(..., description="Injected by upstream JWT/API Gateway"),
        x_tenant_id: str | None = Header(default=None),
        sentinel: SentinelClient = Depends(get_sentinel),
    ):
        try:
            decision = sentinel.authz.can(
                CanRequest(
                    principal=PrincipalInput("User", x_user_id),
                    action=action,
                    resource=ResourceInput(resource_type, doc_id),
                    tenant_id=x_tenant_id,
                )
            )
        except SentinelForbiddenError as err:
            # Service API key policy denied this Sentinel call
            raise HTTPException(status_code=500, detail=f"Service API key policy denied: {err}") from err
        except SentinelUnauthorizedError as err:
            # Service API key expired or revoked
            raise HTTPException(status_code=503, detail="Service API key expired or revoked") from err

        if not decision["allowed"]:
            raise HTTPException(
                status_code=403,
                detail=f"Principal '{x_user_id}' cannot '{action}' {resource_type} '{doc_id}'",
            )
        return decision

    return _guard
```

### Line-by-Line Explanation (FastAPI)
- **`@asynccontextmanager async def lifespan(...)`**: Creates one `SentinelClient` at application startup and guarantees `sentinel_client.close()` runs on shutdown (flushing gRPC channels cleanly).
- **`require_permission(action, resource_type)`**: Returns a FastAPI dependency function that automatically binds `doc_id` from the URL path and `x_user_id` / `x_tenant_id` from verified request headers (or replace `Header(...)` with your `Depends(get_current_user)` JWT dependency).
- **Separate `except` blocks**: Distinguishes between **end-user RBAC denial** (`decision["allowed"] == False` → `403`) and **microservice API key issues** (`SentinelForbiddenError` → `500`, `SentinelUnauthorizedError` → `503`).

### 2. FastAPI Routes (`app/main.py`)

```python
from fastapi import Depends, FastAPI
from .sentinel_dep import get_sentinel, lifespan, require_permission

app = FastAPI(lifespan=lifespan)


@app.get("/api/documents/{doc_id}")
def get_document(doc_id: str, decision=Depends(require_permission("View", "Document"))):
    return {"docId": doc_id, "policyVersion": decision["policyVersion"]}


@app.put("/api/documents/{doc_id}")
def edit_document(doc_id: str, _=Depends(require_permission("Edit", "Document"))):
    return {"docId": doc_id, "updated": True}


@app.get("/api/documents/{doc_id}/permissions")
def get_ui_permissions(doc_id: str, user_id: str, sentinel=Depends(get_sentinel)):
    return sentinel.authz.permissions({
        "principal": {"type": "User", "id": user_id},
        "resource": {"type": "Document", "id": doc_id},
    })
```

---

## Part B: Flask Integration (`@require_permission` Decorator)

```python
import atexit
import os
from functools import wraps
from flask import Flask, g, jsonify, request
from sentinel_authz import (
    CanRequest,
    PrincipalInput,
    ResourceInput,
    SentinelClient,
    SentinelClientOptions,
    SentinelForbiddenError,
    SentinelUnauthorizedError,
    Transport,
)

app = Flask(__name__)

sentinel = SentinelClient(
    SentinelClientOptions(
        endpoint=os.environ.get("SENTINEL_ENDPOINT", "http://sentinel-pdp:8080"),
        transport=Transport.HTTP,
        default_app_id=os.environ.get("SENTINEL_APP_ID", "app_global_corp_hierarchy"),
        api_key=os.environ["SENTINEL_API_KEY"],
    )
)
atexit.register(sentinel.close)


def require_permission(action: str, resource_type: str, arg_name: str = "doc_id"):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user_id = getattr(g, "user_id", None)
            if not user_id:
                return jsonify({"error": "Authentication required"}), 401

            resource_id = kwargs.get(arg_name)
            try:
                decision = sentinel.authz.can(
                    CanRequest(
                        principal=PrincipalInput("User", user_id),
                        action=action,
                        resource=ResourceInput(resource_type, str(resource_id)),
                        tenant_id=request.headers.get("X-Tenant-Id"),
                    )
                )
            except SentinelForbiddenError:
                return jsonify({"error": "Service API key policy denied"}), 500
            except SentinelUnauthorizedError:
                return jsonify({"error": "Service API key expired or revoked"}), 503

            if not decision["allowed"]:
                return jsonify({"error": "Forbidden", "policyVersion": decision["policyVersion"]}), 403
            return fn(*args, **kwargs)

        return wrapper
    return decorator


@app.get("/api/documents/<doc_id>")
@require_permission("View", "Document", arg_name="doc_id")
def get_document(doc_id: str):
    return jsonify({"docId": doc_id, "status": "ok"})
```

### Line-by-Line Explanation (Flask)
- **`atexit.register(sentinel.close)`**: Ensures Gunicorn/uWSGI workers cleanly close underlying sockets/channels on worker recycle.
- **`@wraps(fn)`**: Preserves Flask's endpoint function name so Flask routing and URL generation (`url_for`) continue working seamlessly.
- **`getattr(g, "user_id", None)`**: Reads the authenticated principal set by your `@app.before_request` JWT verification hook.
