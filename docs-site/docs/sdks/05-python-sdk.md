---
id: python
title: "Python 3.11+ SDK Guide"
sidebar_label: "Python"
slug: /sdks/python
---

# Python SDK (`sentinel-authz-sdk`)

Source location: [`sdks/python`](https://github.com/narioinc/sentinel-v2/tree/main/sdks/python)

## 1. Install & Initialize (HTTP ↔ gRPC in 1 Line)

```bash
pip install sentinel-authz-sdk
# Optional gRPC HTTP/2 support:
pip install "sentinel-authz-sdk[grpc]"
```

```python
import os
from sentinel_authz import SentinelClient, SentinelClientOptions, Transport

sentinel = SentinelClient(
    SentinelClientOptions(
        endpoint="http://sentinel-pdp:8080",
        grpc_endpoint="sentinel-pdp:8081",
        transport=Transport.HTTP,  # Switch to Transport.GRPC with zero call-site changes
        default_app_id="app_global_corp_hierarchy",
        api_key=os.environ["SENTINEL_API_KEY"],  # snt_live_...
        timeout_seconds=5.0,
    )
)
```

## 2. Enforce Access with `can` & `can_batch` (FastAPI Dependency)

```python
from fastapi import Depends, HTTPException
from sentinel_authz import CanRequest, PrincipalInput, ResourceInput

def require_access(action: str, doc_id: str, user_id: str = "vp_marcus"):
    res = sentinel.authz.can(
        CanRequest(
            principal=PrincipalInput("User", user_id),
            action=action,
            resource=ResourceInput("Document", doc_id),
        )
    )
    if not res["allowed"]:
        raise HTTPException(status_code=403, detail="Forbidden by Sentinel policy")
    return res
```

Batch check:

```python
batch = sentinel.authz.can_batch({
    "principal": {"type": "User", "id": "vp_marcus"},
    "items": [
        {"correlationId": "1", "action": "View", "resource": {"type": "Document", "id": "doc_emea_q4_plan"}},
        {"correlationId": "2", "action": "View", "resource": {"type": "Document", "id": "doc_global_strategy"}},
    ],
})
```

## 3. UI Action Discovery with `permissions`

```python
perms = sentinel.authz.permissions({
    "principal": {"type": "User", "id": "dir_priya"},
    "resource": {"type": "Document", "id": "doc_emea_eng_arch"},
})
print("Allowed actions:", perms["permissions"])
```

## 4. Multi-Tenant `tenantId` & N:1 Policy Profiles

```python
sentinel.policies.create({"policyId": "enterprise-strict", "displayName": "Enterprise Strict"})
sentinel.tenants.register({
    "tenantId": "tenant-acme",
    "displayName": "Acme Corp",
    "assignedPolicyId": "enterprise-strict",
})
```

## 5. Hierarchical Organization Entity Sync

```python
sentinel.entities.sync({
    "tenantId": "_app",
    "entities": [
        {"type": "OrgUnit", "id": "corp_global", "parents": [], "attributes": {"level": 0}},
        {"type": "OrgUnit", "id": "region_emea", "parents": [{"type": "OrgUnit", "id": "corp_global"}], "attributes": {"level": 1}},
    ],
})
```

## 6. Temporary JIT Roles & Revocation

```python
grant = sentinel.roles.grant_temporary("User", "eng_lucas", {
    "roleId": "EmergencyReleaseApprover",
    "durationMinutes": 30,
    "reason": "INC-4821 hotfix",
})
sentinel.roles.revoke_grant("User", "eng_lucas", grant["grantId"])
```

## 7. Policy Rollback, Explain, Audit & Live Key Policy Updates

```python
from sentinel_authz import AppKeyPolicy, AppKeyPolicyStatement, SentinelForbiddenError

try:
    sentinel.policies.activate_version(1, reason="Rollback to v1", policy_id="default")
    trace = sentinel.authz.explain({
        "principal": {"type": "User", "id": "eng_lucas"},
        "action": "View",
        "resource": {"type": "Document", "id": "doc_global_strategy"},
    })
    audit = sentinel.audit.query_app(outcome="Deny", limit=25)
    sentinel.api_keys.update_policy(
        "k_abc123",
        AppKeyPolicy(statements=[
            AppKeyPolicyStatement("Allow", ["authorize"], ["check"]),
            AppKeyPolicyStatement("Deny", ["tenants", "keys"], ["*"]),
        ]),
    )
except SentinelForbiddenError as err:
    print("Denied by App API Key policy:", err)
```
