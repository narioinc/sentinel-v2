---
id: rust
title: "Rust SDK Guide"
sidebar_label: "Rust"
slug: /sdks/rust
---

# Rust SDK (`sentinel-authz-sdk`)

Source location: [`sdks/rust`](https://github.com/narioinc/sentinel-v2/tree/main/sdks/rust)

## 1. Install & Initialize (HTTP `reqwest` ↔ gRPC `tonic` in 1 Line)

```toml
[dependencies]
sentinel-authz-sdk = { path = "sdks/rust" }
tokio = { version = "1", features = ["full"] }
serde_json = "1"
```

```rust
use sentinel_authz_sdk::{SentinelClient, SentinelClientOptions, Transport};
use std::time::Duration;

let sentinel = SentinelClient::new(SentinelClientOptions {
    endpoint: "http://sentinel-pdp:8080".into(),
    grpc_endpoint: Some("http://sentinel-pdp:8081".into()),
    transport: Transport::Grpc, // Switch to Transport::Http with zero call-site changes
    default_app_id: Some("app_global_corp_hierarchy".into()),
    api_key: std::env::var("SENTINEL_API_KEY").ok(), // snt_live_...
    timeout: Duration::from_secs(5),
    ..Default::default()
})?;
```

## 2. Enforce Access with `can` & `can_batch`

```rust
use sentinel_authz_sdk::{CanRequest, PrincipalInput, ResourceInput};

let decision = sentinel.authz().can(&CanRequest {
    principal: PrincipalInput { entity_type: "User".into(), id: "vp_marcus".into(), roles: None, attributes: None },
    action: "View".into(),
    resource: ResourceInput { entity_type: "Document".into(), id: "doc_emea_q4_plan".into(), parents: None, attributes: None },
    context: None,
    tenant_id: None,
}, None).await?;

if !decision.allowed {
    // Return 403 Forbidden in Axum / Actix handler
}
```

## 3. UI Action Discovery with `permissions`

```rust
let perms = sentinel.authz().permissions(&serde_json::json!({
    "principal": { "type": "User", "id": "dir_priya" },
    "resource": { "type": "Document", "id": "doc_emea_eng_arch" }
}), None).await?;
```

## 4. Multi-Tenant `tenantId` & N:1 Policy Profiles

```rust
sentinel.policies().create(&serde_json::json!({
    "policyId": "enterprise-strict",
    "displayName": "Enterprise Strict"
}), None).await?;

sentinel.tenants().register(&serde_json::json!({
    "tenantId": "tenant-acme",
    "displayName": "Acme Corp",
    "assignedPolicyId": "enterprise-strict"
}), None).await?;
```

## 5. Hierarchical Organization Entity Sync

```rust
sentinel.entities().sync(&serde_json::json!({
    "tenantId": "_app",
    "entities": [
        { "type": "OrgUnit", "id": "corp_global", "parents": [], "attributes": { "level": 0 } },
        { "type": "OrgUnit", "id": "region_emea", "parents": [{ "type": "OrgUnit", "id": "corp_global" }], "attributes": { "level": 1 } }
    ]
}), None).await?;
```

## 6. Temporary JIT Roles

```rust
sentinel.roles().grant_temporary("User", "eng_lucas", &serde_json::json!({
    "roleId": "EmergencyReleaseApprover",
    "durationMinutes": 30,
    "reason": "INC-4821 hotfix"
}), None).await?;
```

## 7. Policy Rollback, Explain, Audit & Key Policy Updates

```rust
use sentinel_authz_sdk::SentinelError;

match sentinel.tenants().list(None).await {
    Ok(tenants) => println!("Tenants: {tenants}"),
    Err(SentinelError::Forbidden(reason)) => eprintln!("Denied by App API Key policy: {reason}"),
    Err(e) => return Err(e.into()),
}

sentinel.policies().activate_version(1, "Rollback to v1", "default", None).await?;
let audit = sentinel.audit().query_app(None).await?;
sentinel.api_keys().update_policy("k_abc123", &serde_json::json!({
    "statements": [
        { "effect": "Allow", "resources": ["authorize"], "actions": ["check"] },
        { "effect": "Deny", "resources": ["keys"], "actions": ["*"] }
    ]
}), None).await?;
```
