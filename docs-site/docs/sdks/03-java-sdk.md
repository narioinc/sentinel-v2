---
id: java
title: "Java 21 SDK Guide"
sidebar_label: "Java 21"
slug: /sdks/java
---

# Java 21 SDK (`io.sentinel.authz:sentinel-sdk`)

Source location: [`sdks/java`](https://github.com/narioinc/sentinel-v2/tree/main/sdks/java)

## 1. Install & Initialize (Maven / Gradle)

```xml
<dependency>
  <groupId>io.sentinel.authz</groupId>
  <artifactId>sentinel-sdk</artifactId>
  <version>2.0.0</version>
</dependency>
```

Initialize `SentinelClient` (register as a Spring `@Bean` or Quarkus `@ApplicationScoped` bean):

```java
import io.sentinel.authz.*;
import java.time.Duration;

SentinelClient sentinel = SentinelClient.create(
    SentinelClientOptions.builder()
        .endpoint("http://sentinel-pdp:8080")
        .grpcEndpoint("http://sentinel-pdp:8081")
        .transport(Transport.HTTP) // Switch to Transport.GRPC with zero call-site changes
        .defaultAppId("app_global_corp_hierarchy")
        .apiKey(System.getenv("SENTINEL_API_KEY")) // snt_live_...
        .timeout(Duration.ofSeconds(5))
);
```

## 2. Enforce Access with `can` & `canBatch`

```java
String decisionJson = sentinel.authz().can("""
    {
      "principal": { "type": "User", "id": "vp_marcus" },
      "action": "View",
      "resource": { "type": "Document", "id": "doc_emea_q4_plan" }
    }
    """);
```

Batch check:

```java
String batchJson = sentinel.authz().canBatch("""
    {
      "principal": { "type": "User", "id": "vp_marcus" },
      "items": [
        { "correlationId": "1", "action": "View", "resource": { "type": "Document", "id": "doc_emea_q4_plan" } },
        { "correlationId": "2", "action": "View", "resource": { "type": "Document", "id": "doc_global_strategy" } }
      ]
    }
    """, null);
```

## 3. UI Action Discovery with `permissions`

```java
String permsJson = sentinel.authz().permissions("""
    {
      "principal": { "type": "User", "id": "dir_priya" },
      "resource": { "type": "Document", "id": "doc_emea_eng_arch" }
    }
    """, null);
```

## 4. Multi-Tenant `tenantId` & N:1 Policy Profiles

```java
sentinel.policies().create("""
    { "policyId": "enterprise-strict", "displayName": "Enterprise Strict" }
    """, null);

sentinel.tenants().register("""
    { "tenantId": "tenant-acme", "displayName": "Acme Corp", "assignedPolicyId": "enterprise-strict" }
    """, null);
```

## 5. Hierarchical Organization Entity Sync

```java
sentinel.entities().sync("""
    {
      "tenantId": "_app",
      "entities": [
        { "type": "OrgUnit", "id": "corp_global", "parents": [], "attributes": { "level": 0 } },
        { "type": "OrgUnit", "id": "region_emea", "parents": [{ "type": "OrgUnit", "id": "corp_global" }], "attributes": { "level": 1 } }
      ]
    }
    """, null);
```

## 6. Temporary JIT Roles & Revocation

```java
sentinel.roles().grantTemporary("User", "eng_lucas", """
    { "roleId": "EmergencyReleaseApprover", "durationMinutes": 30, "reason": "INC-4821" }
    """, null);
```

## 7. Policy Publishing, Rollback, Explain & Error Handling

```java
try {
    sentinel.policies().activateVersion(1L, "Instant rollback to v1", "default", null);
    String explainJson = sentinel.authz().explain("""
        {
          "principal": { "type": "User", "id": "eng_lucas" },
          "action": "View",
          "resource": { "type": "Document", "id": "doc_global_strategy" }
        }
        """, null);
    String auditJson = sentinel.audit().queryApp(null);
} catch (SentinelException.ForbiddenException denied) {
    // Raised when the App API Key's fine-grained policy denies this Sentinel resource/action
    System.err.println("API Key Policy Denied: " + denied.getMessage());
}
```
