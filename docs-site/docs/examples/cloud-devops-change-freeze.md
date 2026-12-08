---
id: cloud-devops-change-freeze
title: "Cloud & DevOps (IAM): Multi-Account Infrastructure & Change Freezes"
sidebar_label: "Cloud & DevOps (Change Freeze)"
---

# Cloud & DevOps (IAM): Multi-Account Infrastructure & Change Freezes

## Business & Regulatory Need

Enterprise platform teams managing hundreds of Kubernetes clusters and cloud accounts need:
1. **Hierarchical Scoping**: Permissions granted at a `BusinessUnit` or `CloudAccount` cascade down to every `Environment` and `Cluster` underneath (`resource in CloudAccount::"payments-prod"`).
2. **Cost-Center Ownership**: Application engineers can deploy to `staging` clusters belonging to their own `costCenter`, while read-only observability is open across the BU.
3. **Production Change Freeze (`forbid`)**: During Black Friday / quarter-end change freezes (`context.changeFreezeActive == true`), **all production deployments and destructive actions are blocked** — unless the engineer holds a **Temporary JIT `IncidentResponder` role** (auto-expiring in Sentinel after 2 hours) AND supplies an active `context.incidentId`.

## Entity & Hierarchy Model

```mermaid
flowchart TD
    BU["BusinessUnit\n(payments-bu)"]
    Acct["CloudAccount\n(payments-prod)"] --> BU
    Env["Environment\n(prod / staging)"] --> Acct
    Cluster["Cluster\n(tier, costCenter)"] --> Env
```

## Cedar Schema

```cedarschema
namespace CloudPlatform {
  entity Role;
  entity BusinessUnit;
  entity CloudAccount in [BusinessUnit];
  entity Environment in [CloudAccount];
  entity Cluster in [Environment] {
    tier: String,
    costCenter: String
  };
  entity Engineer in [Role] {
    costCenter: String
  };

  action "ViewMetrics", "Deploy", "Scale", "DestroyCluster" appliesTo {
    principal: [Engineer],
    resource: [Cluster],
    context: {
      changeFreezeActive: Bool,
      incidentId: String
    }
  };
}
```

## Complex Cedar Policies

```cedar
@id("engineer-staging-deploy-own-cost-center")
permit (
  principal in CloudPlatform::Role::"AppEngineer",
  action in [CloudPlatform::Action::"ViewMetrics", CloudPlatform::Action::"Deploy", CloudPlatform::Action::"Scale"],
  resource is CloudPlatform::Cluster
)
when {
  resource.tier == "staging" && resource.costCenter == principal.costCenter
};

@id("sre-prod-operations")
permit (
  principal in CloudPlatform::Role::"SRE",
  action in [CloudPlatform::Action::"ViewMetrics", CloudPlatform::Action::"Deploy", CloudPlatform::Action::"Scale"],
  resource is CloudPlatform::Cluster
);

@id("incident-responder-jit-override")
permit (
  principal in CloudPlatform::Role::"IncidentResponder",
  action in [CloudPlatform::Action::"Deploy", CloudPlatform::Action::"Scale"],
  resource is CloudPlatform::Cluster
)
when {
  context.incidentId != ""
};

@id("forbid-prod-mutations-during-change-freeze")
forbid (
  principal,
  action in [CloudPlatform::Action::"Deploy", CloudPlatform::Action::"Scale", CloudPlatform::Action::"DestroyCluster"],
  resource is CloudPlatform::Cluster
)
when {
  resource.tier == "prod"
  && context.changeFreezeActive == true
  && !(principal in CloudPlatform::Role::"IncidentResponder" && context.incidentId != "")
};

@id("forbid-cluster-destruction-in-prod-always")
forbid (
  principal,
  action == CloudPlatform::Action::"DestroyCluster",
  resource is CloudPlatform::Cluster
)
when {
  resource.tier == "prod"
};
```

## How This Maps to the Need & How to Read the Policy

- **Combining Permanent RBAC + Temporary JIT Roles**: Normally an `SRE` can deploy to `prod`. When `context.changeFreezeActive == true`, `forbid-prod-mutations-during-change-freeze` blocks the `SRE` until an on-call manager grants them a 2-hour temporary `IncidentResponder` role via Sentinel's JIT Role API (`POST .../roles/temporary`) — which expires at microsecond precision with zero manual cleanup!
- **Absolute Blast-Radius Cap**: `forbid-cluster-destruction-in-prod-always` prevents accidental `DestroyCluster` calls in production even during an active incident.

## Sample `/authorize/can` Call (Blocked by Change Freeze)

```bash
curl -X POST https://sentinel.internal/api/v1/apps/app_cloud_iam/authorize/explain \
  -H "X-API-Key: $APP_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "principal": {
      "type": "Engineer",
      "id": "sre-maya",
      "roles": ["SRE"],
      "attributes": { "costCenter": "payments" }
    },
    "action": "Deploy",
    "resource": {
      "type": "Cluster",
      "id": "eks-payments-prod-01",
      "attributes": { "tier": "prod", "costCenter": "payments" }
    },
    "context": { "changeFreezeActive": true, "incidentId": "" }
  }'
```

Response (`Deny` — `forbid-prod-mutations-during-change-freeze` overrides `sre-prod-operations`):

```json
{
  "allowed": false,
  "decision": "Deny",
  "determiningPolicies": ["forbid-prod-mutations-during-change-freeze"]
}
```
