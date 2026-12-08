---
id: iot-smart-grid-ot-control
title: "Energy & IoT (OT): Smart Grid Telemetry & Physical Safety Lockout"
sidebar_label: "Energy & IoT (Smart Grid OT)"
---

# Energy & IoT (OT): Smart Grid Telemetry & Physical Safety Lockout

## Business & Regulatory Need

Electric utilities and connected factories separate **read-only M2M telemetry ingestion** from **safety-critical OT actuation** (like tripping a substation breaker):
1. **Asset Hierarchy Cascade**: Operators assigned to a `Region` or `Substation` automatically inherit telemetry read access across every child `Feeder` and `Inverter` (`resource in Substation::"sub-west-04"`).
2. **M2M `ServicePrincipal` Isolation**: Edge gateways (`ServicePrincipal`) can push telemetry (`IngestTelemetry`) **only** — they can never execute physical breaker commands (`TripBreaker`, `ResetBreaker`).
3. **Physical Maintenance Lockout (`forbid`)**: If a field crew has placed a physical lockout/tagout (`resource.maintenanceLockout == true`), **remote actuation is strictly forbidden** for all users to protect human life.
4. **MFA-Gated Actuation (`forbid`)**: Any remote breaker command requires step-up MFA (`context.mfaVerified == true`).

## Entity & Hierarchy Model

```mermaid
flowchart TD
    Region["Region\n(us-west)"]
    Sub["Substation\n(sub-west-04)"] --> Region
    Feeder["Feeder"] --> Sub
    Inv["Inverter\n(maintenanceLockout, region)"] --> Feeder
    Op["Operator (human)"]
    Svc["ServicePrincipal (M2M gateway)"]
```

## Cedar Schema

```cedarschema
namespace GridTelemetry {
  entity Role;
  entity Region;
  entity Substation in [Region];
  entity Feeder in [Substation];
  entity Inverter in [Feeder] {
    maintenanceLockout: Bool,
    regionCode: String
  };
  entity Operator in [Role] {
    assignedRegion: String
  };
  entity ServicePrincipal in [Role];

  action "IngestTelemetry" appliesTo {
    principal: [ServicePrincipal],
    resource: [Inverter]
  };

  action "ReadTelemetry", "TripBreaker", "ResetBreaker" appliesTo {
    principal: [Operator],
    resource: [Inverter],
    context: {
      mfaVerified: Bool
    }
  };
}
```

## Complex Cedar Policies

```cedar
@id("m2m-gateway-ingest-telemetry")
permit (
  principal in GridTelemetry::Role::"TelemetryGateway",
  action == GridTelemetry::Action::"IngestTelemetry",
  resource is GridTelemetry::Inverter
);

@id("operator-read-and-control-assigned-region")
permit (
  principal in GridTelemetry::Role::"GridOperator",
  action in [GridTelemetry::Action::"ReadTelemetry", GridTelemetry::Action::"TripBreaker", GridTelemetry::Action::"ResetBreaker"],
  resource is GridTelemetry::Inverter
)
when {
  principal.assignedRegion == resource.regionCode
};

@id("forbid-actuation-under-maintenance-lockout")
forbid (
  principal,
  action in [GridTelemetry::Action::"TripBreaker", GridTelemetry::Action::"ResetBreaker"],
  resource is GridTelemetry::Inverter
)
when {
  resource.maintenanceLockout == true
};

@id("forbid-actuation-without-mfa")
forbid (
  principal,
  action in [GridTelemetry::Action::"TripBreaker", GridTelemetry::Action::"ResetBreaker"],
  resource is GridTelemetry::Inverter
)
when {
  context.mfaVerified == false
};
```

## How This Maps to the Need & How to Read the Policy

- **Type-Safe Principal Separation in the Schema**: Because `TripBreaker` and `ResetBreaker` declare `principal: [Operator]` in the Cedar schema, a `ServicePrincipal` is structurally incapable of ever being authorized for physical actuation — even at schema validation time.
- **Life-Safety `forbid` Guardrail**: `forbid-actuation-under-maintenance-lockout` guarantees that once a field technician flips `maintenanceLockout: true` in the PIP entity store, Sentinel immediately blocks every remote `TripBreaker` or `ResetBreaker` command across all clusters.

## Sample `/authorize/can` Call (Blocked by Physical Maintenance Lockout)

```bash
curl -X POST https://sentinel.internal/api/v1/apps/app_grid_telemetry/authorize/explain \
  -H "X-API-Key: $APP_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "principal": {
      "type": "Operator",
      "id": "op-elena",
      "roles": ["GridOperator"],
      "attributes": { "assignedRegion": "us-west" }
    },
    "action": "ResetBreaker",
    "resource": {
      "type": "Inverter",
      "id": "inv-sub04-12",
      "attributes": { "maintenanceLockout": true, "regionCode": "us-west" }
    },
    "context": { "mfaVerified": true }
  }'
```

Response (`Deny` — safety lockout overrides operator role):

```json
{
  "allowed": false,
  "decision": "Deny",
  "determiningPolicies": ["forbid-actuation-under-maintenance-lockout"]
}
```
