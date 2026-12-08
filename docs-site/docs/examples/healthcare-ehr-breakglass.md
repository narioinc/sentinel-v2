---
id: healthcare-ehr-breakglass
title: "Healthcare (HIPAA): Clinical EHR, Care Teams & Break-Glass Access"
sidebar_label: "Healthcare EHR & Break-Glass"
---

# Healthcare (HIPAA): Clinical EHR, Care Teams & Break-Glass Access

## Business & Regulatory Need

Hospital Electronic Health Record (EHR) systems must enforce **HIPAA Minimum Necessary** rules while never blocking life-saving emergency care:
1. **Care-Team Relationship Access**: Attending physicians and nurses can read/update charts **only for patients assigned to their active care team** (`principal in resource.patient.careTeam`) or their own hospital ward (`principal.department == resource.department`).
2. **Sensitive Record Protection (`forbid`)**: Behavioral health, HIV, and VIP patient charts (`resource.sensitivity == "restricted"`) are blocked unless the clinician holds `clearance == "restricted"`.
3. **Audited Break-Glass Emergency Override**: In an ER emergency (`context.isEmergency == true` with a non-empty `context.breakGlassTicket`), any licensed clinician can **ReadChart** even outside their care team — **but exporting or deleting records remains strictly forbidden** even during break-glass!

## Entity & Hierarchy Model

```mermaid
flowchart TD
    Role["Role\n(AttendingPhysician / Nurse / BillingClerk)"]
    Clinician["Clinician\n(department, clearance)"] --> Role
    CareTeam["CareTeam"]
    Clinician --> CareTeam
    Patient["Patient\n(assignedCareTeam)"] --> CareTeam
    Chart["Chart\n(sensitivity, department)"] --> Patient
```

## Cedar Schema

```cedarschema
namespace HospitalEhr {
  entity Role;
  entity CareTeam;
  entity Clinician in [Role, CareTeam] {
    department: String,
    clearance: String
  };
  entity Patient {
    assignedCareTeam: CareTeam
  };
  entity Chart in [Patient] {
    department: String,
    sensitivity: String
  };

  action "ReadChart", "UpdateChart", "ExportChart", "DeleteChart" appliesTo {
    principal: [Clinician],
    resource: [Chart],
    context: {
      isEmergency: Bool,
      breakGlassTicket: String
    }
  };
}
```

## Complex Cedar Policies

```cedar
@id("care-team-read-write")
permit (
  principal in HospitalEhr::Role::"AttendingPhysician",
  action in [HospitalEhr::Action::"ReadChart", HospitalEhr::Action::"UpdateChart"],
  resource is HospitalEhr::Chart
)
when {
  principal.department == resource.department
};

@id("nurse-read-same-department")
permit (
  principal in HospitalEhr::Role::"Nurse",
  action == HospitalEhr::Action::"ReadChart",
  resource is HospitalEhr::Chart
)
when {
  principal.department == resource.department
};

@id("break-glass-emergency-read")
permit (
  principal in HospitalEhr::Role::"AttendingPhysician",
  action == HospitalEhr::Action::"ReadChart",
  resource is HospitalEhr::Chart
)
when {
  context.isEmergency == true && context.breakGlassTicket != ""
};

@id("forbid-restricted-without-clearance")
forbid (
  principal,
  action,
  resource is HospitalEhr::Chart
)
when {
  resource.sensitivity == "restricted"
  && principal.clearance != "restricted"
  && !(context.isEmergency == true && context.breakGlassTicket != "")
};

@id("forbid-export-or-delete-during-break-glass")
forbid (
  principal,
  action in [HospitalEhr::Action::"ExportChart", HospitalEhr::Action::"DeleteChart"],
  resource is HospitalEhr::Chart
)
when {
  context.isEmergency == true
};
```

## How This Maps to the Need & How to Read the Policy

- **Department Isolation by Default**: `care-team-read-write` and `nurse-read-same-department` restrict everyday clinical access to clinicians matching `resource.department`, enforcing HIPAA Minimum Necessary.
- **Narrow Break-Glass Exception**: `break-glass-emergency-read` grants **only `ReadChart`** (never `UpdateChart`, `ExportChart`, or `DeleteChart`) and requires both `context.isEmergency == true` and a non-empty `breakGlassTicket` (which is automatically logged in Sentinel's tamper-evident audit trail for post-incident HIPAA review).
- **Layered `forbid` Guardrails**: `forbid-restricted-without-clearance` protects behavioral-health/VIP records during normal operations while yielding to genuine emergency reads, whereas `forbid-export-or-delete-during-break-glass` guarantees break-glass can never be abused for bulk data exfiltration.

## Sample `/authorize/can` Call (Emergency Break-Glass Read)

```bash
curl -X POST https://sentinel.internal/api/v1/apps/app_ehr/authorize/can \
  -H "X-API-Key: $APP_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "principal": {
      "type": "Clinician",
      "id": "dr-patel",
      "roles": ["AttendingPhysician"],
      "attributes": { "department": "er", "clearance": "standard" }
    },
    "action": "ReadChart",
    "resource": {
      "type": "Chart",
      "id": "chart-8821",
      "attributes": { "department": "psychiatry", "sensitivity": "restricted" }
    },
    "context": { "isEmergency": true, "breakGlassTicket": "ER-2026-4419" }
  }'
```

Response (`200 OK`):

```json
{
  "allowed": true,
  "decision": "Allow",
  "determiningPolicies": ["break-glass-emergency-read"]
}
```
