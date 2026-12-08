---
id: insurance-claims-fraud-hold
title: "Insurance: Claims Adjudication, Fraud Holds & Conflict of Interest"
sidebar_label: "Insurance Claims & Fraud Hold"
---

# Insurance: Claims Adjudication, Fraud Holds & Conflict of Interest

## Business & Regulatory Need

Property & casualty (P&C) insurance carriers must comply with state licensing laws and anti-fraud regulations when adjudicating claims:
1. **State Licensing Routing**: A `ClaimsAdjuster` can only approve claims for states where they hold an active adjuster license (`principal.licensedStates.contains(resource.incidentState)`).
2. **Individual Payout Authority**: Every adjuster has a personal authority limit (`principal.maxPayoutCents`), and cannot approve payouts above it (`resource.claimAmountCents <= principal.maxPayoutCents`).
3. **Conflict-of-Interest Lock (`forbid`)**: No employee may view or approve their own claim (`resource.claimantId == principal.employeeId`).
4. **SIU Fraud Hold (`forbid`)**: When a claim is flagged by the Special Investigations Unit (`resource.fraudHold == true`), **all payouts are frozen** until an `SIUInvestigator` clears the hold.

## Entity & Hierarchy Model

```mermaid
flowchart TD
    Role["Role\n(ClaimsAdjuster / ClaimsDirector / SIUInvestigator)"]
    Adjuster["Employee\n(employeeId, licensedStates, maxPayoutCents)"] --> Role
    Policy["InsurancePolicy"]
    Claim["Claim\n(claimantId, incidentState, claimAmountCents, fraudHold)"] --> Policy
```

## Cedar Schema

```cedarschema
namespace InsuranceCore {
  entity Role;
  entity InsurancePolicy;
  entity Employee in [Role] {
    employeeId: String,
    licensedStates: Set<String>,
    maxPayoutCents: Long
  };
  entity Claim in [InsurancePolicy] {
    claimantId: String,
    incidentState: String,
    claimAmountCents: Long,
    fraudHold: Bool
  };

  action "ViewClaim", "ApprovePayout", "ClearFraudHold" appliesTo {
    principal: [Employee],
    resource: [Claim]
  };
}
```

## Complex Cedar Policies

```cedar
@id("licensed-adjuster-approve-within-limit")
permit (
  principal in InsuranceCore::Role::"ClaimsAdjuster",
  action in [InsuranceCore::Action::"ViewClaim", InsuranceCore::Action::"ApprovePayout"],
  resource is InsuranceCore::Claim
)
when {
  principal.licensedStates.contains(resource.incidentState)
  && (action == InsuranceCore::Action::"ViewClaim" || resource.claimAmountCents <= principal.maxPayoutCents)
};

@id("siu-investigator-view-and-clear-fraud")
permit (
  principal in InsuranceCore::Role::"SIUInvestigator",
  action in [InsuranceCore::Action::"ViewClaim", InsuranceCore::Action::"ClearFraudHold"],
  resource is InsuranceCore::Claim
);

@id("forbid-self-claim-conflict-of-interest")
forbid (
  principal,
  action,
  resource is InsuranceCore::Claim
)
when {
  resource.claimantId == principal.employeeId
};

@id("forbid-payout-under-siu-fraud-hold")
forbid (
  principal,
  action == InsuranceCore::Action::"ApprovePayout",
  resource is InsuranceCore::Claim
)
when {
  resource.fraudHold == true
};
```

## How This Maps to the Need & How to Read the Policy

- **Dynamic Per-User Attribute Limits**: Instead of creating 20 roles (`Adjuster5K`, `Adjuster10K`, `Adjuster25K`), a single attribute comparison `resource.claimAmountCents <= principal.maxPayoutCents` scales cleanly to thousands of adjusters with custom limits synced from HR/Workday.
- **Unbreakable Anti-Fraud & Conflict Rules**: Both `forbid-self-claim-conflict-of-interest` and `forbid-payout-under-siu-fraud-hold` apply across **all principals** (`principal,`), guaranteeing no role escalation can bypass an active SIU fraud hold or let an employee touch their own claim.

## Sample `/authorize/can` Call (Blocked by Active SIU Fraud Hold)

```bash
curl -X POST https://sentinel.internal/api/v1/apps/app_insurance/authorize/explain \
  -H "X-API-Key: $APP_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "principal": {
      "type": "Employee",
      "id": "adj-104",
      "roles": ["ClaimsAdjuster"],
      "attributes": {
        "employeeId": "emp-104",
        "licensedStates": ["CA", "NV", "AZ"],
        "maxPayoutCents": 5000000
      }
    },
    "action": "ApprovePayout",
    "resource": {
      "type": "Claim",
      "id": "clm-2026-991",
      "attributes": {
        "claimantId": "cust-882",
        "incidentState": "CA",
        "claimAmountCents": 1200000,
        "fraudHold": true
      }
    }
  }'
```

Response (`Deny` — fraud hold overrides licensed adjuster permit):

```json
{
  "allowed": false,
  "decision": "Deny",
  "determiningPolicies": ["forbid-payout-under-siu-fraud-hold"]
}
```
