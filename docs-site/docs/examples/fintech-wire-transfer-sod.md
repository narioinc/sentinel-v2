---
id: fintech-wire-transfer-sod
title: "Banking & FinTech: Wire Transfer Approval & Separation of Duties"
sidebar_label: "Banking & FinTech (Wire Transfers)"
---

# Banking & FinTech: Wire Transfer Approval & Separation of Duties

## Business & Regulatory Need

Commercial banking and treasury platforms must enforce strict **SOX / PCI-DSS / Basel III** controls on outbound wire transfers:
1. **Maker-Checker (4-Eyes Separation of Duties)**: The person who initiates (`initiator`) a wire transfer must **never** be allowed to approve it — even if they hold a `TreasuryVP` or `CFO` role.
2. **Tiered Approval Limits**:
   - `TreasuryAnalyst` can approve wires up to **$10,000**.
   - `TreasuryVP` can approve wires up to **$250,000**.
   - `TreasuryOfficer` can approve wires above **$250,000** only when MFA was verified in the current session (`context.mfaVerified == true`).
3. **Hard Compliance Overrides (`forbid`)**:
   - Frozen accounts (`resource.sourceAccount.isFrozen == true`) block all outbound transfers regardless of role.
   - Sanctioned destination countries (`resource.destinationCountry in ["KP", "IR", "SY"]` / `resource.isSanctionedDestination == true`) are unconditionally forbidden.

## Entity & Hierarchy Model

```mermaid
flowchart TD
    Role["Role\n(TreasuryAnalyst / TreasuryVP / TreasuryOfficer)"]
    User["User\n(in Role)"] --> Role
    Account["BankAccount\n(isFrozen, currency)"]
    Wire["WireTransfer\n(amountCents, initiator, isSanctionedDestination)"] --> Account
```

## Cedar Schema

```cedarschema
namespace TreasuryBank {
  entity Role;
  entity User in [Role] {
    department: String,
    branchCode: String
  };
  entity BankAccount {
    isFrozen: Bool,
    currency: String
  };
  entity WireTransfer in [BankAccount] {
    amountCents: Long,
    initiator: User,
    isSanctionedDestination: Bool
  };

  action "InitiateWire", "ViewWire", "ApproveWire", "CancelWire" appliesTo {
    principal: [User],
    resource: [WireTransfer],
    context: {
      mfaVerified: Bool,
      clientIp: String
    }
  };
}
```

## Complex Cedar Policies

```cedar
@id("analyst-approve-up-to-10k")
permit (
  principal in TreasuryBank::Role::"TreasuryAnalyst",
  action == TreasuryBank::Action::"ApproveWire",
  resource is TreasuryBank::WireTransfer
)
when {
  resource.amountCents <= 1000000
};

@id("vp-approve-up-to-250k")
permit (
  principal in TreasuryBank::Role::"TreasuryVP",
  action == TreasuryBank::Action::"ApproveWire",
  resource is TreasuryBank::WireTransfer
)
when {
  resource.amountCents <= 25000000
};

@id("officer-approve-high-value-with-mfa")
permit (
  principal in TreasuryBank::Role::"TreasuryOfficer",
  action == TreasuryBank::Action::"ApproveWire",
  resource is TreasuryBank::WireTransfer
)
when {
  context.mfaVerified == true
};

@id("initiator-can-view-and-cancel-own")
permit (
  principal,
  action in [TreasuryBank::Action::"ViewWire", TreasuryBank::Action::"CancelWire"],
  resource is TreasuryBank::WireTransfer
)
when {
  resource.initiator == principal
};

@id("forbid-maker-checker-self-approval")
forbid (
  principal,
  action == TreasuryBank::Action::"ApproveWire",
  resource is TreasuryBank::WireTransfer
)
when {
  resource.initiator == principal
};

@id("forbid-sanctioned-destinations")
forbid (
  principal,
  action in [TreasuryBank::Action::"InitiateWire", TreasuryBank::Action::"ApproveWire"],
  resource is TreasuryBank::WireTransfer
)
when {
  resource.isSanctionedDestination == true
};
```

## How This Maps to the Need & How to Read the Policy

- **Default-Deny + Tiered `permit`s**: Cedar starts from `Deny`. Each `permit` opens a narrow, role-and-amount-bounded window (`amountCents <= 1000000` = `$10,000.00`). Using integer cents (`Long`) avoids floating-point rounding bugs in financial comparisons.
- **Why `forbid` Guarantees Separation of Duties**: In Cedar, **any matching `forbid` unconditionally overrides every matching `permit`**. Even if `alice` is a `TreasuryOfficer` with `context.mfaVerified == true` (matching `officer-approve-high-value-with-mfa`), if `resource.initiator == principal`, `forbid-maker-checker-self-approval` fires and forces `Deny`.
- **Context-Aware Step-Up Auth**: Checking `context.mfaVerified == true` ensures high-value approvals cannot be replayed by a stale session token without step-up 2FA.

## Sample `/authorize/can` & `/authorize/explain` Calls

### Scenario A: Self-Approval Attempt by Treasury Officer (Denied by `forbid`)

```bash
curl -X POST https://sentinel.internal/api/v1/apps/app_treasury/authorize/explain \
  -H "X-API-Key: $APP_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "principal": { "type": "User", "id": "alice", "roles": ["TreasuryOfficer"] },
    "action": "ApproveWire",
    "resource": {
      "type": "WireTransfer",
      "id": "wire-9001",
      "attributes": {
        "amountCents": 50000000,
        "initiator": "alice",
        "isSanctionedDestination": false
      }
    },
    "context": { "mfaVerified": true, "clientIp": "10.20.1.5" }
  }'
```

Response (`Deny` — `forbid` overrides `permit`):

```json
{
  "allowed": false,
  "decision": "Deny",
  "determiningPolicies": ["forbid-maker-checker-self-approval"]
}
```

### Scenario B: Second Officer (`bob`) Approves with MFA (`Allow`)

Changing `principal.id` to `"bob"` causes `officer-approve-high-value-with-mfa` to match while `forbid-maker-checker-self-approval` does not fire → `allowed: true`.
