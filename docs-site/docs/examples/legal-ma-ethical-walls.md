---
id: legal-ma-ethical-walls
title: "Legal & M&A Data Rooms: Ethical Walls & Attorneys-Eyes-Only"
sidebar_label: "Legal & M&A Ethical Walls"
---

# Legal & M&A Data Rooms: Ethical Walls & Attorneys-Eyes-Only

## Business & Regulatory Need

Law firms and investment banks running Virtual Data Rooms (VDRs) for Mergers & Acquisitions face strict bar-association **Ethical Wall (Chinese Wall)** rules:
1. **Deal-Team Access**: Partners and associates assigned to a deal (`principal.activeDeals.contains(resource.dealId)`) can view, upload, and download deal documents.
2. **External Bidder View-Only**: External acquiring bidders (`Role::"ExternalBidder"`) can view watermarked documents (`ViewWatermarked`) in deals they are invited to — never upload or download raw originals.
3. **Unbreakable Ethical Wall (`forbid`)**: If an attorney is screened off a deal due to a prior client conflict (`principal.conflictedDeals.contains(resource.dealId)`), **ALL access is strictly forbidden — overriding even `ManagingPartner` global visibility!**
4. **Attorneys-Eyes-Only (`forbid`)**: Documents marked `attorneysEyesOnly == true` cannot be downloaded or printed by external bidders or non-counsel analysts.

## Entity & Hierarchy Model

```mermaid
flowchart TD
    Role["Role\n(ManagingPartner / DealCounsel / ExternalBidder)"]
    Person["Person\n(activeDeals, conflictedDeals, isLicensedCounsel)"] --> Role
    Deal["DealRoom"]
    Folder["Folder"] --> Deal
    Doc["Document\n(dealId, attorneysEyesOnly)"] --> Folder
```

## Cedar Schema

```cedarschema
namespace LegalVdr {
  entity Role;
  entity DealRoom;
  entity Folder in [DealRoom];
  entity Person in [Role] {
    activeDeals: Set<String>,
    conflictedDeals: Set<String>,
    isLicensedCounsel: Bool
  };
  entity Document in [Folder] {
    dealId: String,
    attorneysEyesOnly: Bool
  };

  action "ViewWatermarked", "DownloadOriginal", "UploadDocument" appliesTo {
    principal: [Person],
    resource: [Document]
  };
}
```

## Complex Cedar Policies

```cedar
@id("managing-partner-firm-wide-access")
permit (
  principal in LegalVdr::Role::"ManagingPartner",
  action,
  resource is LegalVdr::Document
);

@id("deal-counsel-assigned-deal-access")
permit (
  principal in LegalVdr::Role::"DealCounsel",
  action in [LegalVdr::Action::"ViewWatermarked", LegalVdr::Action::"DownloadOriginal", LegalVdr::Action::"UploadDocument"],
  resource is LegalVdr::Document
)
when {
  principal.activeDeals.contains(resource.dealId)
};

@id("external-bidder-watermarked-view-only")
permit (
  principal in LegalVdr::Role::"ExternalBidder",
  action == LegalVdr::Action::"ViewWatermarked",
  resource is LegalVdr::Document
)
when {
  principal.activeDeals.contains(resource.dealId)
};

@id("forbid-ethical-wall-conflict")
forbid (
  principal,
  action,
  resource is LegalVdr::Document
)
when {
  principal.conflictedDeals.contains(resource.dealId)
};

@id("forbid-attorneys-eyes-only-non-counsel")
forbid (
  principal,
  action,
  resource is LegalVdr::Document
)
when {
  resource.attorneysEyesOnly == true && principal.isLicensedCounsel == false
};
```

## How This Maps to the Need & How to Read the Policy

- **Why Ethical Walls Must Be `forbid` Policies**: A `ManagingPartner` normally has firm-wide access (`managing-partner-firm-wide-access`). Modeling the ethical wall as a top-level `forbid` (`principal.conflictedDeals.contains(resource.dealId)`) ensures that even the firm's senior partner is mathematically blocked from viewing a conflicted M&A deal — with a provable audit trail for regulators.
- **Zero-Leakage AEO Enforcement**: `forbid-attorneys-eyes-only-non-counsel` automatically hides AEO antitrust/IP schedules from investment bankers and external bidders without having to move files into separate folders.

## Sample `/authorize/can` Call (Managing Partner Blocked by Ethical Wall)

```bash
curl -X POST https://sentinel.internal/api/v1/apps/app_legal_vdr/authorize/explain \
  -H "X-API-Key: $APP_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "principal": {
      "type": "Person",
      "id": "partner-vance",
      "roles": ["ManagingPartner"],
      "attributes": {
        "activeDeals": ["deal-apollo"],
        "conflictedDeals": ["deal-titan"],
        "isLicensedCounsel": true
      }
    },
    "action": "ViewWatermarked",
    "resource": {
      "type": "Document",
      "id": "doc-merger-term-sheet",
      "attributes": { "dealId": "deal-titan", "attorneysEyesOnly": false }
    }
  }'
```

Response (`Deny` — ethical wall overrides `ManagingPartner`):

```json
{
  "allowed": false,
  "decision": "Deny",
  "determiningPolicies": ["forbid-ethical-wall-conflict"]
}
```
