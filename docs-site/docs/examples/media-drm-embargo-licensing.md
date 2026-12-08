---
id: media-drm-embargo-licensing
title: "Media, Publishing & DRM: Geo-Fenced Licensing & Embargo Controls"
sidebar_label: "Media, DRM & Embargoes"
---

# Media, Publishing & DRM: Geo-Fenced Licensing & Embargo Controls

## Business & Regulatory Need

Global streaming studios and news/publishing platforms manage high-value unreleased media assets across internal staff, external agencies, and regional subscribers:
1. **Geo-Fenced Licensing**: Streaming or publishing a title is permitted **only if the caller's country (`context.country`) is inside `resource.licensedRegions`**.
2. **Pre-Release Embargo Lock (`forbid`)**: Unreleased trailers, press kits, and episodes cannot be streamed or published before `resource.embargoUntilEpoch` (`context.nowEpoch < resource.embargoUntilEpoch`) — except by internal `ExecutiveProducer` reviewers.
3. **Contractor Master-File Protection (`forbid`)**: External agency contractors (`principal.employmentType == "contractor"`) can preview proxy cuts (`StreamProxy`) but are strictly forbidden from downloading raw 4K mezzanine masters (`DownloadMaster`).

## Entity & Hierarchy Model

```mermaid
flowchart TD
    Studio["Studio"]
    Title["Title"] --> Studio
    Asset["MediaAsset\n(embargoUntilEpoch, licensedRegions, isMaster)"] --> Title
    Role["Role\n(Subscriber / AgencyEditor / ExecutiveProducer)"]
    User["User\n(employmentType)"] --> Role
```

## Cedar Schema

```cedarschema
namespace MediaStudio {
  entity Role;
  entity Studio;
  entity Title in [Studio];
  entity User in [Role] {
    employmentType: String
  };
  entity MediaAsset in [Title] {
    embargoUntilEpoch: Long,
    licensedRegions: Set<String>,
    isMaster: Bool
  };

  action "StreamProxy", "Publish", "DownloadMaster" appliesTo {
    principal: [User],
    resource: [MediaAsset],
    context: {
      country: String,
      nowEpoch: Long
    }
  };
}
```

## Complex Cedar Policies

```cedar
@id("subscriber-geo-licensed-stream")
permit (
  principal in MediaStudio::Role::"Subscriber",
  action == MediaStudio::Action::"StreamProxy",
  resource is MediaStudio::MediaAsset
)
when {
  resource.licensedRegions.contains(context.country)
};

@id("agency-editor-preview-and-publish")
permit (
  principal in MediaStudio::Role::"AgencyEditor",
  action in [MediaStudio::Action::"StreamProxy", MediaStudio::Action::"Publish", MediaStudio::Action::"DownloadMaster"],
  resource is MediaStudio::MediaAsset
);

@id("executive-producer-full-access")
permit (
  principal in MediaStudio::Role::"ExecutiveProducer",
  action,
  resource is MediaStudio::MediaAsset
);

@id("forbid-before-embargo-lift")
forbid (
  principal,
  action in [MediaStudio::Action::"StreamProxy", MediaStudio::Action::"Publish"],
  resource is MediaStudio::MediaAsset
)
when {
  context.nowEpoch < resource.embargoUntilEpoch
  && !(principal in MediaStudio::Role::"ExecutiveProducer")
};

@id("forbid-contractors-downloading-masters")
forbid (
  principal,
  action == MediaStudio::Action::"DownloadMaster",
  resource is MediaStudio::MediaAsset
)
when {
  principal.employmentType == "contractor" && resource.isMaster == true
};
```

## How This Maps to the Need & How to Read the Policy

- **Set Membership (`contains`)**: `resource.licensedRegions.contains(context.country)` evaluates regional distribution rights directly in Cedar without hardcoding country lists in application code.
- **Time-Based Embargo Enforcement**: Comparing `context.nowEpoch < resource.embargoUntilEpoch` ensures that the exact second an embargo lifts, access transitions from `Deny` to `Allow` with **zero policy redeployment**.
- **Employment-Type Guardrail**: Even though `agency-editor-preview-and-publish` includes `DownloadMaster`, `forbid-contractors-downloading-masters` strips master downloads specifically for external contractors while keeping full-time employees (`employmentType == "fte"`) unblocked.

## Sample `/authorize/can` Call (Contractor Blocked from Downloading Master)

```bash
curl -X POST https://sentinel.internal/api/v1/apps/app_media_drm/authorize/explain \
  -H "X-API-Key: $APP_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "principal": {
      "type": "User",
      "id": "ext-vfx-09",
      "roles": ["AgencyEditor"],
      "attributes": { "employmentType": "contractor" }
    },
    "action": "DownloadMaster",
    "resource": {
      "type": "MediaAsset",
      "id": "ep01-4k-prores",
      "attributes": {
        "embargoUntilEpoch": 1700000000,
        "licensedRegions": ["US", "GB", "DE"],
        "isMaster": true
      }
    },
    "context": { "country": "US", "nowEpoch": 1796740000 }
  }'
```

Response (`Deny` — `forbid-contractors-downloading-masters` wins):

```json
{
  "allowed": false,
  "decision": "Deny",
  "determiningPolicies": ["forbid-contractors-downloading-masters"]
}
```
