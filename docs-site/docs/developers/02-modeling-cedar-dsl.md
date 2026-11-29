---
id: modeling-cedar-dsl
title: 2. Modeling RBAC, ABAC & Asset Hierarchies
---

# Modeling RBAC, ABAC & Asset Hierarchies in Cedar

Sentinel RBAC v3 gives each application full freedom to choose **Role-Based Access Control (RBAC)**, **Attribute-Based Access Control (ABAC)**, **Hierarchical Container Inheritance**, or any combination thereof.

## Pattern 1: Classic & Hierarchical RBAC
Declare `entity User in [Role];` and `entity Asset in [Folder]; entity Folder in [Folder];`. Because Cedar's `in` operator is transitive across entity graphs, assigning permissions on a `Folder` automatically cascades down subfolders and child `Asset` entities:

```js
namespace BrandDamApp {
  entity Role;
  entity Folder in [Folder];
  entity User in [Role];
  entity Asset in [Folder] {
    owner: User,
    isArchived: Bool
  };

  action "View", "Download", "EditMetadata", "Delete" appliesTo {
    principal: [User],
    resource: [Asset, Folder]
  };
}
```

```js
@id("editor-access")
permit (
  principal in BrandDamApp::Role::"Editor",
  action in [BrandDamApp::Action::"View", BrandDamApp::Action::"EditMetadata"],
  resource
);

@id("forbid-archived-mutations")
forbid (
  principal,
  action in [BrandDamApp::Action::"EditMetadata", BrandDamApp::Action::"Delete"],
  resource is BrandDamApp::Asset
)
when {
  resource.isArchived == true
};
```

## Pattern 2: Pure Attribute-Based Access Control (ABAC)
When access depends on dynamic attributes (clearance levels, regional sets, MFA flags, IPv4/IPv6 CIDR subnets, or embargo timestamps), use `when` and `unless` clauses without creating artificial roles:

```js
@id("abac-critical-substation-control")
permit (
  principal is GridTelemetryApp::Operator,
  action == GridTelemetryApp::Action::"Calibrate",
  resource is GridTelemetryApp::SubstationAsset
)
when {
  principal.employmentType == "FTE" &&
  principal.assignedRegions.contains(resource.region) &&
  principal.clearanceLevel >= resource.classificationLevel &&
  context.mfaVerified == true &&
  context.sourceIp.isInRange(ip("10.24.0.0/16"))
};
```

## Best Practices for App Policy Authors
1. **Always annotate rules with `@id("descriptive-kebab-id")`**: These IDs appear directly in `/can`, `/permissions`, `/explain`, and SIEM audit logs.
2. **Use `forbid` for non-negotiable guardrails**: In Cedar, `forbid` *always* overrides `permit` (`Allowed = PermitMatched && !ForbidMatched`), making it ideal for legal holds, embargoes, archived assets, and safety lockouts.
