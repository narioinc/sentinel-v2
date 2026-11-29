---
id: hierarchical-org-example
title: "8. Example: 4-Level Hierarchical Organization"
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# Complex Example: 4-Level Hierarchical Organization (`GlobalCorpOrg`)

Sentinel ships with a pre-seeded enterprise reference application (`app_global_corp_hierarchy`, namespace `GlobalCorpOrg`) demonstrating **transitive downward-only organizational access**:

* Users placed at any level of the org tree can access resources in **their own org unit or any org unit / project beneath them**.
* Any resource **above them** in the hierarchy or in a **sibling branch** is automatically **DENIED**.
* Combined with **Clearance-Level `forbid` overrides**, **Legal Hold mutation freezes**, **quantitative Budget Approval limits**, and **Delegated Compliance Auditing**.

---

## 1. Organizational & Resource Hierarchy

```mermaid
flowchart TD
    HQ["Level 0: corp_global (Global HQ)<br/>User: ceo_elena (OrgAdmin, L5)"]
    EMEA["Level 1: region_emea (EMEA)<br/>Users: vp_marcus (OrgManager, L4)<br/>auditor_sofia (ComplianceAuditor, L4)"]
    AMER["Level 1: region_amer (Americas)"]
    EMEA_ENG["Level 2: div_emea_eng (EMEA Eng)<br/>User: dir_priya (OrgManager, L3)"]
    EMEA_FIN["Level 2: div_emea_fin (EMEA Finance)"]
    AMER_ENG["Level 2: div_amer_eng (Americas Eng)"]
    TEAM_PLAT["Level 3: team_eu_platform<br/>User: eng_lucas (OrgContributor, L2)"]
    TEAM_PAY["Level 3: team_eu_payments"]
    PROJ_K8S["Project: proj_k8s_mesh<br/>Doc: doc_eu_platform_spec"]
    PROJ_SEPA["Project: proj_sepa_core<br/>Doc: doc_eu_payments_ledger (legalHold=true)"]

    HQ --> EMEA
    HQ --> AMER
    EMEA --> EMEA_ENG
    EMEA --> EMEA_FIN
    AMER --> AMER_ENG
    EMEA_ENG --> TEAM_PLAT
    EMEA_FIN --> TEAM_PAY
    TEAM_PLAT --> PROJ_K8S
    TEAM_PAY --> PROJ_SEPA
```

---

## 2. Cedar Schema & Policies

The key pattern is storing `homeOrg: OrgUnit` on `User` and modeling `OrgUnit in [OrgUnit]`, `Project in [OrgUnit]`, and `Document in [Project, OrgUnit]`. Cedar's transitive `in` operator then enforces downward-only subtree access in a single expression: `resource in principal.homeOrg`.

```cedar
// Downward-only subtree access (traverses Document -> Project -> Team -> Division -> Region -> HQ)
@id("org-manager-subtree-read-write")
permit (
  principal in GlobalCorpOrg::Role::"OrgManager",
  action in [GlobalCorpOrg::Action::"View", GlobalCorpOrg::Action::"Edit"],
  resource is GlobalCorpOrg::Document
)
when {
  resource in principal.homeOrg
};

// Hierarchical Budget Approval: inside org subtree AND within approvalLimit
@id("org-budget-approval-within-limit")
permit (
  principal in GlobalCorpOrg::Role::"BudgetApprover",
  action == GlobalCorpOrg::Action::"ApproveBudget",
  resource is GlobalCorpOrg::Document
)
when {
  resource in principal.homeOrg &&
  resource.budgetAmount <= principal.approvalLimit
};

// Forbid Guardrail 1: Clearance Level (blocks even inside your own division!)
@id("forbid-insufficient-clearance")
forbid (
  principal is GlobalCorpOrg::User,
  action,
  resource is GlobalCorpOrg::Document
)
when {
  resource.classificationLevel > principal.clearanceLevel
};

// Forbid Guardrail 2: Legal Hold freezes Edit & Delete even for the Global CEO
@id("forbid-legal-hold-mutations")
forbid (
  principal,
  action in [GlobalCorpOrg::Action::"Edit", GlobalCorpOrg::Action::"Delete"],
  resource is GlobalCorpOrg::Document
)
when {
  resource.legalHold == true
};
```

---

## 3. Effective Access Matrix

| User (Org Level) | `doc_global_strategy` (L0 HQ) | `doc_emea_q4_plan` (L1 EMEA) | `doc_emea_eng_arch` (L2 Eng) | `doc_emea_eng_ma_secret` (L2, Clearance 5) | `doc_eu_platform_spec` (L3 Platform) | `doc_eu_payments_ledger` (L3, `legalHold`) | `doc_amer_roadmap` (L2 Americas) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **`ceo_elena`** (L0, C5) | ALLOW | ALLOW | ALLOW | ALLOW | ALLOW | View ALLOW / **Edit FORBID** | ALLOW |
| **`vp_marcus`** (L1 EMEA, C4) | **DENY (Above)** | ALLOW | ALLOW | **DENY (Clearance)** | ALLOW (3 hops down) | View ALLOW / **Edit FORBID** | **DENY (Sibling)** |
| **`dir_priya`** (L2 Eng, C3) | **DENY (Above)** | **DENY (Above)** | ALLOW | **DENY (Clearance)** | ALLOW (2 hops down) | **DENY (Sibling)** | **DENY (Sibling)** |
| **`eng_lucas`** (L3 Plat, C2) | **DENY (Above)** | **DENY (Above)** | **DENY (Above)** | **DENY (Above)** | ALLOW (Own Team) | **DENY (Sibling)** | **DENY (Sibling)** |
| **`auditor_sofia`** (L1 EMEA, C4) | **DENY (Above)** | View & ExportAudit | View & ExportAudit | **DENY (Clearance)** | View & ExportAudit (**Edit DENY**) | View & ExportAudit (even on `legalHold`) | **DENY (Sibling)** |

---

## 4. Testing Hierarchical Decisions via API

<Tabs groupId="sdk-lang">
  <TabItem value="dotnet" label=".NET (C#)" default>

```csharp
using System.Net.Http.Json;

using var http = new HttpClient { BaseAddress = new Uri("http://localhost:8080") };
http.DefaultRequestHeaders.Add("X-App-Id", "app_global_corp_hierarchy");

// Level 1 EMEA VP checking a Level 3 Team document (ALLOWED — 3 hops below region_emea)
var downResp = await http.PostAsJsonAsync("/api/v1/apps/app_global_corp_hierarchy/authorize/can", new
{
    principal = new { type = "User", id = "vp_marcus" },
    action = "Edit",
    resource = new { type = "Document", id = "doc_eu_platform_spec" }
});
Console.WriteLine("Downward (EMEA VP -> EU Platform): " + await downResp.Content.ReadAsStringAsync());

// Level 1 EMEA VP checking a Level 0 Global HQ document (DENIED — above region_emea)
var upResp = await http.PostAsJsonAsync("/api/v1/apps/app_global_corp_hierarchy/authorize/can", new
{
    principal = new { type = "User", id = "vp_marcus" },
    action = "View",
    resource = new { type = "Document", id = "doc_global_strategy" }
});
Console.WriteLine("Upward (EMEA VP -> Global HQ): " + await upResp.Content.ReadAsStringAsync());
```

  </TabItem>
  <TabItem value="python" label="Python">

```python
import requests

URL = "http://localhost:8080/api/v1/apps/app_global_corp_hierarchy/authorize/can"
HEADERS = {"Content-Type": "application/json", "X-App-Id": "app_global_corp_hierarchy"}

# Downward: EMEA VP -> EU Platform Team doc (ALLOWED)
down = requests.post(URL, headers=HEADERS, json={
    "principal": {"type": "User", "id": "vp_marcus"},
    "action": "Edit",
    "resource": {"type": "Document", "id": "doc_eu_platform_spec"},
}, timeout=3).json()
print("Downward allowed:", down["allowed"])

# Upward: EMEA VP -> Global HQ doc (DENIED)
up = requests.post(URL, headers=HEADERS, json={
    "principal": {"type": "User", "id": "vp_marcus"},
    "action": "View",
    "resource": {"type": "Document", "id": "doc_global_strategy"},
}, timeout=3).json()
print("Upward allowed:", up["allowed"])
```

  </TabItem>
  <TabItem value="nodejs" label="Node.js (TypeScript)">

```ts
const URL = "http://localhost:8080/api/v1/apps/app_global_corp_hierarchy/authorize/can";
const headers = { "Content-Type": "application/json", "X-App-Id": "app_global_corp_hierarchy" };

const check = async (userId: string, action: string, docId: string) => {
  const res = await fetch(URL, {
    method: "POST",
    headers,
    body: JSON.stringify({
      principal: { type: "User", id: userId },
      action,
      resource: { type: "Document", id: docId },
    }),
  });
  return res.json();
};

console.log("Downward (ALLOWED):", await check("vp_marcus", "Edit", "doc_eu_platform_spec"));
console.log("Upward (DENIED):", await check("vp_marcus", "View", "doc_global_strategy"));
```

  </TabItem>
</Tabs>

You can also try **Preset 4: 4-Level Hierarchical Org** interactively inside the **Developer Policy Playground** to visualize the causal decision tree!
