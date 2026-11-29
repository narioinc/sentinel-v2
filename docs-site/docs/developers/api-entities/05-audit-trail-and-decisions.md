---
id: api-entities-audit-decisions
title: Audit Trail & Decision Events
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# Audit Trail (`AuditTrailEventDto`) & Decision Records (`AuditDecisionRecord`)

Every policy change (`Publish`, `Rollback`, `RollForward`), authorization decision (`/can`, `/permissions`, non-draft `/explain`, and fail-closed tenant denials), and role grant is unified into the **Audit Trail API**.

## How Events Flow Through the Platform

1. **Hot Path (Non-Blocking)**: `CedarAuthorizationEngine` enqueues an `AuditDecisionRecord` (`appId`, `tenantId`, `policyId`, `policyVersion`, `principalUid`, `action`, `resourceUid`, `allowed`, `determiningPolicies`, `durationMs`) into an in-memory bounded `System.Threading.Channels` pipeline (`ChannelAuditSink`) with zero DB latency added to `/can`.
2. **Batch Persistence**: `AuditFlushWorker` drains batches into `audit_decisions` in PostgreSQL.
3. **Unified Querying**:
   * **App-Scoped**: `GET /api/v1/apps/{appId}/audit-trail?tenantId=&category=&outcome=&search=&limit=200`
   * **Cross-App (Platform Admin Only)**: `GET /api/v1/admin/audit-trail?appId=&tenantId=&category=&outcome=&search=&limit=200`

## Querying the Application Audit Trail

<Tabs groupId="sdk-lang">
  <TabItem value="dotnet" label=".NET (C#)" default>

```csharp
using var http = new HttpClient { BaseAddress = new Uri("http://localhost:8080") };
http.DefaultRequestHeaders.Add("X-App-Id", "app_brand_dam");

var json = await http.GetStringAsync(
    "/api/v1/apps/app_brand_dam/audit-trail?category=PolicyEvaluation&outcome=Deny&limit=50");
Console.WriteLine(json);
```

  </TabItem>
  <TabItem value="python" label="Python">

```python
import requests

resp = requests.get(
    "http://localhost:8080/api/v1/apps/app_brand_dam/audit-trail",
    headers={"X-App-Id": "app_brand_dam"},
    params={"category": "PolicyEvaluation", "outcome": "Deny", "limit": 50},
    timeout=5,
)
resp.raise_for_status()
data = resp.json()
print("Summary:", data["summary"])
for evt in data["events"]:
    print(evt["timestampUtc"], evt["outcome"], evt["summary"])
```

  </TabItem>
  <TabItem value="nodejs" label="Node.js (TypeScript)">

```ts
const params = new URLSearchParams({
  category: "PolicyEvaluation",
  outcome: "Deny",
  limit: "50",
});

const resp = await fetch(`http://localhost:8080/api/v1/apps/app_brand_dam/audit-trail?${params}`, {
  headers: { "X-App-Id": "app_brand_dam" },
});
if (!resp.ok) throw new Error(await resp.text());

const { summary, events } = await resp.json();
console.log("Summary:", summary);
console.table(events.map((e: any) => ({ time: e.timestampUtc, outcome: e.outcome, summary: e.summary })));
```

  </TabItem>
</Tabs>
