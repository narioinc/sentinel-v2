# Multi-Tenant Authorization Service Architecture (.NET)
**Platform-as-a-Service (PaaS) Fine-Grained Authorization for External Applications & PaaS Services**

| Metadata | Details |
| :--- | :--- |
| **Target Runtime** | .NET 9 / .NET 10 (ASP.NET Core Minimal APIs + gRPC) |
| **Recommended Policy Engine** | **Cedar** (`MonoCloud.Cedar` native Rust FFI) with Pluggable Engine Abstraction |
| **AI Policy Synthesis** | `Microsoft.Extensions.AI` (`IChatClient`) + Cedar Compiler-in-the-Loop Validation (Stateless / Non-Mutating) |
| **Admin Portal Frontend** | **React 19 + TypeScript + Vite** (`ui/platform-admin-portal`: App Registry, Monaco Diffs, One-Click Rollback) |
| **Developer Policy Playground** | **React 19 + TypeScript + Vite** (`ui/policy-playground`: `@xyflow/react` Visual Decision Tree + Monaco Cedar Sandbox) |
| **State & Caching Layer** | PostgreSQL 16+ HA (Primary + Read Replicas + PgBouncer) & `.NET HybridCache` (L1 + Redis Cluster/Sentinel) |
| **Clustered Deployment** | **Kubernetes HA** (Separated PDP/Control/Worker Deployments, HPA, PDB, Headless gRPC) & **Clustered Docker Compose** |
| **Supported Access Models** | RBAC, ABAC, and Bounded-Hierarchy ReBAC (Per-Application Isolated DSL) |

---

## 1. Executive Summary & Recommendation

### 1.1 Context & Problem Statement
The platform operates as a **multi-application Platform-as-a-Service (PaaS)** exposing shared **PaaS Services and External Applications** (e.g., digital assets, hierarchies/folders, portfolios, metadata, renditions, and lifecycle workflows). Multiple independent tenant applications register on the platform and consume these asset services, but each application requires **complete autonomy over its authorization model**:

1. **Custom Domain Modeling via DSL**: Each registered application (`AppId`) must be able to submit its own authorization policy using a declarative Domain-Specific Language (DSL), defining custom entities, roles, actions, and resource relationships completely independent of other registered applications.
2. **API-Managed Immutable Versioning & Instant Rollback**: Consuming app developers never supply or manage version numbers. Every submitted policy bundle receives a server-assigned, monotonically increasing immutable version (`v1`, `v2`, ..., `vN`), allowing Platform Administrators to inspect historical versions, diff changes, and atomically roll back (or roll forward) the active version pointer at any time.
3. **Model & Principal Flexibility (Human Users, Non-User Service Principals, App-to-App M2M & Temporary JIT Roles)**:
   - Supports classic **RBAC**, fine-grained **ABAC**, or hybrid container hierarchies.
   - Allows applications to register **non-user principals** (internal `ServicePrincipal` workers, IoT/daemon workloads, and cross-application `ExternalApp` M2M clients) with assigned roles and workload attributes so **app-to-app calls** undergo the exact same `/can` and `/permissions` checks.
   - Allows Application Admins to grant **short-lived temporary (Just-in-Time) roles** to user principals with strict `expiresAtUtc` TTLs so users can complete elevated tasks and have those roles automatically and instantaneously revoked the moment time expires.
4. **Core Runtime, Diagnostic, Sandbox & AI-Assisted Authoring Queries**:
   - **`POST .../can`**: Validate whether a given subject/user can perform a specific action on a specific resource (with optional runtime context/attributes).
   - **`POST .../permissions`**: Compute the complete set of permitted actions a given user holds on a specific resource.
   - **`POST .../explain` & `POST /api/v1/playground/evaluate`**: Developer diagnostic & stateless sandbox endpoints returning an Allow/Deny verdict together with the **full hierarchical Policy Decision Tree** (Forbid Gate vs. Permit Gate -> Individual Policies -> Principal/Action/Resource Scope -> AST `when`/`unless` sub-clauses with resolved runtime attribute values).
   - **`POST .../policies/generate` (Plain-English to Cedar, Non-Mutating)**: Translates a plain-English description of an organization, roles, users, resources, and actions into a compiler-verified `.cedar` policy document (and optional `.cedarschema`) for that application—returning **only** the generated policy document without saving or activating it.
5. **Two Purpose-Built React Frontends**:
   - **UI 1 — Platform Administrator Portal (`ui/platform-admin-portal`)**: Governance console displaying every registered application, its active policy document, full immutable version history (`v1..vN`), side-by-side DSL diffs, and one-click version rollback.
   - **UI 2 — Developer Policy Playground (`ui/policy-playground`)**: Self-service interactive sandbox where app developers paste or write a Cedar policy, configure a User Principal + Role(s) + Resource + Action, test whether the action is Allowed or Denied, and inspect an interactive **Visual Policy Decision Tree** highlighting the exact causal branch behind the verdict.

### 1.2 Architectural Verdict: **Cedar-First on .NET (with Pluggable Engine Boundary)**

> [!IMPORTANT]
> **Primary Recommendation:** Adopt **AWS Cedar** (embedded in-process via `MonoCloud.Cedar` on **ASP.NET Core**, backed by **PostgreSQL** for policy/entity persistence and **HybridCache + Redis Pub/Sub** for sub-millisecond evaluation) as the primary authorization engine. Encapsulate evaluation behind an engine-agnostic .NET interface (`IAuthorizationEngine`) so **SpiceDB** is only introduced if an application later requires unbounded million-node user-to-user sharing graphs with server-side reverse index filtering.

**Why Cedar wins for this PaaS architecture:**
1. **Zero-Contention Multi-App DSL Isolation**: Each registered application owns an isolated **Cedar Schema** (`.cedarschema`) and **Cedar Policy Set** (`.cedar`) scoped under its own namespace (`namespace App_<Slug>`). Updating App A's DSL validates and reloads **only App A's in-memory `PolicySet`**—whereas SpiceDB uses a single cluster-wide atomic `WriteSchema` call that forces cross-tenant schema merging and global lock coordination.
2. **Native RBAC + Pure ABAC + Explicit Deny (`forbid`)**: Cedar natively models roles (`principal in Role::"Editor"`), resource hierarchies (`resource in Folder::"q4-campaigns"`), arbitrary attribute predicates (`when { principal.department == resource.ownerDept && resource.status != "Archived" }`), and non-overridable guardrails (`forbid` rules for legal holds or embargoes). SpiceDB models ABAC via CEL Caveats attached to explicit relationship tuples, making pure attribute rules awkward without materializing dummy/wildcard tuples.
3. **Sub-Millisecond `/can` and `/permissions` Execution**: Because Cedar's schema explicitly declares `action ... appliesTo { principal, resource }`, the .NET service pre-indexes valid actions per resource type. For `/permissions`, the service hydrates the `(User, Resource)` entity slice **once** and evaluates all 10–30 candidate actions in-memory via Rust FFI in **< 1 ms total**, avoiding external gRPC network hops.
4. **Formal Verification & Compile-Time Safety**: Cedar policies are non-Turing-complete (guaranteed termination) and statically type-checked against the application's submitted `.cedarschema` *before* persistence, preventing tenant applications from deploying broken rules or infinite loops.

---

## 2. Deep-Dive Comparison: Cedar vs. SpiceDB

### 2.1 Capability Matrix

| Evaluation Dimension | **Cedar (Recommended Primary)** | **SpiceDB (Zanzibar ReBAC)** |
| :--- | :--- | :--- |
| **Core Paradigm** | Stateless, in-memory **Policy Engine** (RBAC + ABAC + hierarchical `in` ReBAC). | Stateful, distributed **Relationship Graph Database** (ReBAC + CEL Caveats). |
| **Per-App DSL Independence** | **Excellent.** Native per-app Policy Store + Namespace (`AppA::*`). Zero impact on other apps during schema/policy updates. | **Complex.** `WriteSchema` replaces the *entire* SpiceDB instance schema atomically; requires custom AST prefix rewriting (`app_a/asset`) and global schema re-compilation, or separate SpiceDB clusters per app. |
| **RBAC Modeling** | **Native.** `principal in Role::"AssetAdmin"` + action groups (`Action::"WriteGroup"`). | **Native.** Model roles as relations (`relation admin: user`) and permissions (`permission edit = admin`). |
| **ABAC Modeling** | **First-Class.** Rich `when` / `unless` boolean predicates across `principal`, `resource`, and `context` records, IP ranges (`ip()`), decimals, and sets. | **Secondary (Caveats).** Caveats (Google CEL) must be bound to an existing relationship tuple (`asset:1#viewer@user:bob[ip_allowlist]`). Pure tuple-free ABAC is unnatural. |
| **Explicit Deny (`forbid`)** | **First-Class.** `forbid` always overrides `permit` (ideal for compliance, embargoes, suspended users). | **Schema-Only Exclusion.** Uses set difference (`permission edit = editor - blocked`) inside `.zed` schema; cannot dynamically attach standalone deny policies without schema edits. |
| **`/can` Endpoint Latency** | **~0.1 – 0.5 ms** compute (in-process Rust FFI) + **~0.5 – 2 ms** L1/L2 cached entity lookup. | **~2 – 8 ms** over gRPC (`CheckPermissionAsync`), tunable via `ZedToken` consistency modes. |
| **`/permissions` (Given User + Resource)** | **Excellent (< 1 ms compute).** Introspect schema `appliesTo` actions for `resourceType`, hydrate entities once, evaluate all N actions in-memory. | **Good (~3 – 10 ms).** Introspect schema via `ReflectSchema`, then issue a single `CheckBulkPermissions` gRPC call with N items. |
| **Explainability & Dev Policy Testing (`/explain`)** | **Rich & Deterministic.** Returns exact `@id(...)` determining policies, per-policy `permit` vs. `forbid` override traces, DSL snippets, hydrated attribute snapshots, and zero-state `draftPolicies` dry-runs. | **Graph Traversal Trace.** `CheckPermission` supports `with_tracing` returning a Zanzibar graph-walk tree and CEL caveat evaluation results, though harder to read for pure business rules. |
| **Reverse Index (`List Accessible Assets`)** | **Harder at Massive Scale.** Requires Cedar Partial Evaluation (residual AST -> SQL `WHERE` translation) or Asset Service attribute/hierarchy pre-filtering. | **Best-in-Class.** `LookupResources` streams accessible IDs directly from the Zanzibar graph index. |
| **.NET Ecosystem** | `MonoCloud.Cedar` (native Rust FFI bindings for C#) or HTTP/gRPC to Rust `cedar-agent`. | `Authzed.Net` (official gRPC protobuf client over `Grpc.Net.Client`). |
| **Operational Footprint** | **Minimal.** Runs inside ASP.NET Core pods using existing PostgreSQL + Redis. | **Moderate-High.** Requires operating a SpiceDB cluster + dedicated PostgreSQL/CockroachDB datastore + schema migration coordination. |

### 2.2 Detailed Architectural Nuances

#### Why SpiceDB Friction Grows in Multi-App DSL Platforms
In SpiceDB, policies and schemas are the **same artifact** (`.zed` definitions). If 150 tenant applications register on your PaaS and each can edit its authorization model on demand:
- Calling SpiceDB's `SchemaService.WriteSchemaAsync` overwrites the entire cluster's schema.
- Your .NET Control Plane must maintain partial `.zed` fragments per app, verify that App A didn't declare an unprefixed `definition user {}` colliding with App B, prefix every caveat name (since SpiceDB caveats sit in a global namespace without `/` path prefixes), concatenate all 150 apps' schemas, and acquire a distributed lock on every tenant schema save.
- Furthermore, SpiceDB refuses a `WriteSchema` call if removing a relation leaves orphaned tuples—meaning one app's bad migration workflow requires careful pre-validation so it doesn't stall the Control Plane pipeline.

#### What Engineering Responsibility Cedar Introduces (and How We Solve It)
Because Cedar is a **stateless evaluator**, it does not store user-role assignments or asset metadata internally. To evaluate `Can(alice, "Approve", Asset::"ast_99")`, the engine needs the **Entity Slice** (Alice's roles/attributes + `ast_99`'s parent folders/attributes).
We solve this cleanly in the .NET Authorization Service via a **Two-Tier Policy Information Point (PIP)**:
1. **App-Scoped Authorization State (Stored in Authz PostgreSQL + Cached in HybridCache)**: User-to-Role assignments, User Groups, and app-specific Principal attributes pushed by the consuming application.
2. **Asset Metadata & Hierarchy Projection (Synced via Events + Request-Time Augmentation)**: The underlying External Application / PaaS Service publishes lightweight lifecycle events (`AssetCreated`, `AssetMoved`, `AssetAttributesUpdated`) to keep an indexed projection (parent `Folder`/`Portfolio` + ABAC tags) warm, **AND** callers of `/can` and `/permissions` may pass/override transient `resourceAttributes` and `context` directly in the request payload (zero-sync option for purely stateless apps!).

---

## 3. High-Level System Architecture

### 3.1 C4 Container / Component Architecture

```mermaid
flowchart TB
    subgraph Clients["Consuming Ecosystem & Dual React UIs"]
        AdminUI["Platform Admin Portal (React SPA)\n- App Directory & Active Policy Viewer\n- Version History Diff & Instant Rollback"]
        PlaygroundUI["Policy Playground UI (React SPA)\n- Paste/Edit Cedar Policy + User/Role/Resource\n- Visual Policy Decision Tree (Allow/Deny)"]
        TenantAdmin["App Dev / CI Pipeline\n(Submits Schema & Cedar DSL)"]
        TenantApp["Registered Tenant App\n(Backend / BFF)"]
        ExtSvc["External Application / PaaS Service\n(Assets, Folders, Renditions)"]
    end

    subgraph Gateway["Platform Edge"]
        APIGW["API Gateway / YARP\n(mTLS, OIDC/JWT Validation, AppId & Admin Role Guard)"]
    end

    subgraph AuthzNet[".NET Authorization Service (ASP.NET Core)"]
        direction TB
        subgraph ControlPlane["Control Plane & Authoring APIs"]
            TenantMgr["App Onboarding & Namespace Guard"]
            VersionCtrl["API-Managed Version & Rollback Service\n(Monotonic v1..vN + Active Pointer)"]
            DSLValidator["Cedar Schema & Policy Validator\n(Static Type-Checking & AST Limits)"]
            NLGenerator["Plain-English to Cedar Generator\n(M.E.AI + Compiler Repair Loop, Read-Only)"]
            EntityMgmt["Role, Principal & Attribute Sync API"]
        end

        subgraph DataPlane["Data Plane PDP, Diagnostics & Sandbox"]
            CanEndpoint["POST /authorize/can"]
            PermEndpoint["POST /authorize/permissions"]
            ExplainEndpoint["POST /authorize/explain & /playground/evaluate\n(AST Decision Tree Tracer & Sandbox)"]
            ActionIndex["Compiled PolicySet & Schema Action Index\n(L1 ConcurrentDictionary per AppId)"]
            CedarEngine["Cedar Native Evaluator + JSON AST Walker\n(MonoCloud.Cedar Rust FFI)"]
            PIPHydrator["PIP Entity Slice Hydrator\n(Merges Roles + Asset Graph + Request Attrs)"]
        end

        subgraph Workers["Background Workers (IHostedService)"]
            EventConsumer["Asset Event Consumer\n(Updates Asset Hierarchy/Attr Projection)"]
            CacheSync["Redis Pub/Sub Invalidation Listener\n(Hot-Swaps Active App Policy Version)"]
            AuditWriter["Async Channel Audit Sink"]
        end
    end

    subgraph Infra["Persistence, AI & Messaging"]
        PG[("PostgreSQL 16+\n- Apps (active_version, latest_version)\n- Immutable Policy Versions (v1..vN)\n- Activation/Rollback Audit Log\n- Principals, Roles & Asset Projections")]
        Redis[("Redis Cluster\n- L2 Entity Slice Cache\n- Active Version Pub/Sub Channel")]
        Bus[["Platform Event Bus\n(Kafka / RabbitMQ / Azure Service Bus)"]]
        LLM[["Enterprise LLM Endpoint\n(Azure OpenAI / Gemini via IChatClient)"]]
    end

    AdminUI -->|"GET /apps, GET /versions, POST /activate"| APIGW
    PlaygroundUI -->|"POST /playground/evaluate, POST /policies/generate"| APIGW
    TenantAdmin -->|"POST /policy-bundles, POST /policies/generate, POST /explain"| APIGW
    TenantApp -->|"POST /can, POST /permissions, POST /explain"| APIGW
    ExtSvc -->|"gRPC Check / Permissions"| DataPlane
    ExtSvc -->|"AssetChanged Events"| Bus

    APIGW --> ControlPlane
    APIGW --> DataPlane

    VersionCtrl --> DSLValidator
    VersionCtrl --> PG
    VersionCtrl -->|"Publish ActiveVersionChanged(AppId, v)"| Redis
    NLGenerator -->|"Prompt + Compiler Diagnostics"| LLM
    NLGenerator -->|"In-Memory Validate Only (No Write)"| DSLValidator
    EntityMgmt --> PG
    EntityMgmt -->|"Invalidate Entity Key"| Redis

    CanEndpoint --> ActionIndex
    PermEndpoint --> ActionIndex
    ExplainEndpoint --> ActionIndex
    CanEndpoint --> PIPHydrator
    PermEndpoint --> PIPHydrator
    ExplainEndpoint --> PIPHydrator
    PIPHydrator --> Redis
    PIPHydrator --> PG
    CanEndpoint --> CedarEngine
    PermEndpoint --> CedarEngine
    ExplainEndpoint --> CedarEngine
    CanEndpoint --> AuditWriter
    PermEndpoint --> AuditWriter

    Bus --> EventConsumer
    EventConsumer --> PG
    EventConsumer --> Redis
    Redis -->|"Subscribe ActiveVersionChanged"| CacheSync
    CacheSync --> ActionIndex
    AuditWriter --> PG
```

### 3.2 Multi-Tenancy & Isolation Boundaries
Every registered application receives a unique immutable `AppId` (e.g., `app_01j8x9...`) and human-readable namespace slug (e.g., `DamPortal`, `FieldInspectionApp`) bound to its OAuth2 Client Credentials / mTLS identity. Isolation is enforced across four layers:

1. **API Authentication & App-to-App (M2M) Identity Layer**:
   - **Intra-App Calls**: A token issued to `FieldInspectionApp` invokes `/api/v1/apps/app_field_01/*` matching its bound `app_id` claim.
   - **Cross-App (M2M) Calls**: When `AnalyticsApp` (`client_id = app_analytics_02`) calls `BrandDamApp` (`app_brand_dam_01`) or the shared External Application / PaaS Service using an OAuth2 `client_credentials` JWT or mTLS SPIFFE certificate, `BrandDamApp` authorizes the call if `app_analytics_02` is registered in `BrandDamApp`'s `app_m2m_clients` allowlist—automatically mapping the caller token to `BrandDamApp::ServicePrincipal::"app_analytics_02"` with its assigned roles in `BrandDamApp`.
2. **DSL Namespace Layer**: When an application submits a `.cedarschema` and `.cedar` policy set, the AST validator verifies that all declarations reside within `namespace <AppNamespace> { ... }` (or automatically wraps un-namespaced tenant schemas into `App_<AppId>`).
3. **Memory / Evaluation Layer**: Each `AppId` maps to an isolated, immutable `CompiledTenantPolicyBundle` instance (`Schema` + `PolicySet` + `ApplicableActionsMap`). Evaluating App A never loads or traverses App B's policies or entities.
4. **Database Layer (PostgreSQL RLS)**: Every table (`policy_versions`, `principals`, `role_assignments`, `resource_projections`) is composite-partitioned/indexed by `(app_id, ...)` and protected by PostgreSQL **Row-Level Security (`app.current_app_id`)** set per connection scope via EF Core / Npgsql interceptor.

---

## 4. DSL & Domain Modeling: Supporting RBAC and ABAC Independently

### 4.1 Platform Base Asset Contract vs. App-Defined Models
Because applications consume the **underlying External Applications & PaaS Services**, the platform provides an optional **Base Asset Schema Prelude** (representing standard platform concepts like `Asset` and `AssetContainer` with core metadata such as `ownerId`, `containerId`, `tags`, `classification`), which applications can extend—**or** applications can define 100% custom entity types (`DigitalTwin`, `TurbineAsset`, `MediaClip`, `WorkOrder`).

Below are two complete, independent examples showing how two different PaaS applications model completely different authorization paradigms on the exact same .NET service.

---

### 4.2 Pattern A: Application 1 Using Hierarchical RBAC (`BrandDamApp`)
`BrandDamApp` wants role-based permissions (`Viewer`, `Editor`, `Publisher`) assigned either globally or scoped to specific `Folder` containers inherited down to `Asset` items.

#### Submitted Schema (`.cedarschema`)
```cedar
namespace BrandDamApp {
  entity User in [Role, UserGroup];
  entity Role;
  entity UserGroup;

  entity Folder in [Folder];

  entity Asset in [Folder] {
    owner: User,
    isArchived: Bool
  };

  action "View", "Download" appliesTo {
    principal: [User],
    resource: [Asset, Folder]
  };

  action "EditMetadata", "UploadVersion" appliesTo {
    principal: [User],
    resource: [Asset]
  };

  action "Publish", "Delete" appliesTo {
    principal: [User],
    resource: [Asset]
  };
}
```

#### Submitted Policy DSL (`.cedar`)
```cedar
// 1. Global RBAC: Global Viewers can View/Download any non-archived Asset or Folder
@id("global-viewer-read")
permit (
  principal in BrandDamApp::Role::"Viewer",
  action in [BrandDamApp::Action::"View", BrandDamApp::Action::"Download"],
  resource
);

// 2. Global RBAC: Global Publishers can perform all actions
@id("global-publisher-all")
permit (
  principal in BrandDamApp::Role::"Publisher",
  action,
  resource
);

// 3. Container-Scoped RBAC Template (ReBAC): Linked dynamically per (User/UserGroup, Folder)
//    Example template link: ?principal = UserGroup::"emea-editors", ?resource = Folder::"emea-2026"
@id("folder-scoped-editor-template")
permit (
  principal in ?principal,
  action in [
    BrandDamApp::Action::"View",
    BrandDamApp::Action::"Download",
    BrandDamApp::Action::"EditMetadata",
    BrandDamApp::Action::"UploadVersion"
  ],
  resource in ?resource
);

// 4. Ownership rule: Asset owners can always view and edit metadata of their own assets
@id("owner-self-service")
permit (
  principal,
  action in [BrandDamApp::Action::"View", BrandDamApp::Action::"EditMetadata"],
  resource is BrandDamApp::Asset
)
when {
  resource.owner == principal
};

// 5. Explicit Guardrail: Archived assets cannot be modified or deleted by anyone
@id("forbid-archived-mutations")
forbid (
  principal,
  action in [
    BrandDamApp::Action::"EditMetadata",
    BrandDamApp::Action::"UploadVersion",
    BrandDamApp::Action::"Delete"
  ],
  resource is BrandDamApp::Asset
)
when {
  resource.isArchived == true
};
```

> [!TIP]
> **Modeling Container-Scoped RBAC Idiomatically in Cedar:** Cedar **Policy Templates** (`?principal` and `?resource` slots) allow a single `@id("folder-scoped-editor-template")` rule in the DSL to be instantiated thousands of times via lightweight template-link records (e.g., linking `UserGroup::"emea-editors"` to `Folder::"emea-2026"`) without rewriting or recompiling the application's core `.cedar` policy text! Because `Asset in [Folder]` and `Folder in [Folder]` are transitive in Cedar, `resource in ?resource` automatically grants inherited permissions down nested subfolders and assets.

---

### 4.3 Pattern B: Application 2 Using Pure Fine-Grained ABAC (`GridTelemetryApp`)
`GridTelemetryApp` has zero static roles. Access to industrial grid assets depends entirely on **security clearance**, **operating region**, **on-shift status**, **network IP range**, **asset criticality**, and **legal/maintenance lockouts**.

#### Submitted Schema (`.cedarschema`)
```cedar
namespace GridTelemetryApp {
  type RequestContext = {
    sourceIp: ipaddr,
    mfaVerified: Bool,
    onCallShiftActive: Bool,
    requestTimestampEpoch: Long
  };

  entity Operator {
    department: String,
    assignedRegions: Set<String>,
    clearanceLevel: Long,
    employmentType: String // "FTE" | "Contractor"
  };

  entity SubstationAsset {
    region: String,
    ownerDepartment: String,
    classificationLevel: Long,
    criticality: String,   // "Low" | "Medium" | "Critical"
    safetyLockout: Bool,
    embargoUntilEpoch: Long
  };

  action "ReadTelemetry", "InspectSpecs" appliesTo {
    principal: [Operator],
    resource: [SubstationAsset],
    context: RequestContext
  };

  action "Calibrate", "DispatchCommand", "Decommission" appliesTo {
    principal: [Operator],
    resource: [SubstationAsset],
    context: RequestContext
  };
}
```

#### Submitted Policy DSL (`.cedar`)
```cedar
// 1. ABAC Read: Region + Clearance match allows reading telemetry
@id("abac-regional-telemetry-read")
permit (
  principal is GridTelemetryApp::Operator,
  action in [
    GridTelemetryApp::Action::"ReadTelemetry",
    GridTelemetryApp::Action::"InspectSpecs"
  ],
  resource is GridTelemetryApp::SubstationAsset
)
when {
  principal.assignedRegions.contains(resource.region) &&
  principal.clearanceLevel >= resource.classificationLevel &&
  context.requestTimestampEpoch >= resource.embargoUntilEpoch
};

// 2. ABAC Control: Critical calibration/commands require FTE, Department match, MFA, Corporate Subnet, and Active Shift
@id("abac-critical-control")
permit (
  principal is GridTelemetryApp::Operator,
  action in [
    GridTelemetryApp::Action::"Calibrate",
    GridTelemetryApp::Action::"DispatchCommand"
  ],
  resource is GridTelemetryApp::SubstationAsset
)
when {
  principal.employmentType == "FTE" &&
  principal.department == resource.ownerDepartment &&
  principal.assignedRegions.contains(resource.region) &&
  principal.clearanceLevel >= 4 &&
  context.mfaVerified == true &&
  context.onCallShiftActive == true &&
  context.sourceIp.isInRange(ip("10.24.0.0/16"))
};

// 3. Hard Safety Override: Never allow physical commands when safetyLockout is active
@id("safety-lockout-forbid")
forbid (
  principal,
  action in [
    GridTelemetryApp::Action::"Calibrate",
    GridTelemetryApp::Action::"DispatchCommand",
    GridTelemetryApp::Action::"Decommission"
  ],
  resource is GridTelemetryApp::SubstationAsset
)
when {
  resource.safetyLockout == true
};
```

---

### 4.4 Pattern C: Non-User Principals (`ServicePrincipal`), App-to-App M2M & Temporary User Roles
Cedar does **not** restrict `principal` to human users. By declaring polymorphic principal types (`User`, `ServicePrincipal`, `ExternalApp`) that all participate in `Role` hierarchies (`in [Role]`), an application can:
1. Assign roles to background workers, pipelines, or **peer PaaS applications** making app-to-app calls (`ExternalApp::"app_analytics_02" in Role::"CrossAppAssetReader"`).
2. Grant short-lived **Temporary Roles** (e.g., `Role::"EmergencyReleaseApprover"` or `Role::"HotfixPublisher"`) to a `User` for 30 minutes—evaluated identically by Cedar while active, and stripped automatically the millisecond the grant expires.
3. Restrict sensitive human-accountable actions so non-user principals can *never* execute them even if misconfigured with a broad role.

#### Submitted Schema (`.cedarschema`)
```cedar
namespace MediaVaultApp {
  entity Role;

  // Human users can hold both permanent Roles and time-bound Temporary Roles
  entity User in [Role] {
    department: String
  };

  // Internal daemon/worker workloads (e.g., transcoder, virus-scanner, AI indexer)
  entity ServicePrincipal in [Role] {
    workloadType: String,
    mtlsVerified: Bool
  };

  // Peer PaaS applications calling MediaVaultApp or Asset Services via M2M OAuth2 client_credentials
  entity ExternalApp in [Role] {
    callerAppId: String,
    allowedScopes: Set<String>
  };

  entity Asset {
    classification: String, // "Public" | "Internal" | "Restricted"
    status: String
  };

  // Polymorphic actions callable by Humans, Internal Services, or Peer Apps
  action "ReadAsset", "ReadMetadata" appliesTo {
    principal: [User, ServicePrincipal, ExternalApp],
    resource: [Asset]
  };

  action "WriteRendition", "UpdateScanStatus" appliesTo {
    principal: [ServicePrincipal],
    resource: [Asset]
  };

  // Elevated action unlocked for Users via either permanent or Temporary JIT Role
  action "EmergencyPublish", "PurgeAsset" appliesTo {
    principal: [User, ServicePrincipal],
    resource: [Asset]
  };
}
```

#### Submitted Policy DSL (`.cedar`)
```cedar
// 1. Shared Role Grant: Any User, ServicePrincipal, or ExternalApp in 'AssetReader' can read non-restricted assets
@id("shared-role-asset-reader")
permit (
  principal in MediaVaultApp::Role::"AssetReader",
  action in [MediaVaultApp::Action::"ReadAsset", MediaVaultApp::Action::"ReadMetadata"],
  resource is MediaVaultApp::Asset
)
when {
  resource.classification != "Restricted"
};

// 2. App-to-App (M2M) Check: Registered peer apps in 'CrossAppAnalytics' role with 'assets.metadata.read' scope
@id("m2m-peer-app-metadata-sync")
permit (
  principal is MediaVaultApp::ExternalApp,
  action == MediaVaultApp::Action::"ReadMetadata",
  resource is MediaVaultApp::Asset
)
when {
  principal in MediaVaultApp::Role::"CrossAppAnalytics" &&
  principal.allowedScopes.contains("assets.metadata.read")
};

// 3. Workload Principal Check: Internal mTLS-verified transcoders can write renditions
@id("service-principal-transcoder")
permit (
  principal is MediaVaultApp::ServicePrincipal,
  action == MediaVaultApp::Action::"WriteRendition",
  resource is MediaVaultApp::Asset
)
when {
  principal in MediaVaultApp::Role::"MediaPipeline" &&
  principal.mtlsVerified == true
};

// 4. Elevated Temporary Role Grant: Users temporarily granted 'EmergencyReleaseApprover' can EmergencyPublish
@id("jit-temporary-emergency-publish")
permit (
  principal is MediaVaultApp::User,
  action == MediaVaultApp::Action::"EmergencyPublish",
  resource is MediaVaultApp::Asset
)
when {
  principal in MediaVaultApp::Role::"EmergencyReleaseApprover"
};

// 5. Non-User Guardrail: Non-user principals can NEVER PurgeAsset even if placed in an admin role
@id("forbid-non-human-purge")
forbid (
  principal is MediaVaultApp::ServicePrincipal,
  action == MediaVaultApp::Action::"PurgeAsset",
  resource
);
```

---

## 5. Core Runtime, Versioning & AI Authoring Flows

### 5.1 API-Managed Policy Versioning, Onboarding & Instant Rollback Lifecycle

> [!IMPORTANT]
> **Strict Server-Owned Versioning Rule:** Consuming application developers **never** submit, increment, or manage version numbers. All version allocation, immutability guarantees, and active-pointer transitions are owned exclusively by the Authorization Control Plane API.

1. **Developer Policy Submission (`POST /api/v1/apps/{appId}/policy-bundles`)**:
   - Developer submits `schema` (`.cedarschema`), `policies` (`.cedar`), optional `changeNotes`, and optional `assertions`—**with no version field in the request**.
2. **Static Validation & Pre-Flight Assertions**:
   - AST Complexity Guard checks policy count, AST depth, and `namespace <AppNamespace>` isolation.
   - `MonoCloud.Cedar` **Strict Schema Validator** type-checks all entity references, actions, and attribute expressions.
   - Pre-flight `assertions` run in memory; any failure aborts with `422 Unprocessable Entity`.
3. **Monotonic Version Allocation & Activation**:
   - Inside a PostgreSQL transaction, the API locks the `apps` row (`SELECT latest_version, active_version FROM apps WHERE app_id = @appId FOR UPDATE`), computes `newVersion = latest_version + 1`, inserts an **immutable** row into `policy_bundle_versions (app_id, version = newVersion, ...)`, sets `apps.latest_version = newVersion` and `apps.active_version = newVersion`, and appends an audit record to `policy_activation_history`.
4. **Instant Rollback / Any-Version Activation (`POST /api/v1/apps/{appId}/policy-bundles/versions/{version}/activate`)**:
   - Triggered from the **Platform Administrator React UI** (or Admin CLI).
   - Historical rows in `policy_bundle_versions` are **never mutated or deleted**. Rolling back from `v7` to `v4` simply updates `apps.active_version = 4` atomically and records a `Rollback` entry in `policy_activation_history` (`from_version = 7`, `to_version = 4`, `actor`, `reason`).
   - If an app developer later submits a brand-new policy bundle while `v4` is active, the API allocates **`v8` (`latest_version + 1`)**—preserving `v5`, `v6`, and `v7` intact so administrators can roll back *or* roll forward to any historical version at any point.
5. **Cluster-Wide Hot-Swap (< 50 ms)**:
   - Both publish and rollback broadcast `ActivePolicyVersionChanged { AppId, ActiveVersion }` over **Redis Pub/Sub**. Every .NET pod compiles (or pulls from L1 version cache) `(AppId, ActiveVersion)` and atomically swaps its active `CompiledTenantPolicyBundle` reference.

### 5.2 Endpoint 1: `POST /api/v1/apps/{appId}/authorize/can`

```mermaid
sequenceDiagram
    autonumber
    participant App as Tenant App / Asset Service
    participant API as .NET Authz API (/can)
    participant Bundle as L1 PolicyBundle Cache
    participant PIP as PIP Entity Hydrator (L1/Redis/PG)
    participant Cedar as MonoCloud.Cedar (Rust FFI)
    participant Audit as Async Audit Channel

    App->>API: POST /can { principal, action, resource, context?, transientEntities? }
    API->>Bundle: GetCompiledBundle(appId) [~0.01ms]
    Bundle-->>API: PolicySet + Schema + ActionMetadata
    API->>PIP: HydrateSliceAsync(appId, principal, resource, transientEntities)
    Note over PIP: Parallel lookup of Principal (roles + attrs)<br/>and Resource (ancestor chain + synced attrs)<br/>from HybridCache (L1 Memory -> L2 Redis -> PG)
    PIP-->>API: Cedar EntitySlice [~0.3 - 1.5ms]
    API->>Cedar: IsAuthorized(request, policySet, entitySlice)
    Cedar-->>API: Decision (Allow/Deny) + DeterminingPolicyIds + Errors [~0.15ms]
    API--)Audit: TryWrite(AuditEvent) [Non-blocking]
    API-->>App: 200 OK { allowed: true, policyVersion: 14, determiningPolicies: ["abac-critical-control"] }
```

### 5.3 Endpoint 2: `POST /api/v1/apps/{appId}/authorize/permissions`
**"Check what permissions a user has given a resource"**

A major advantage of requiring a `.cedarschema` per application is **deterministic action discovery**:
1. **Compile-Time Indexing**: Whenever an application's `.cedarschema` is compiled into a `CompiledTenantPolicyBundle`, the .NET service parses the JSON representation of the Cedar Schema (`Schema.ToJson()`) and builds an O(1) lookup dictionary:
   $$\text{ActionIndex}: (\text{PrincipalType}, \text{ResourceType}) \longrightarrow \text{ReadOnlyList}\langle\text{ActionUid}\rangle$$
   For example, `(GridTelemetryApp::Operator, GridTelemetryApp::SubstationAsset)` maps directly to `["ReadTelemetry", "InspectSpecs", "Calibrate", "DispatchCommand", "Decommission"]`.
2. **Single-Fetch Hydration**: When `POST /permissions` arrives for `(Operator::"u_42", SubstationAsset::"sub_east_09")`, the PIP Hydrator fetches the `EntitySlice` **once** (1 cache lookup, not N lookups).
3. **Microsecond Batch Evaluation**: The engine iterates over the candidate actions (or optional caller-supplied subset `filterActions`) against the pre-built `EntitySlice` in memory. Evaluating 20 actions in Rust FFI takes **~0.4 – 0.9 ms** total.
4. **Rich Response**: Returns `permissions: ["ReadTelemetry", "InspectSpecs"]` along with optional `diagnostics` explaining why denied actions failed (e.g., `"Calibrate": Denied by explicit forbid policy "safety-lockout-forbid"` — super useful for disabling buttons with tooltips in UIs!).

```mermaid
sequenceDiagram
    autonumber
    participant App as Tenant App / UI BFF
    participant API as .NET Authz API (/permissions)
    participant Bundle as L1 PolicyBundle & ActionIndex
    participant PIP as PIP Entity Hydrator
    participant Cedar as MonoCloud.Cedar (Rust FFI)

    App->>API: POST /permissions { principal: "Operator::u_42", resource: "SubstationAsset::sub_09", context }
    API->>Bundle: LookupCandidateActions(appId, "Operator", "SubstationAsset")
    Bundle-->>API: ["ReadTelemetry", "InspectSpecs", "Calibrate", "DispatchCommand", "Decommission"]
    API->>PIP: HydrateSliceAsync(appId, principal, resource) [Executed ONCE]
    PIP-->>API: Shared Cedar EntitySlice
    loop In-Memory Evaluation (~0.05ms per action)
        API->>Cedar: IsAuthorized(principal, action_i, resource, context, entitySlice)
        Cedar-->>API: Allow / Deny + Reason
    end
    API-->>App: 200 OK { permissions: ["ReadTelemetry", "InspectSpecs"], deniedWithReasons: {...} }
```

### 5.4 Endpoint 3: `POST /api/v1/apps/{appId}/authorize/explain`
**"Developer Policy Decision Trace & What-If Testing"**

While `/can` is optimized for minimum payload and sub-millisecond production enforcement, application developers authoring or debugging DSL policies need to know **why** a `(principal, action, resource)` check resulted in `Allow` or `Deny`.

Standard Cedar evaluation (`IsAuthorized`) has two blind spots if exposed raw to developers:
1. **Hidden Permits Under Explicit Forbid**: When `Decision == Deny` because a `forbid` rule matched, standard `Diagnostics.Reason` returns *only* the `forbid` policy ID—hiding whether the developer's `permit` policy also matched or was broken too.
2. **Silent Implicit Deny**: When zero `permit` policies match, `Diagnostics.Reason` is empty (`[]`), leaving the developer guessing whether the failure was caused by missing user roles, stale synced asset attributes, or a `when` predicate mismatch.

Our `/explain` endpoint solves both problems via a **Three-Stage Diagnostic Pipeline**:
1. **Hydrated Entity Provenance Snapshot**: Captures and returns the exact merged `Principal` (roles/parents + attributes), `Resource` (ancestor chain + attributes), and `Context` fed into the engine, tagging where each entity came from (`PIPStore`, `AssetProjection`, `TransientRequestOverride`, or `NotFoundDefaultEmpty`).
2. **Per-Policy Isolated Evaluation**: At bundle compile time, `CompiledTenantPolicyBundle` indexes each individual `Policy` (`Id`, `Effect: Permit | Forbid`, raw `SourceSnippet`, and an isolated single-policy `PolicySet`). During `/explain`, after evaluating the aggregate bundle, the engine evaluates each policy against the identical hydrated `EntitySlice` (~0.03 ms per policy) to classify every rule into an explicit outcome:
   - `MatchedAndPermitted` — `permit` policy satisfied and contributed to `Allow`.
   - `MatchedPermitOverriddenByForbid` — `permit` policy *was* satisfied, but an active `forbid` rule overrode it!
   - `MatchedForbidAndDenied` — `forbid` guardrail matched and forced `Deny`.
   - `Unmatched` — Policy scope (`principal`/`action`/`resource`) or `when`/`unless` condition evaluated to `false`.
   - `EvaluationError` — Runtime evaluation error with exact Cedar diagnostic details.
3. **Zero-State Ephemeral Dry-Run (`draftPolicies` / `targetPolicyVersion`)**: Developers can optionally pass `draftPolicies` (unsaved `.cedar` edits) or `targetPolicyVersion` in the `/explain` request to test candidate DSL changes against real (or mocked) users and resources in `rbac_v3` **without** publishing a new policy version.

```mermaid
sequenceDiagram
    autonumber
    participant Dev as App Developer / CLI / Playground
    participant API as .NET Authz API (/explain)
    participant Bundle as L1 PolicyBundle (or Ephemeral Draft)
    participant PIP as PIP Entity Hydrator
    participant Cedar as MonoCloud.Cedar (Rust FFI)

    Dev->>API: POST /explain { principal, action, resource, context?, draftPolicies? }
    alt draftPolicies supplied (Dry-Run Mode)
        API->>Bundle: Validate & Compile Ephemeral PolicySet against App Schema
    else Live / Historical Version
        API->>Bundle: GetCompiledBundle(appId, targetVersion?)
    end
    API->>PIP: HydrateWithProvenanceAsync(appId, principal, resource, overrides)
    PIP-->>API: EntitySlice + ProvenanceSnapshot (Roles, Ancestors, Attrs)
    API->>Cedar: IsAuthorized(request, fullPolicySet, entitySlice)
    Cedar-->>API: Final Decision (Allow/Deny) + Top-Level Diagnostics
    loop For each Policy p_i in PolicyBundle
        API->>Cedar: IsAuthorized(request, singlePolicySet[p_i], entitySlice)
        Cedar-->>API: Individual Match / Non-Match / Error
    end
    API-->>Dev: 200 OK { decision, resolutionReason, determiningPolicies, policyTraces[], hydratedSnapshot }
```

### 5.5 Endpoint 4: `POST /api/v1/apps/{appId}/policies/generate`
**"Plain-English to Validated Cedar Policy Generator (Strictly Non-Mutating)"**

Onboarding teams onto a new policy DSL often creates friction when developers know their business rules in plain English (*"Regional managers in EMEA can approve and publish marketing assets in folders owned by their department, except archived or embargoed assets"*) but aren't yet fluent in Cedar syntax.

To accelerate adoption safely, the service exposes `POST /api/v1/apps/{appId}/policies/generate`:
- **Strictly Stateless & Non-Mutating**: It **never** writes to `policy_bundle_versions`, **never** increments `latest_version`, and **never** changes `active_version`. It returns the generated Cedar policy document (and matching/extended `.cedarschema` if new entities, roles, or actions were described) purely as an HTTP response for developer review, editing, or dry-run testing in `/explain`.
- **Schema-Grounded Context**: Automatically loads the application's registered `Namespace` (e.g., `BrandDamApp`) and current active `.cedarschema` (if one exists) so generated policies use the app's exact entity types, attributes, and action names unless `allowSchemaExtensions: true` is requested.
- **Compiler-in-the-Loop Self-Healing Validation (`MaxRepairAttempts = 3`)**: Raw LLM outputs can occasionally hallucinate operators (e.g., writing `in` instead of `.contains()` on a `Set<String>`). Before returning anything to the caller, the .NET service compiles and type-checks the candidate output through `MonoCloud.Cedar`'s `Schema.Parse`, `PolicySet.Parse`, and `Validator.Validate(ValidationMode.Strict)`. If any compiler error is raised, the exact line/column diagnostic is fed back to `IChatClient` to self-repair in-memory—guaranteeing that every `200 OK` response is **syntactically and semantically valid Cedar**.

```mermaid
sequenceDiagram
    autonumber
    participant Dev as App Developer / Admin UI Studio
    participant API as .NET Authz API (/policies/generate)
    participant Cache as L1 PolicyBundle Cache (Read-Only)
    participant LLM as Enterprise LLM (IChatClient)
    participant Cedar as MonoCloud.Cedar Validator

    Dev->>API: POST /policies/generate { prompt: "Plain English org, roles, users, resources, actions..." }
    API->>Cache: Read App Namespace & Active .cedarschema (if any)
    Cache-->>API: Namespace + Existing Schema Context
    loop Compiler-in-the-Loop (Up to 3 attempts)
        API->>LLM: System Prompt (Cedar v4 Grammar + App Namespace/Schema + Prior Compiler Errors)
        LLM-->>API: Structured Candidate { schema, policies, summary, sampleAssertions }
        API->>Cedar: Schema.Parse + PolicySet.Parse + Validator.Validate(Strict)
        Cedar-->>API: Pass (0 Errors) OR Compiler Diagnostics
    end
    Note over API: Zero DB writes, zero version changes, zero cache mutations
    API-->>Dev: 200 OK { policies (.cedar), schema (.cedarschema), compilerVerified: true, sampleAssertions }
```

### 5.6 Non-User Principals & Cross-Application (App-to-App) Authorization Flow
In a multi-application PaaS over shared External Applications & PaaS Services, two classes of machine principals execute actions without an interactive human user:
1. **Intra-App Service Principals (`ServicePrincipal`)**: Background daemons, media transcoders, or scheduled jobs belonging to `App A` accessing `App A`'s assets.
2. **Cross-App Peer Callers (`ExternalApp`)**: `App B` (`app_analytics_02`) calling `App A` (`app_media_vault`)—or calling the underlying External Application / PaaS Service for `App A`'s resources—using an OAuth2 `client_credentials` token (`azp`/`client_id = app_analytics_02`) or mTLS SPIFFE ID.

```mermaid
sequenceDiagram
    autonumber
    participant AppB as Calling App B (app_analytics_02)
    participant ExtSvc as External Application / PaaS Service / App A API
    participant Authz as .NET Authz Service (/can)
    participant PIP as PIP Hydrator (M2M Registry + Role Grants)
    participant Cedar as MonoCloud.Cedar

    AppB->>ExtSvc: GET /assets/ast_99/metadata (Bearer M2M JWT: client_id="app_analytics_02")
    ExtSvc->>Authz: POST /apps/app_media_vault/authorize/can<br/>{ principal: { type: "ExternalApp", id: "app_analytics_02" }, action: "ReadMetadata", resource: { type: "Asset", id: "ast_99" } }
    Authz->>PIP: Verify M2M Client Registration & Hydrate Roles for ExternalApp::"app_analytics_02"
    PIP-->>Authz: Entity ExternalApp::"app_analytics_02" in [Role::"CrossAppAnalytics"] + scopes
    Authz->>Cedar: IsAuthorized(ExternalApp::"app_analytics_02", ReadMetadata, Asset::"ast_99")
    Cedar-->>Authz: Allow (determiningPolicy: "m2m-peer-app-metadata-sync")
    Authz-->>ExtSvc: 200 OK { allowed: true }
    ExtSvc-->>AppB: 200 OK { assetMetadata }
```

### 5.7 Short-Lived Temporary (Just-in-Time) User Roles with Zero-Drift Expiration
When an Application Admin grants a user a temporary role (e.g., granting `User::"alice"` the role `EmergencyReleaseApprover` for `45 minutes` to finish an urgent release), **relying solely on a periodic cron job to delete expired rows is unsafe** because cron intervals (every 1–5 minutes) and L1/L2 caches create an over-privileged stale window after time expires.

Our architecture eliminates expiration drift completely via a **Three-Layer Defense-in-Depth Lifecycle**:

1. **Layer 1 — Dedicated Time-Bound Role Grant Store (`principal_role_grants`)**:
   - Stores both `Permanent` and `Temporary` role assignments with `valid_from_utc` and mandatory `expires_at_utc` (`TIMESTAMPTZ`), `ticket_reference`, and `granted_by`.
   - Upon creation (`POST .../temporary-roles`), the API immediately evicts the user's `HybridCache` key across all .NET pods via Redis Pub/Sub so the user gains the temporary role within milliseconds.
2. **Layer 2 — Deterministic Sub-Millisecond Evaluation-Time Filtering (Zero Stale Window)**:
   - Cached principal records store each `RoleGrant` *alongside its `ExpiresAtUtc` timestamp*, and the cache entry's own TTL is capped at `min(DefaultCacheTtl, earliestGrantExpiry - utcNow)`.
   - **On every `/can`, `/permissions`, and `/explain` call**, `TimeAwareEntitySliceHydrator` filters role parents in C# memory against `TimeProvider.GetUtcNow()`:
     $$\text{EffectiveRoles}(u, t_{\text{now}}) = \{ r \in \text{Grants}(u) \mid r.\text{RevokedAt} = \varnothing \;\land\; r.\text{ValidFrom} \le t_{\text{now}} \;\land\; (r.\text{ExpiresAt} = \varnothing \lor r.\text{ExpiresAt} > t_{\text{now}}) \}$$
   - The **exact millisecond** `t_now >= r.ExpiresAt` passes, the temporary role is excluded from the Cedar `EntitySlice`—even if the background database reaper hasn't run yet!
   - Better yet, `/explain` inspects recently expired grants and surfaces `"recentlyExpiredRoles": [{ "role": "EmergencyReleaseApprover", "expiredAtUtc": "..." }]` so developers/admins immediately see *why* a user's temporary elevation stopped working.
3. **Layer 3 — Background Reaper & Compliance Audit Worker (`TemporaryRoleExpiryWorker`)**:
   - A lightweight .NET `PeriodicTimer` `BackgroundService` sweeps rows where `status = 'Active' AND expires_at_utc <= now()` every 30 seconds, transitions `status = 'Expired'`, writes an immutable `TemporaryRoleExpired` compliance audit event, and evicts cold Redis keys.

```mermaid
sequenceDiagram
    autonumber
    participant AppAdmin as Application Admin
    participant API as .NET Authz API
    participant PG as PostgreSQL (principal_role_grants)
    participant Cache as HybridCache + Redis
    participant User as User Principal (alice)
    participant Reaper as TemporaryRoleExpiryWorker

    AppAdmin->>API: POST /apps/{appId}/principals/User/alice/temporary-roles<br/>{ roleId: "EmergencyReleaseApprover", durationMinutes: 30, reason: "INC-4821" }
    API->>PG: INSERT grant (expires_at_utc = T0 + 30m, status = 'Active')
    API->>Cache: Evict slice:{appId}:User:alice
    API-->>AppAdmin: 201 Created { grantId, expiresAtUtc: T0 + 30m }

    Note over User,API: At T0 + 12m (Within Window)
    User->>API: POST /can { principal: User::alice, action: "EmergencyPublish", resource: Asset::a1 }
    API->>Cache: Load Grants -> Filter(ExpiresAtUtc > UtcNow) includes EmergencyReleaseApprover
    API-->>User: 200 OK { allowed: true }

    Note over User,API: At T0 + 30m + 1ms (Time Passed — Before Reaper Runs!)
    User->>API: POST /can { principal: User::alice, action: "EmergencyPublish", resource: Asset::a1 }
    API->>Cache: Load Grants -> Filter(ExpiresAtUtc > UtcNow) EXCLUDES expired grant immediately!
    API-->>User: 200 OK { allowed: false }

    Note over Reaper,PG: At T0 + 30m + 20s (Async Cleanup & Audit)
    Reaper->>PG: UPDATE principal_role_grants SET status = 'Expired' WHERE expires_at_utc <= now()
    Reaper->>PG: INSERT audit record (TemporaryRoleExpired)
```

### 5.8 Bonus Pattern: Filtering Lists in the External Application / PaaS Service
While `/can` and `/permissions` operate on a known resource, External Application UIs occasionally ask *"List page 1 of assets Alice can `View`"*. Without migrating everything to SpiceDB, our architecture supports two pragmatic patterns:
1. **Container/Scope Pre-Filtering + Batch `/can` Post-Filter (Recommended for 90% of apps)**: Query assets in PostgreSQL/Elasticsearch filtered by tenant/folder/owner attributes, then call `POST /authorize/can-batch` (evaluating 50 candidate assets in `< 3 ms` in-memory) to trim any fine-grained denials.
2. **Cedar Partial Evaluation Residual Endpoint (`POST /authorize/query-plan`)**: Evaluates `IsAuthorizedPartial` with `resource = unknown`, returning a simplified JSON predicate AST (e.g., `resource.region IN ["us-east"] AND resource.classificationLevel <= 3`) that the External Application / PaaS Service compiles into an EF Core `Expression<Func<Asset, bool>>` or Elasticsearch filter!

---

## 6. .NET Reference Architecture & Implementation Blueprint

### 6.1 Recommended .NET Technology Stack

| Layer | Technology / NuGet Package | Justification |
| :--- | :--- | :--- |
| **Runtime & Web Framework** | **.NET 9 / .NET 10**, ASP.NET Core Minimal APIs + `Grpc.AspNetCore` | Minimal APIs + Source-Generated JSON (`JsonSerializerContext`) minimize allocations on the sub-millisecond `/can` hot path; gRPC serves internal External Application / PaaS Service calls. |
| **Cedar Engine** | **`MonoCloud.Cedar` (NuGet)** on `glibc` container images (`aspnet:9.0-noble-chiseled`) | Direct in-process C# bindings shipping multi-RID (`linux-x64`, `linux-arm64`, `win-x64`, `osx-arm64`) native Rust Cedar FFI binaries—zero custom Rust build or sidecar overhead. |
| **AI / NL-to-Cedar** | `Microsoft.Extensions.AI` (`IChatClient` over Azure OpenAI / Gemini / Anthropic) | Vendor-agnostic structured output generation paired with `MonoCloud.Cedar` compiler-in-the-loop verification. |
| **Admin & Playground UIs** | **React 19, TypeScript, Vite**, `@tanstack/react-query`, `@monaco-editor/react`, `@xyflow/react` (React Flow), Tailwind + `shadcn/ui` | Dual SPAs: Admin Portal for version governance/rollback + Developer Policy Playground for interactive Cedar Decision Tree visualization. |
| **Caching (L1 + L2)** | `Microsoft.Extensions.Caching.Hybrid` + `StackExchange.Redis` | Built-in stampede protection, L1 in-memory zero-network reads, L2 Redis coherence across replicas, plus Redis Pub/Sub for instant policy/entity cache eviction. |
| **Database Access** | `Npgsql` + **EF Core 9** (Control Plane) + **Dapper** (PIP Hot Path) | EF Core manages migrations, audit logs, and policy versioning; Dapper executes single-roundtrip JSONB entity slice queries when cache misses occur. |
| **Messaging** | `MassTransit` or `Confluent.Kafka` | Consumes `AssetUpdated` / `AssetMoved` / `AssetDeleted` events from the External Application / PaaS Service. |
| **Observability & Resilience** | OpenTelemetry (`ActivitySource`, `Meter`), `AspNetCore.RateLimiting` | Per-`AppId` latency histograms, evaluation decision counters, and per-tenant token-bucket rate limiting. |

### 6.2 Solution Structure (Clean / Hexagonal Architecture + Dual React UIs)

```text
rbac_v3/
├── src/
│   ├── Platform.Authz.Contracts/        # Shared DTOs, DecisionTree contracts, OpenAPI JSON SourceGen, gRPC .proto
│   ├── Platform.Authz.Domain/           # Core value objects (AppId, EntityRef, PolicyBundle, DecisionTreeNode)
│   │                                    # & engine-agnostic interfaces (IAuthorizationEngine, IPolicyGenerator)
│   ├── Platform.Authz.Application/      # Use cases: PublishPolicyBundle, ActivatePolicyVersion (Rollback),
│   │                                    # EvaluatePlaygroundSandbox, GenerateCedarFromPrompt, CheckCan, Explain
│   ├── Platform.Authz.Engines.Cedar/    # MonoCloud.Cedar adapter, JSON AST Decision Tree Tracer,
│   │                                    # Compiler-in-the-Loop Validator, L1 CompiledTenantPolicyCache
│   ├── Platform.Authz.Engines.SpiceDb/  # (Optional future adapter) Authzed.Net gRPC CheckPermission / CheckBulk
│   ├── Platform.Authz.Infrastructure/   # PostgreSQL (EF Core + Dapper + RLS), HybridCache, Redis Pub/Sub,
│   │                                    # M.E.AI IChatClient adapter, Asset Event Consumers, Audit Sink
│   ├── Platform.Authz.Api/              # ASP.NET Core Host (configurable role: DataPlane | ControlPlane | All)
│   └── Platform.Authz.Worker/           # Clustered Background Host (Kafka Consumer, Role Reaper, Audit Sink)
├── ui/
│   ├── packages/cedar-monaco-lang/      # Shared Monarch Cedar tokenizer, theme & AST types
│   ├── platform-admin-portal/           # UI 1 (React SPA): App Registry, Version History Diff & Instant Rollback
│   └── policy-playground/               # UI 2 (React SPA): Developer Sandbox + Interactive Visual Decision Tree
└── deploy/
    ├── helm/rbac-v3/                    # Umbrella Helm Chart (Core .NET/UI pods + optional PG/Redis/Kafka toggles
    │   ├── Chart.yaml                   # Conditional subchart dependencies (`condition: kafka.enabled`, etc.)
    │   ├── values.yaml                  # Supports in-chart infra OR external BYO endpoints & existingSecrets
    │   └── templates/                   # Deployments, Services, HPA, PDB & `_helpers.tpl` connection resolvers
    └── docker-compose/                  # Multi-replica HA docker-compose.cluster.yml + Envoy LB config
```

---

### 6.3 REST API Specification

#### A. Publish New Application Policy Bundle (API-Managed Versioning)
`POST /api/v1/apps/{appId}/policy-bundles`

Notice that **no `version` field exists in the request payload**—the API atomically assigns the next monotonic version (`latest_version + 1`) and activates it upon validation:

```json
{
  "changeNotes": "Add clearance-based telemetry read policy for substation operators",
  "schema": "namespace GridTelemetryApp { entity Operator { clearanceLevel: Long }; entity SubstationAsset { classificationLevel: Long }; action \"ReadTelemetry\" appliesTo { principal: [Operator], resource: [SubstationAsset] }; }",
  "policies": "@id(\"clearance-read\") permit(principal is GridTelemetryApp::Operator, action == GridTelemetryApp::Action::\"ReadTelemetry\", resource is GridTelemetryApp::SubstationAsset) when { principal.clearanceLevel >= resource.classificationLevel };",
  "validationMode": "Strict",
  "assertions": [
    {
      "description": "Level 3 operator can read level 2 substation",
      "principal": { "type": "Operator", "id": "op_1", "attributes": { "clearanceLevel": 3 } },
      "action": "ReadTelemetry",
      "resource": { "type": "SubstationAsset", "id": "sub_1", "attributes": { "classificationLevel": 2 } },
      "expectedAllowed": true
    }
  ]
}
```

**Response (`201 Created`):**
```json
{
  "appId": "app_grid_01",
  "assignedVersion": 7,
  "activeVersion": 7,
  "latestVersion": 7,
  "namespace": "GridTelemetryApp",
  "checksumSha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "registeredEntityTypes": ["GridTelemetryApp::Operator", "GridTelemetryApp::SubstationAsset"],
  "registeredActions": ["GridTelemetryApp::Action::\"ReadTelemetry\""],
  "assertionsPassed": 1,
  "createdAtUtc": "2026-11-28T11:45:00Z"
}
```

#### A2. Version History & Instant Admin Rollback / Activation APIs
Used by the **Platform Administrator React UI** (`RequireAuthorization("PlatformAdmin")`):

* **`GET /api/v1/admin/apps`** — Lists all registered applications with `activeVersion`, `latestVersion`, `totalVersions`, `namespace`, `updatedAtUtc`, and 24h evaluation health metrics.
* **`GET /api/v1/apps/{appId}/policy-bundles/versions`** — Lists all immutable versions (`v1..vN`) with `isActive` (`version == activeVersion`), author, `changeNotes`, `checksumSha256`, and activation history.
* **`GET /api/v1/apps/{appId}/policy-bundles/versions/{version}`** — Returns the full `schema`, `policies` DSL document, and metadata for any historical or active version.
* **`POST /api/v1/apps/{appId}/policy-bundles/versions/{version}/activate`** — Atomically rolls back (or rolls forward) the application's `activeVersion` pointer to `{version}` across all .NET pods:

**Rollback Request:**
```json
{
  "reason": "Rolling back from v7 to v5 due to overly strict subnet CIDR filter blocking field technicians."
}
```

**Rollback Response (`200 OK`):**
```json
{
  "appId": "app_grid_01",
  "previousActiveVersion": 7,
  "activeVersion": 5,
  "latestVersion": 7,
  "activatedBy": "admin@platform.io",
  "reason": "Rolling back from v7 to v5 due to overly strict subnet CIDR filter blocking field technicians.",
  "activatedAtUtc": "2026-11-28T12:10:15Z"
}
```

#### B. Sync Principals, Roles, or Resource Attributes (PIP Management API)
`PUT /api/v1/apps/{appId}/entities`

Supports human users (`User`, `Operator`), non-user service principals (`ServicePrincipal`), peer applications (`ExternalApp`), and resource projections:

```json
{
  "entities": [
    {
      "type": "Operator",
      "id": "u_42",
      "parents": [],
      "attributes": {
        "department": "Transmission",
        "assignedRegions": ["us-east", "us-central"],
        "clearanceLevel": 4,
        "employmentType": "FTE"
      }
    }
  ]
}
```

#### B2. Register Non-User Principal / Cross-App M2M Caller
`POST /api/v1/apps/{appId}/service-principals`

Allows an application to register internal daemons/workloads or authorize another PaaS application (`callerAppId`) for app-to-app calls with assigned roles:

```json
{
  "principalType": "ExternalApp",
  "principalId": "app_analytics_02",
  "oauthClientId": "client_analytics_prod_02",
  "assignedRoles": ["CrossAppAnalytics", "AssetReader"],
  "attributes": {
    "callerAppId": "app_analytics_02",
    "allowedScopes": ["assets.metadata.read"]
  }
}
```

#### B3. Grant & Revoke Short-Lived Temporary Role on a User Principal
`POST /api/v1/apps/{appId}/principals/{principalType}/{principalId}/temporary-roles`

```json
{
  "roleId": "EmergencyReleaseApprover",
  "durationMinutes": 45,
  "reason": "Ticket INC-4821: Complete hotfix asset release for Q4 campaign"
}
```

**Response (`201 Created`):**
```json
{
  "grantId": "grt_01j9z8k4m2",
  "appId": "app_media_vault",
  "principal": "MediaVaultApp::User::\"alice\"",
  "role": "MediaVaultApp::Role::\"EmergencyReleaseApprover\"",
  "grantType": "Temporary",
  "validFromUtc": "2026-11-28T12:15:00Z",
  "expiresAtUtc": "2026-11-28T13:00:00Z",
  "grantedBy": "app-admin@mediavault.io",
  "reason": "Ticket INC-4821: Complete hotfix asset release for Q4 campaign"
}
```

*(Early manual revocation is also supported via `DELETE /api/v1/apps/{appId}/principals/{principalType}/{principalId}/temporary-roles/{grantId}`.)*

#### C. Single Action Validation (`/can`)
`POST /api/v1/apps/{appId}/authorize/can`

```json
{
  "principal": {
    "type": "Operator",
    "id": "u_42"
  },
  "action": "Calibrate",
  "resource": {
    "type": "SubstationAsset",
    "id": "sub_east_09",
    "attributes": {
      "safetyLockout": false
    }
  },
  "context": {
    "sourceIp": "10.24.12.88",
    "mfaVerified": true,
    "onCallShiftActive": true,
    "requestTimestampEpoch": 1795866370
  }
}
```

**Response (`200 OK`):**
```json
{
  "allowed": true,
  "decision": "Allow",
  "policyVersion": 7,
  "determiningPolicies": ["abac-critical-control"],
  "errors": [],
  "evaluationDurationMs": 0.42
}
```

#### D. Resource Permission Discovery (`/permissions`)
`POST /api/v1/apps/{appId}/authorize/permissions`

```json
{
  "principal": {
    "type": "Operator",
    "id": "u_42"
  },
  "resource": {
    "type": "SubstationAsset",
    "id": "sub_east_09",
    "attributes": {
      "safetyLockout": true
    }
  },
  "context": {
    "sourceIp": "10.24.12.88",
    "mfaVerified": true,
    "onCallShiftActive": true,
    "requestTimestampEpoch": 1795866370
  },
  "includeDeniedDiagnostics": true
}
```

**Response (`200 OK`):**
```json
{
  "principal": "GridTelemetryApp::Operator::\"u_42\"",
  "resource": "GridTelemetryApp::SubstationAsset::\"sub_east_09\"",
  "policyVersion": 7,
  "permissions": [
    "ReadTelemetry",
    "InspectSpecs"
  ],
  "denied": {
    "Calibrate": {
      "reason": "ExplicitForbid",
      "determiningPolicies": ["safety-lockout-forbid"]
    },
    "DispatchCommand": {
      "reason": "ExplicitForbid",
      "determiningPolicies": ["safety-lockout-forbid"]
    },
    "Decommission": {
      "reason": "ExplicitForbid",
      "determiningPolicies": ["safety-lockout-forbid"]
    }
  },
  "evaluationDurationMs": 0.88
}
```

#### E. Policy Decision Explain & Developer Trace (`/explain`)
`POST /api/v1/apps/{appId}/authorize/explain`

Supports testing against the active policy bundle, a specific historical `targetPolicyVersion`, or an unsaved `draftPolicies` string for instant developer iteration:

```json
{
  "principal": {
    "type": "Operator",
    "id": "u_42"
  },
  "action": "Calibrate",
  "resource": {
    "type": "SubstationAsset",
    "id": "sub_east_09",
    "attributes": {
      "safetyLockout": true
    }
  },
  "context": {
    "sourceIp": "10.24.12.88",
    "mfaVerified": true,
    "onCallShiftActive": true,
    "requestTimestampEpoch": 1795866370
  },
  "includeUnmatchedPolicies": true,
  "draftPolicies": null
}
```

**Response (`200 OK`):**
```json
{
  "allowed": false,
  "decision": "Deny",
  "resolutionOutcome": "DeniedByExplicitForbid",
  "summary": "Access DENIED: 1 permit policy ('abac-critical-control') matched, but was overridden by 1 explicit forbid policy ('safety-lockout-forbid').",
  "policyVersion": 7,
  "isDraftSimulation": false,
  "determiningPolicies": [
    "safety-lockout-forbid"
  ],
  "policyTraces": [
    {
      "policyId": "safety-lockout-forbid",
      "effect": "Forbid",
      "matched": true,
      "traceOutcome": "MatchedForbidAndDenied",
      "sourceSnippet": "@id(\"safety-lockout-forbid\") forbid(principal, action in [GridTelemetryApp::Action::\"Calibrate\", ...], resource is GridTelemetryApp::SubstationAsset) when { resource.safetyLockout == true };",
      "errors": []
    },
    {
      "policyId": "abac-critical-control",
      "effect": "Permit",
      "matched": true,
      "traceOutcome": "MatchedPermitOverriddenByForbid",
      "sourceSnippet": "@id(\"abac-critical-control\") permit(principal is GridTelemetryApp::Operator, action in [GridTelemetryApp::Action::\"Calibrate\", ...], resource is GridTelemetryApp::SubstationAsset) when { principal.employmentType == \"FTE\" && ... };",
      "errors": []
    },
    {
      "policyId": "abac-regional-telemetry-read",
      "effect": "Permit",
      "matched": false,
      "traceOutcome": "Unmatched",
      "sourceSnippet": "@id(\"abac-regional-telemetry-read\") permit(principal is GridTelemetryApp::Operator, action in [GridTelemetryApp::Action::\"ReadTelemetry\", ...], resource is GridTelemetryApp::SubstationAsset) when { ... };",
      "errors": []
    }
  ],
  "hydratedSnapshot": {
    "principal": {
      "uid": "GridTelemetryApp::Operator::\"u_42\"",
      "source": "PIPStore",
      "parents": [],
      "attributes": {
        "department": "Transmission",
        "assignedRegions": ["us-east", "us-central"],
        "clearanceLevel": 4,
        "employmentType": "FTE"
      }
    },
    "resource": {
      "uid": "GridTelemetryApp::SubstationAsset::\"sub_east_09\"",
      "source": "Merged(AssetProjection + TransientRequestOverride)",
      "ancestors": [],
      "attributes": {
        "region": "us-east",
        "ownerDepartment": "Transmission",
        "classificationLevel": 3,
        "criticality": "Critical",
        "safetyLockout": true,
        "embargoUntilEpoch": 0
      }
    },
    "context": {
      "sourceIp": "10.24.12.88",
      "mfaVerified": true,
      "onCallShiftActive": true,
      "requestTimestampEpoch": 1795866370
    }
  },
  "evaluationDurationMs": 1.14
}
```

#### F. Plain-English to Cedar Policy Generation (`POST .../policies/generate` — Non-Mutating)
`POST /api/v1/apps/{appId}/policies/generate`

Converts a plain-English description of organizations, roles, users, resources, and actions into a compiler-verified Cedar policy document scoped to the app's namespace, **without saving or applying it**:

```json
{
  "description": "Our application 'FleetMediaApp' has Organizations and Departments. Users belong to Roles ('Viewer', 'Editor', 'ComplianceOfficer') and have a 'departmentId' string attribute. Assets live inside Folders and have 'departmentId', 'status' ('Draft', 'Approved', 'Published'), and 'legalHold' (boolean). Viewers can View and Download Published assets in their own department. Editors can View, Upload, and Edit assets in Draft or Approved status within their department. ComplianceOfficers can View and Audit any asset across the organization, and can ToggleLegalHold. Nobody—not even Editors or ComplianceOfficers—can Delete or Edit an asset when legalHold is true.",
  "useExistingSchema": false,
  "allowSchemaExtensions": true
}
```

**Response (`200 OK` — Document Returned Only, Not Persisted or Activated):**
```json
{
  "appId": "app_fleet_media",
  "namespace": "FleetMediaApp",
  "persisted": false,
  "compilerValidated": true,
  "repairIterationsUsed": 1,
  "generatedSchema": "namespace FleetMediaApp {\n  entity Organization;\n  entity Department in [Organization];\n  entity Role;\n  entity User in [Role, Department, Organization] {\n    departmentId: String\n  };\n  entity Folder in [Folder, Department, Organization];\n  entity Asset in [Folder] {\n    departmentId: String,\n    status: String,\n    legalHold: Bool\n  };\n  action \"View\", \"Download\", \"Upload\", \"Edit\", \"Delete\", \"Audit\", \"ToggleLegalHold\" appliesTo {\n    principal: [User],\n    resource: [Asset]\n  };\n}",
  "generatedPolicies": "// 1. Viewers can View & Download Published assets in their department\n@id(\"viewer-published-dept-read\")\npermit (\n  principal in FleetMediaApp::Role::\"Viewer\",\n  action in [FleetMediaApp::Action::\"View\", FleetMediaApp::Action::\"Download\"],\n  resource is FleetMediaApp::Asset\n)\nwhen {\n  principal.departmentId == resource.departmentId &&\n  resource.status == \"Published\"\n};\n\n// 2. Editors can View, Upload & Edit Draft or Approved assets in their department\n@id(\"editor-dept-working-assets\")\npermit (\n  principal in FleetMediaApp::Role::\"Editor\",\n  action in [\n    FleetMediaApp::Action::\"View\",\n    FleetMediaApp::Action::\"Upload\",\n    FleetMediaApp::Action::\"Edit\"\n  ],\n  resource is FleetMediaApp::Asset\n)\nwhen {\n  principal.departmentId == resource.departmentId &&\n  [\"Draft\", \"Approved\"].contains(resource.status)\n};\n\n// 3. ComplianceOfficers can View, Audit & ToggleLegalHold org-wide\n@id(\"compliance-officer-oversight\")\npermit (\n  principal in FleetMediaApp::Role::\"ComplianceOfficer\",\n  action in [\n    FleetMediaApp::Action::\"View\",\n    FleetMediaApp::Action::\"Audit\",\n    FleetMediaApp::Action::\"ToggleLegalHold\"\n  ],\n  resource is FleetMediaApp::Asset\n);\n\n// 4. Hard Legal Hold Guardrail: Forbid Edit or Delete when legalHold is active\n@id(\"legal-hold-immutable-guardrail\")\nforbid (\n  principal,\n  action in [FleetMediaApp::Action::\"Edit\", FleetMediaApp::Action::\"Delete\"],\n  resource is FleetMediaApp::Asset\n)\nwhen {\n  resource.legalHold == true\n};",
  "explanation": [
    "Mapped Roles ('Viewer', 'Editor', 'ComplianceOfficer') as parent entities on User combined with ABAC 'departmentId' matching.",
    "Modeled Folder containment via 'entity Asset in [Folder]' so folder-scoped rules can be added seamlessly.",
    "Enforced 'legalHold' immutability using an explicit 'forbid' rule, which overrides all 'permit' policies in Cedar."
  ],
  "suggestedTestAssertions": [
    {
      "description": "Editor cannot Edit a Draft asset in their own department if legalHold is true",
      "principal": { "type": "User", "id": "u_alice", "parents": [{ "type": "Role", "id": "Editor" }], "attributes": { "departmentId": "dept_eng" } },
      "action": "Edit",
      "resource": { "type": "Asset", "id": "ast_1", "attributes": { "departmentId": "dept_eng", "status": "Draft", "legalHold": true } },
      "expectedAllowed": false
    }
  ]
}
```

#### G. Stateless Policy Playground & Decision Tree Evaluation (`POST /api/v1/playground/evaluate`)
Powers the **Developer Policy Playground UI (`ui/policy-playground`)**. App developers submit raw `.cedar` policies (and optional `.cedarschema`), a User Principal + Role(s), a Resource + Attributes, and an Action. The endpoint compiles the policy in memory, builds the ephemeral entity graph (linking `User -> Role` parents automatically), evaluates the check, and walks the **Cedar JSON AST (`Policy.ToJson()`)** to return the complete **Hierarchical Decision Tree** showing every gate, policy, scope check, and `when`/`unless` boolean expression node that caused the `Allow` or `Deny`:

```json
{
  "namespace": "FleetMediaApp",
  "schema": null,
  "policies": "@id(\"editor-dept-edit\")\npermit(\n  principal in FleetMediaApp::Role::\"Editor\",\n  action == FleetMediaApp::Action::\"Edit\",\n  resource is FleetMediaApp::Asset\n)\nwhen {\n  principal.departmentId == resource.departmentId &&\n  resource.status == \"Draft\"\n};\n\n@id(\"legal-hold-forbid\")\nforbid(\n  principal,\n  action in [FleetMediaApp::Action::\"Edit\", FleetMediaApp::Action::\"Delete\"],\n  resource is FleetMediaApp::Asset\n)\nwhen {\n  resource.legalHold == true\n};",
  "principal": {
    "type": "User",
    "id": "alice",
    "roles": ["Editor"],
    "attributes": { "departmentId": "dept_eng" }
  },
  "action": "Edit",
  "resource": {
    "type": "Asset",
    "id": "ast_404",
    "parents": [],
    "attributes": {
      "departmentId": "dept_eng",
      "status": "Draft",
      "legalHold": true
    }
  },
  "context": {}
}
```

**Response (`200 OK` — Hierarchical Decision Tree Payload):**
```json
{
  "allowed": false,
  "decision": "Deny",
  "resolutionOutcome": "DeniedByExplicitForbid",
  "evaluationDurationMs": 0.64,
  "decisionTree": {
    "nodeId": "root",
    "nodeType": "RootDecision",
    "label": "Final Decision: DENY",
    "operator": "PERMIT_AND_NOT_FORBID",
    "evaluatedResult": false,
    "isOnCausalPath": true,
    "detail": "Blocked because Forbid Gate matched '@id(legal-hold-forbid)' (even though Permit Gate matched '@id(editor-dept-edit)').",
    "children": [
      {
        "nodeId": "gate-forbid",
        "nodeType": "ForbidGate",
        "label": "Forbid Guardrails Gate (ANY Forbid Blocks)",
        "operator": "OR",
        "evaluatedResult": true,
        "isOnCausalPath": true,
        "children": [
          {
            "nodeId": "policy:legal-hold-forbid",
            "nodeType": "Policy",
            "policyId": "legal-hold-forbid",
            "effect": "Forbid",
            "label": "@id(\"legal-hold-forbid\") [FORBID]",
            "operator": "AND",
            "evaluatedResult": true,
            "isOnCausalPath": true,
            "children": [
              {
                "nodeId": "legal-hold-forbid:principal",
                "nodeType": "PrincipalScope",
                "label": "principal (any)",
                "evaluatedResult": true,
                "isOnCausalPath": true,
                "resolvedValues": { "principal": "FleetMediaApp::User::\"alice\"" }
              },
              {
                "nodeId": "legal-hold-forbid:action",
                "nodeType": "ActionScope",
                "label": "action in [Edit, Delete]",
                "evaluatedResult": true,
                "isOnCausalPath": true,
                "resolvedValues": { "action": "FleetMediaApp::Action::\"Edit\"" }
              },
              {
                "nodeId": "legal-hold-forbid:resource",
                "nodeType": "ResourceScope",
                "label": "resource is FleetMediaApp::Asset",
                "evaluatedResult": true,
                "isOnCausalPath": true,
                "resolvedValues": { "resourceType": "FleetMediaApp::Asset" }
              },
              {
                "nodeId": "legal-hold-forbid:when:0",
                "nodeType": "WhenCondition",
                "label": "resource.legalHold == true",
                "operator": "==",
                "evaluatedResult": true,
                "isOnCausalPath": true,
                "resolvedValues": { "left (resource.legalHold)": true, "right": true }
              }
            ]
          }
        ]
      },
      {
        "nodeId": "gate-permit",
        "nodeType": "PermitGate",
        "label": "Permit Grants Gate (Requires >= 1 Permit)",
        "operator": "OR",
        "evaluatedResult": true,
        "isOnCausalPath": false,
        "detail": "Matched '@id(editor-dept-edit)', but overridden by Forbid Gate.",
        "children": [
          {
            "nodeId": "policy:editor-dept-edit",
            "nodeType": "Policy",
            "policyId": "editor-dept-edit",
            "effect": "Permit",
            "label": "@id(\"editor-dept-edit\") [PERMIT - Overridden]",
            "operator": "AND",
            "evaluatedResult": true,
            "isOnCausalPath": false,
            "children": [
              {
                "nodeId": "editor-dept-edit:principal",
                "nodeType": "PrincipalScope",
                "label": "principal in FleetMediaApp::Role::\"Editor\"",
                "evaluatedResult": true,
                "isOnCausalPath": false,
                "resolvedValues": { "principalRoles": ["FleetMediaApp::Role::\"Editor\""] }
              },
              {
                "nodeId": "editor-dept-edit:action",
                "nodeType": "ActionScope",
                "label": "action == FleetMediaApp::Action::\"Edit\"",
                "evaluatedResult": true,
                "isOnCausalPath": false,
                "resolvedValues": { "action": "FleetMediaApp::Action::\"Edit\"" }
              },
              {
                "nodeId": "editor-dept-edit:resource",
                "nodeType": "ResourceScope",
                "label": "resource is FleetMediaApp::Asset",
                "evaluatedResult": true,
                "isOnCausalPath": false
              },
              {
                "nodeId": "editor-dept-edit:when:0",
                "nodeType": "WhenCondition",
                "label": "when { && }",
                "operator": "&&",
                "evaluatedResult": true,
                "isOnCausalPath": false,
                "children": [
                  {
                    "nodeId": "editor-dept-edit:when:0:L",
                    "nodeType": "BinaryExpr",
                    "label": "principal.departmentId == resource.departmentId",
                    "operator": "==",
                    "evaluatedResult": true,
                    "isOnCausalPath": false,
                    "resolvedValues": { "left": "dept_eng", "right": "dept_eng" }
                  },
                  {
                    "nodeId": "editor-dept-edit:when:0:R",
                    "nodeType": "BinaryExpr",
                    "label": "resource.status == \"Draft\"",
                    "operator": "==",
                    "evaluatedResult": true,
                    "isOnCausalPath": false,
                    "resolvedValues": { "left": "Draft", "right": "Draft" }
                  }
                ]
              }
            ]
          }
        ]
      }
    ]
  }
}
```

---

### 6.4 Core C# Implementation Blueprints

#### 1. Engine-Agnostic Domain Contract (`IAuthorizationEngine.cs`)
```csharp
namespace Platform.Authz.Domain.Abstractions;

public sealed record EntityRef(string Type, string Id);

public sealed record EntityData(
    EntityRef Uid,
    IReadOnlyList<EntityRef> Parents,
    IReadOnlyDictionary<string, object?> Attributes);

public sealed record CanCheckRequest(
    string AppId,
    EntityRef Principal,
    string Action,
    EntityRef Resource,
    IReadOnlyDictionary<string, object?>? Context = null,
    IReadOnlyDictionary<string, object?>? TransientPrincipalAttributes = null,
    IReadOnlyDictionary<string, object?>? TransientResourceAttributes = null,
    IReadOnlyList<EntityData>? AdditionalEntities = null);

public sealed record CanCheckResult(
    bool Allowed,
    long PolicyVersion,
    IReadOnlyList<string> DeterminingPolicies,
    IReadOnlyList<string> EvaluationErrors,
    double DurationMs);

public sealed record ResourcePermissionsRequest(
    string AppId,
    EntityRef Principal,
    EntityRef Resource,
    IReadOnlyDictionary<string, object?>? Context = null,
    IReadOnlyList<string>? FilterActions = null,
    IReadOnlyDictionary<string, object?>? TransientResourceAttributes = null,
    bool IncludeDeniedDiagnostics = false);

public sealed record DeniedActionDiagnostic(
    string Reason,
    IReadOnlyList<string> DeterminingPolicies);

public sealed record ResourcePermissionsResult(
    long PolicyVersion,
    IReadOnlyList<string> Permissions,
    IReadOnlyDictionary<string, DeniedActionDiagnostic>? Denied,
    double DurationMs);

public sealed record ExplainDecisionRequest(
    string AppId,
    EntityRef Principal,
    string Action,
    EntityRef Resource,
    IReadOnlyDictionary<string, object?>? Context = null,
    IReadOnlyDictionary<string, object?>? TransientPrincipalAttributes = null,
    IReadOnlyDictionary<string, object?>? TransientResourceAttributes = null,
    IReadOnlyList<EntityData>? AdditionalEntities = null,
    bool IncludeUnmatchedPolicies = true,
    long? TargetPolicyVersion = null,
    string? DraftPolicies = null);

public sealed record PolicyEvaluationTrace(
    string PolicyId,
    string Effect,          // "Permit" | "Forbid"
    bool Matched,
    string TraceOutcome,    // "MatchedAndPermitted" | "MatchedPermitOverriddenByForbid" | "MatchedForbidAndDenied" | "Unmatched" | "EvaluationError"
    string SourceSnippet,
    IReadOnlyList<string> Errors);

public sealed record HydratedEntityView(
    string Uid,
    string Source,
    IReadOnlyList<string> Parents,
    IReadOnlyDictionary<string, object?> Attributes);

public sealed record HydratedEvaluationSnapshot(
    HydratedEntityView Principal,
    HydratedEntityView Resource,
    IReadOnlyDictionary<string, object?> Context);

public sealed record ExplainDecisionResult(
    bool Allowed,
    string Decision,
    string ResolutionOutcome, // "Permitted" | "DeniedByExplicitForbid" | "ImplicitDenyNoPermitMatched" | "DeniedWithEvaluationError"
    string Summary,
    long PolicyVersion,
    bool IsDraftSimulation,
    IReadOnlyList<string> DeterminingPolicies,
    IReadOnlyList<PolicyEvaluationTrace> PolicyTraces,
    HydratedEvaluationSnapshot HydratedSnapshot,
    double DurationMs);

public interface IAuthorizationEngine
{
    ValueTask<CanCheckResult> CheckCanAsync(
        CanCheckRequest request,
        CancellationToken ct = default);

    ValueTask<ResourcePermissionsResult> GetPermissionsOnResourceAsync(
        ResourcePermissionsRequest request,
        CancellationToken ct = default);

    ValueTask<ExplainDecisionResult> ExplainDecisionAsync(
        ExplainDecisionRequest request,
        CancellationToken ct = default);
}
```

#### 2. Compiled Tenant Policy Bundle & Schema Action Index (`CompiledTenantPolicyBundle.cs`)
```csharp
using System.Collections.Frozen;
using System.Text.Json;
using MonoCloud.Cedar;

namespace Platform.Authz.Engines.Cedar;

public sealed record IndexedCedarPolicy(
    string PolicyId,
    string Effect,          // "Permit" | "Forbid"
    string SourceSnippet,
    PolicySet IsolatedSet);

public sealed class CompiledTenantPolicyBundle
{
    public required string AppId { get; init; }
    public required string Namespace { get; init; }
    public required long Version { get; init; }
    public required Schema Schema { get; init; }
    public required PolicySet PolicySet { get; init; }

    /// <summary>
    /// Pre-isolated single-policy sets used by POST /explain to trace individual permit/forbid matches.
    /// </summary>
    public required IReadOnlyList<IndexedCedarPolicy> IndexedPolicies { get; init; }

    /// <summary>
    /// O(1) lookup from (QualifiedPrincipalType, QualifiedResourceType) -> Applicable Action names.
    /// Extracted once from the Cedar Schema AST when a policy version is loaded.
    /// </summary>
    public required FrozenDictionary<(string PrincipalType, string ResourceType), IReadOnlyList<string>> ApplicableActions { get; init; }

    /// <summary>
    /// Action hierarchy entities defined in the schema (e.g., Action::"Read" in [Action::"ReadWriteGroup"]).
    /// </summary>
    public required IReadOnlyList<Entity> SchemaActionEntities { get; init; }

    public string QualifyType(string rawType) =>
        rawType.Contains("::", StringComparison.Ordinal) ? rawType : $"{Namespace}::{rawType}";

    public EntityUid QualifyEntity(string rawType, string id) =>
        new(QualifyType(rawType), id);

    public EntityUid QualifyAction(string actionName) =>
        actionName.Contains("::Action::", StringComparison.Ordinal)
            ? EntityUid.Parse(actionName)
            : new EntityUid($"{Namespace}::Action", actionName);

    public IReadOnlyList<string> GetCandidateActions(string principalType, string resourceType)
    {
        var key = (QualifyType(principalType), QualifyType(resourceType));
        return ApplicableActions.TryGetValue(key, out var actions) ? actions : [];
    }

    public static FrozenDictionary<(string, string), IReadOnlyList<string>> BuildActionIndex(
        JsonDocument schemaJson,
        string expectedNamespace)
    {
        var map = new Dictionary<(string, string), List<string>>();

        if (!schemaJson.RootElement.TryGetProperty(expectedNamespace, out var nsElement) ||
            !nsElement.TryGetProperty("actions", out var actionsElement))
        {
            return map.ToFrozenDictionary(kv => kv.Key, kv => (IReadOnlyList<string>)kv.Value);
        }

        foreach (var actionProp in actionsElement.EnumerateObject())
        {
            var actionName = actionProp.Name;
            if (!actionProp.Value.TryGetProperty("appliesTo", out var appliesTo))
                continue;

            var principals = ReadTypeArray(appliesTo, "principalTypes", expectedNamespace);
            var resources = ReadTypeArray(appliesTo, "resourceTypes", expectedNamespace);

            foreach (var p in principals)
            {
                foreach (var r in resources)
                {
                    if (!map.TryGetValue((p, r), out var list))
                    {
                        list = [];
                        map[(p, r)] = list;
                    }
                    list.Add(actionName);
                }
            }
        }

        return map.ToFrozenDictionary(
            kv => kv.Key,
            kv => (IReadOnlyList<string>)kv.Value.AsReadOnly());
    }

    private static List<string> ReadTypeArray(JsonElement appliesTo, string propName, string ns)
    {
        var result = new List<string>();
        if (appliesTo.TryGetProperty(propName, out var arr) && arr.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in arr.EnumerateArray())
            {
                var raw = item.GetString();
                if (!string.IsNullOrWhiteSpace(raw))
                    result.Add(raw.Contains("::", StringComparison.Ordinal) ? raw : $"{ns}::{raw}");
            }
        }
        return result;
    }
}
```

#### 3. Cedar Authorization Engine Implementation (`CedarAuthorizationEngine.cs`)
```csharp
using System.Diagnostics;
using MonoCloud.Cedar;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Engines.Cedar;

public sealed class CedarAuthorizationEngine(
    ITenantPolicyCache policyCache,
    IEntitySliceHydrator entityHydrator,
    Authorizer cedarAuthorizer) : IAuthorizationEngine
{
    public async ValueTask<CanCheckResult> CheckCanAsync(
        CanCheckRequest request,
        CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var bundle = await policyCache.GetRequiredBundleAsync(request.AppId, ct);

        var entitySlice = await entityHydrator.HydrateAsync(
            bundle,
            request.Principal,
            request.Resource,
            request.TransientPrincipalAttributes,
            request.TransientResourceAttributes,
            request.AdditionalEntities,
            ct);

        var authRequest = new AuthorizationRequest(
            principal: bundle.QualifyEntity(request.Principal.Type, request.Principal.Id),
            action: bundle.QualifyAction(request.Action),
            resource: bundle.QualifyEntity(request.Resource.Type, request.Resource.Id),
            context: CedarValueMapper.ToContext(request.Context),
            schema: bundle.Schema);

        var response = cedarAuthorizer.IsAuthorized(authRequest, bundle.PolicySet, entitySlice);
        sw.Stop();

        return new CanCheckResult(
            Allowed: response.Decision == Decision.Allow,
            PolicyVersion: bundle.Version,
            DeterminingPolicies: response.Diagnostics.Reason,
            EvaluationErrors: response.Diagnostics.Errors,
            DurationMs: sw.Elapsed.TotalMilliseconds);
    }

    public async ValueTask<ResourcePermissionsResult> GetPermissionsOnResourceAsync(
        ResourcePermissionsRequest request,
        CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var bundle = await policyCache.GetRequiredBundleAsync(request.AppId, ct);

        var candidates = bundle.GetCandidateActions(request.Principal.Type, request.Resource.Type);
        if (request.FilterActions is { Count: > 0 })
        {
            var filterSet = request.FilterActions.ToHashSet(StringComparer.Ordinal);
            candidates = candidates.Where(filterSet.Contains).ToList();
        }

        if (candidates.Count == 0)
        {
            return new ResourcePermissionsResult(bundle.Version, [], null, sw.Elapsed.TotalMilliseconds);
        }

        // Hydrate the (Principal + Roles + Resource + Ancestors) slice ONCE for all N actions
        var entitySlice = await entityHydrator.HydrateAsync(
            bundle,
            request.Principal,
            request.Resource,
            transientPrincipalAttrs: null,
            transientResourceAttrs: request.TransientResourceAttributes,
            additionalEntities: null,
            ct);

        var principalUid = bundle.QualifyEntity(request.Principal.Type, request.Principal.Id);
        var resourceUid = bundle.QualifyEntity(request.Resource.Type, request.Resource.Id);
        var cedarContext = CedarValueMapper.ToContext(request.Context);

        var allowedActions = new List<string>(candidates.Count);
        var deniedDiagnostics = request.IncludeDeniedDiagnostics
            ? new Dictionary<string, DeniedActionDiagnostic>()
            : null;

        foreach (var actionName in candidates)
        {
            var authRequest = new AuthorizationRequest(
                principal: principalUid,
                action: bundle.QualifyAction(actionName),
                resource: resourceUid,
                context: cedarContext,
                schema: bundle.Schema);

            var response = cedarAuthorizer.IsAuthorized(authRequest, bundle.PolicySet, entitySlice);

            if (response.Decision == Decision.Allow)
            {
                allowedActions.Add(actionName);
            }
            else if (deniedDiagnostics is not null)
            {
                var hasForbid = response.Diagnostics.Reason.Count > 0;
                deniedDiagnostics[actionName] = new DeniedActionDiagnostic(
                    Reason: hasForbid ? "ExplicitForbid" : "NoMatchingPermit",
                    DeterminingPolicies: response.Diagnostics.Reason);
            }
        }

        sw.Stop();
        return new ResourcePermissionsResult(
            PolicyVersion: bundle.Version,
            Permissions: allowedActions,
            Denied: deniedDiagnostics,
            DurationMs: sw.Elapsed.TotalMilliseconds);
    }

    public async ValueTask<ExplainDecisionResult> ExplainDecisionAsync(
        ExplainDecisionRequest request,
        CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var bundle = request.DraftPolicies is not null
            ? await policyCache.CompileEphemeralDraftAsync(request.AppId, request.DraftPolicies, ct)
            : await policyCache.GetRequiredBundleAsync(request.AppId, ct, request.TargetPolicyVersion);

        var (entitySlice, snapshot) = await entityHydrator.HydrateWithProvenanceAsync(
            bundle,
            request.Principal,
            request.Resource,
            request.Context,
            request.TransientPrincipalAttributes,
            request.TransientResourceAttributes,
            request.AdditionalEntities,
            ct);

        var authRequest = new AuthorizationRequest(
            principal: bundle.QualifyEntity(request.Principal.Type, request.Principal.Id),
            action: bundle.QualifyAction(request.Action),
            resource: bundle.QualifyEntity(request.Resource.Type, request.Resource.Id),
            context: CedarValueMapper.ToContext(request.Context),
            schema: bundle.Schema);

        // 1. Evaluate aggregate PolicySet for the authoritative decision
        var aggregate = cedarAuthorizer.IsAuthorized(authRequest, bundle.PolicySet, entitySlice);
        var finalAllowed = aggregate.Decision == Decision.Allow;

        // 2. Evaluate each policy individually to uncover hidden permits overridden by forbids & exact errors
        var traces = new List<PolicyEvaluationTrace>(bundle.IndexedPolicies.Count);
        var matchedPermits = 0;
        var matchedForbids = 0;

        foreach (var indexed in bundle.IndexedPolicies)
        {
            var singleResp = cedarAuthorizer.IsAuthorized(authRequest, indexed.IsolatedSet, entitySlice);
            var isPermit = indexed.Effect == "Permit";

            // In an isolated 1-policy set:
            // - A Permit policy matched iff Decision == Allow
            // - A Forbid policy matched iff Diagnostics.Reason contains its PolicyId
            var matched = isPermit
                ? singleResp.Decision == Decision.Allow
                : singleResp.Diagnostics.Reason.Count > 0;

            if (matched)
            {
                if (isPermit) matchedPermits++;
                else matchedForbids++;
            }

            if (!matched && !request.IncludeUnmatchedPolicies && singleResp.Diagnostics.Errors.Count == 0)
                continue;

            var traceOutcome = (singleResp.Diagnostics.Errors.Count > 0, matched, isPermit, finalAllowed) switch
            {
                (true, _, _, _)        => "EvaluationError",
                (false, true, true, true)  => "MatchedAndPermitted",
                (false, true, true, false) => "MatchedPermitOverriddenByForbid",
                (false, true, false, _)    => "MatchedForbidAndDenied",
                _                          => "Unmatched"
            };

            traces.Add(new PolicyEvaluationTrace(
                PolicyId: indexed.PolicyId,
                Effect: indexed.Effect,
                Matched: matched,
                TraceOutcome: traceOutcome,
                SourceSnippet: indexed.SourceSnippet,
                Errors: singleResp.Diagnostics.Errors));
        }

        var resolutionOutcome = (finalAllowed, matchedForbids > 0, aggregate.Diagnostics.Errors.Count > 0) switch
        {
            (true, _, _)      => "Permitted",
            (false, true, _)  => "DeniedByExplicitForbid",
            (false, false, true) => "DeniedWithEvaluationError",
            _                 => "ImplicitDenyNoPermitMatched"
        };

        var summary = resolutionOutcome switch
        {
            "Permitted" =>
                $"Access ALLOWED: {matchedPermits} permit policy(ies) matched with no active forbid policies.",
            "DeniedByExplicitForbid" when matchedPermits > 0 =>
                $"Access DENIED: {matchedPermits} permit policy(ies) matched, but were overridden by {matchedForbids} explicit forbid policy(ies).",
            "DeniedByExplicitForbid" =>
                $"Access DENIED: {matchedForbids} explicit forbid policy(ies) matched (and 0 permit policies matched).",
            "DeniedWithEvaluationError" =>
                $"Access DENIED: Policy evaluation encountered {aggregate.Diagnostics.Errors.Count} runtime error(s).",
            _ =>
                "Access DENIED (Implicit Deny): 0 permit policies matched the principal, action, resource, and context."
        };

        sw.Stop();
        return new ExplainDecisionResult(
            Allowed: finalAllowed,
            Decision: finalAllowed ? "Allow" : "Deny",
            ResolutionOutcome: resolutionOutcome,
            Summary: summary,
            PolicyVersion: bundle.Version,
            IsDraftSimulation: request.DraftPolicies is not null,
            DeterminingPolicies: aggregate.Diagnostics.Reason,
            PolicyTraces: traces,
            HydratedSnapshot: snapshot,
            DurationMs: sw.Elapsed.TotalMilliseconds);
    }
}
```

#### 4. ASP.NET Core Minimal API Wiring (`AuthorizationEndpoints.cs`)
```csharp
using Microsoft.AspNetCore.Http.HttpResults;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Api.Endpoints;

public static class AuthorizationEndpoints
{
    public static IEndpointRouteBuilder MapAuthorizationEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/apps/{appId}/authorize")
            .RequireAuthorization("AppScopedAccess")
            .AddEndpointFilter<TenantClaimMatchFilter>()
            .RequireRateLimiting("PerAppDataPlanePolicy");

        group.MapPost("/can", async Task<Ok<CanCheckResult>> (
            string appId,
            CanApiRequest body,
            IAuthorizationEngine engine,
            CancellationToken ct) =>
        {
            var result = await engine.CheckCanAsync(body.ToDomainRequest(appId), ct);
            return TypedResults.Ok(result);
        })
        .WithName("CheckUserCanPerformAction")
        .WithSummary("Validates whether a principal can perform an action on a resource.");

        group.MapPost("/permissions", async Task<Ok<ResourcePermissionsResult>> (
            string appId,
            PermissionsApiRequest body,
            IAuthorizationEngine engine,
            CancellationToken ct) =>
        {
            var result = await engine.GetPermissionsOnResourceAsync(body.ToDomainRequest(appId), ct);
            return TypedResults.Ok(result);
        })
        .WithName("GetResourcePermissionsForUser")
        .WithSummary("Returns all actions a principal is permitted to perform on a given resource.");

        group.MapPost("/explain", async Task<Ok<ExplainDecisionResult>> (
            string appId,
            ExplainApiRequest body,
            IAuthorizationEngine engine,
            CancellationToken ct) =>
        {
            var result = await engine.ExplainDecisionAsync(body.ToDomainRequest(appId), ct);
            return TypedResults.Ok(result);
        })
        .WithName("ExplainAuthorizationDecision")
        .WithSummary("Returns a detailed policy-by-policy trace and hydrated entity snapshot explaining an Allow or Deny decision (supports ephemeral draftPolicies testing).");

        return app;
    }
}
```

#### 5. Stateless Plain-English to Cedar Generator (`NaturalLanguageCedarGenerator.cs`)
Uses `Microsoft.Extensions.AI` (`IChatClient`) paired with `MonoCloud.Cedar` strict validation in a self-healing compiler loop, returning **only** the verified policy document without persisting or modifying state:

```csharp
using Microsoft.Extensions.AI;
using MonoCloud.Cedar;

namespace Platform.Authz.Engines.Cedar.Authoring;

public sealed record GenerateCedarPolicyRequest(
    string AppId,
    string Description,
    bool UseExistingSchema = true,
    bool AllowSchemaExtensions = true);

public sealed record GenerateCedarPolicyResponse(
    string AppId,
    string Namespace,
    bool Persisted,
    bool CompilerValidated,
    int RepairIterationsUsed,
    string GeneratedSchema,
    string GeneratedPolicies,
    IReadOnlyList<string> Explanation);

public sealed class NaturalLanguageCedarGenerator(
    IChatClient chatClient,
    IAppMetadataRepository appRepo,
    ITenantPolicyCache policyCache)
{
    private const int MaxCompilerRepairAttempts = 3;

    public async Task<GenerateCedarPolicyResponse> GenerateAsync(
        GenerateCedarPolicyRequest request,
        CancellationToken ct = default)
    {
        var app = await appRepo.GetRequiredAppAsync(request.AppId, ct);
        var activeBundle = request.UseExistingSchema
            ? await policyCache.TryGetActiveBundleAsync(request.AppId, ct)
            : null;

        var messages = new List<ChatMessage>
        {
            new(ChatRole.System, BuildSystemPrompt(app.Namespace, activeBundle?.SchemaSource, request.AllowSchemaExtensions)),
            new(ChatRole.User, request.Description)
        };

        for (var attempt = 0; attempt < MaxCompilerRepairAttempts; attempt++)
        {
            var llmResponse = await chatClient.GetResponseAsync<LlmCedarDraftDto>(messages, cancellationToken: ct);
            var draft = llmResponse.Result;

            var schemaToValidate = (!request.AllowSchemaExtensions && activeBundle is not null)
                ? activeBundle.SchemaSource
                : draft.GeneratedSchema;

            // Validate syntax + namespace scoping + strict Cedar schema type-checking in memory
            var compilerErrors = TryCompileAndValidateCedar(app.Namespace, schemaToValidate, draft.GeneratedPolicies);

            if (compilerErrors.Count == 0)
            {
                // Strictly stateless: return validated Cedar document directly without saving!
                return new GenerateCedarPolicyResponse(
                    AppId: app.AppId,
                    Namespace: app.Namespace,
                    Persisted: false,
                    CompilerValidated: true,
                    RepairIterationsUsed: attempt,
                    GeneratedSchema: schemaToValidate,
                    GeneratedPolicies: draft.GeneratedPolicies,
                    Explanation: draft.Explanation);
            }

            // Feed exact Rust Cedar compiler errors back to the LLM for deterministic repair
            messages.Add(new ChatMessage(ChatRole.Assistant, llmResponse.Text));
            messages.Add(new ChatMessage(
                ChatRole.User,
                $"Cedar Strict Validator reported the following errors:\n{string.Join("\n", compilerErrors)}\n" +
                "Fix the Cedar schema/policy syntax and type mismatches while preserving all business requirements."));
        }

        throw new PolicyGenerationValidationException(
            "Unable to synthesize a compiler-valid Cedar policy within the maximum repair budget. Please refine the prompt.");
    }

    private static IReadOnlyList<string> TryCompileAndValidateCedar(
        string expectedNamespace,
        string schemaText,
        string policiesText)
    {
        try
        {
            var schema = Schema.ParseCedar(schemaText);
            var policySet = PolicySet.Parse(policiesText);
            var validationResult = Validator.Validate(policySet, schema, ValidationMode.Strict);

            var errors = validationResult.ValidationErrors
                .Select(e => $"[{e.PolicyId}] {e.Message}")
                .ToList();

            if (!schemaText.Contains($"namespace {expectedNamespace}", StringComparison.Ordinal))
                errors.Add($"Schema declarations must be scoped inside 'namespace {expectedNamespace} {{ ... }}'.");

            return errors;
        }
        catch (Exception ex)
        {
            return [ex.Message];
        }
    }

    private static string BuildSystemPrompt(string ns, string? existingSchema, bool allowExtensions) =>
        $"""
        You are an expert AWS Cedar v4 authorization architect.
        Convert the user's plain-English organization, role, user, resource, and action rules into valid Cedar.
        RULES:
        1. Scope ALL entities and actions under 'namespace {ns}'.
        2. Annotate every policy with a descriptive '@id("kebab-case-id")'.
        3. Use 'forbid' policies for explicit denials/guardrails and 'permit' policies for grants.
        4. {(existingSchema is not null ? $"Existing schema:\n{existingSchema}\nAllow schema extensions: {allowExtensions}" : "Synthesize a complete .cedarschema matching all described entities, attributes, roles, and actions.")}
        """;

    private sealed record LlmCedarDraftDto(
        string GeneratedSchema,
        string GeneratedPolicies,
        IReadOnlyList<string> Explanation);
}
```

#### 6. API-Managed Policy Versioning & Instant Rollback Service (`PolicyVersionManager.cs`)
Guarantees monotonic server-assigned versions (`v1..vN`) and O(1) atomic rollback to any historical version:

```csharp
using System.Security.Cryptography;
using System.Text;
using Dapper;
using Npgsql;
using StackExchange.Redis;

namespace Platform.Authz.Infrastructure.Versioning;

public sealed class PolicyVersionManager(
    NpgsqlDataSource dataSource,
    IConnectionMultiplexer redis,
    ICedarBundleCompiler compiler)
{
    private const string PubSubChannel = "authz:active-version-changed";

    /// <summary>
    /// App developers submit ONLY schema + policies; the API allocates (latest_version + 1) atomically.
    /// </summary>
    public async Task<PublishedVersionDto> PublishNewBundleAsync(
        string appId,
        string schemaSource,
        string policiesSource,
        string? changeNotes,
        string actor,
        CancellationToken ct)
    {
        var compiled = compiler.ValidateAndCompile(appId, schemaSource, policiesSource);
        var checksum = Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes($"{schemaSource.Trim()}\n---\n{policiesSource.Trim()}")));

        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);

        // Lock app row to allocate monotonic version number safely under concurrent CI submissions
        var appState = await conn.QuerySingleAsync<(long LatestVersion, long ActiveVersion)>(
            """
            SELECT latest_version, active_version
            FROM apps
            WHERE app_id = @AppId
            FOR UPDATE;
            """,
            new { AppId = appId }, tx);

        var assignedVersion = appState.LatestVersion + 1;

        await conn.ExecuteAsync(
            """
            INSERT INTO policy_bundle_versions
                (app_id, version, schema_source, schema_json, policies_source, change_notes, checksum_sha256, created_by)
            VALUES
                (@AppId, @Version, @SchemaSource, @SchemaJson::jsonb, @PoliciesSource, @ChangeNotes, @Checksum, @Actor);

            UPDATE apps
            SET latest_version = @Version,
                active_version = @Version,
                updated_at_utc = now()
            WHERE app_id = @AppId;

            INSERT INTO policy_activation_history
                (app_id, from_version, to_version, action_type, reason, acted_by)
            VALUES
                (@AppId, @PrevActive, @Version, 'Publish', COALESCE(@ChangeNotes, 'Initial/CI policy publish'), @Actor);
            """,
            new
            {
                AppId = appId,
                Version = assignedVersion,
                SchemaSource = schemaSource,
                SchemaJson = compiled.NormalizedSchemaJson,
                PoliciesSource = policiesSource,
                ChangeNotes = changeNotes,
                Checksum = checksum,
                PrevActive = appState.ActiveVersion,
                Actor = actor
            }, tx);

        await tx.CommitAsync(ct);
        await BroadcastActiveVersionChangeAsync(appId, assignedVersion);

        return new PublishedVersionDto(appId, assignedVersion, assignedVersion, assignedVersion, checksum);
    }

    /// <summary>
    /// Platform Administrator UI rollback / roll-forward: repoints active_version to ANY historical version.
    /// Never deletes or overwrites historical versions.
    /// </summary>
    public async Task<RollbackResultDto> ActivateExistingVersionAsync(
        string appId,
        long targetVersion,
        string reason,
        string adminActor,
        CancellationToken ct)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);

        var appState = await conn.QuerySingleAsync<(long LatestVersion, long ActiveVersion)>(
            "SELECT latest_version, active_version FROM apps WHERE app_id = @AppId FOR UPDATE;",
            new { AppId = appId }, tx);

        var versionExists = await conn.ExecuteScalarAsync<bool>(
            "SELECT EXISTS(SELECT 1 FROM policy_bundle_versions WHERE app_id = @AppId AND version = @Version);",
            new { AppId = appId, Version = targetVersion }, tx);

        if (!versionExists)
            throw new KeyNotFoundException($"Policy version v{targetVersion} does not exist for app '{appId}'.");

        var actionType = targetVersion < appState.ActiveVersion ? "Rollback" : "RollForward";

        await conn.ExecuteAsync(
            """
            UPDATE apps
            SET active_version = @TargetVersion,
                updated_at_utc = now()
            WHERE app_id = @AppId;

            INSERT INTO policy_activation_history
                (app_id, from_version, to_version, action_type, reason, acted_by)
            VALUES
                (@AppId, @FromVersion, @TargetVersion, @ActionType, @Reason, @Actor);
            """,
            new
            {
                AppId = appId,
                FromVersion = appState.ActiveVersion,
                TargetVersion = targetVersion,
                ActionType = actionType,
                Reason = reason,
                Actor = adminActor
            }, tx);

        await tx.CommitAsync(ct);
        await BroadcastActiveVersionChangeAsync(appId, targetVersion);

        return new RollbackResultDto(appId, appState.ActiveVersion, targetVersion, appState.LatestVersion, adminActor, reason);
    }

    private Task BroadcastActiveVersionChangeAsync(string appId, long activeVersion) =>
        redis.GetSubscriber().PublishAsync(
            RedisChannel.Literal(PubSubChannel),
            $"{appId}:{activeVersion}");
}
```

#### 7. Cedar AST Decision Tree Builder (`CedarDecisionTreeBuilder.cs`)
Serializes each parsed Cedar `Policy` to its canonical **Cedar JSON AST (`Policy.ToJson()`)**, decomposes `principal`, `action`, `resource` head constraints and recursive `when` / `unless` expression trees (`&&`, `||`, `!`, `==`, `in`, `contains`), and tags every `DecisionTreeNode` on the **causal path** that produced the `Allow` or `Deny`:

```csharp
using System.Text.Json;
using MonoCloud.Cedar;

namespace Platform.Authz.Engines.Cedar.Diagnostics;

public sealed record DecisionTreeNode(
    string NodeId,
    string NodeType,        // "RootDecision" | "ForbidGate" | "PermitGate" | "Policy" | "PrincipalScope" | "ActionScope" | "ResourceScope" | "WhenCondition" | "UnlessCondition" | "BinaryExpr"
    string Label,
    string? Operator,
    bool EvaluatedResult,
    bool IsOnCausalPath,
    string? PolicyId = null,
    string? Effect = null,
    string? Detail = null,
    IReadOnlyDictionary<string, object?>? ResolvedValues = null,
    IReadOnlyList<DecisionTreeNode>? Children = null);

public sealed class CedarDecisionTreeBuilder(Authorizer authorizer)
{
    public DecisionTreeNode BuildTree(
        AuthorizationRequest request,
        PolicySet fullPolicySet,
        IReadOnlyList<IndexedCedarPolicy> policies,
        EntitySlice entities,
        PlaygroundEntityContext snapshot)
    {
        var aggregate = authorizer.IsAuthorized(request, fullPolicySet, entities);
        var finalAllow = aggregate.Decision == Decision.Allow;

        var forbidNodes = new List<DecisionTreeNode>();
        var permitNodes = new List<DecisionTreeNode>();

        foreach (var p in policies)
        {
            var singleResp = authorizer.IsAuthorized(request, p.IsolatedSet, entities);
            var isPermit = p.Effect == "Permit";
            var matched = isPermit
                ? singleResp.Decision == Decision.Allow
                : singleResp.Diagnostics.Reason.Count > 0;

            using var policyAstJson = JsonDocument.Parse(p.IsolatedSet.ToJson());
            var clauseChildren = DecomposePolicyAstClauses(p.PolicyId, policyAstJson.RootElement, snapshot, matched);

            // Causal path rule:
            // - If Final == Allow: matching Permit policies caused the Allow.
            // - If Final == Deny (ExplicitForbid): matching Forbid policies caused the Deny.
            // - If Final == Deny (ImplicitDeny): ALL Permit policies failed -> every Permit's failing clause is on the causal path!
            bool anyForbidMatched = !finalAllow && aggregate.Diagnostics.Reason.Count > 0;
            bool policyIsCausal = finalAllow
                ? (isPermit && matched)
                : (anyForbidMatched ? (!isPermit && matched) : isPermit);

            var node = new DecisionTreeNode(
                NodeId: $"policy:{p.PolicyId}",
                NodeType: "Policy",
                Label: $"@id(\"{p.PolicyId}\") [{p.Effect.ToUpperInvariant()}]",
                Operator: "AND",
                EvaluatedResult: matched,
                IsOnCausalPath: policyIsCausal,
                PolicyId: p.PolicyId,
                Effect: p.Effect,
                Children: MarkCausalClauses(clauseChildren, matched, policyIsCausal));

            if (isPermit) permitNodes.Add(node);
            else forbidNodes.Add(node);
        }

        var forbidTriggered = forbidNodes.Any(n => n.EvaluatedResult);
        var permitTriggered = permitNodes.Any(n => n.EvaluatedResult);

        var forbidGate = new DecisionTreeNode(
            NodeId: "gate-forbid",
            NodeType: "ForbidGate",
            Label: "Forbid Guardrails Gate (ANY Forbid Blocks)",
            Operator: "OR",
            EvaluatedResult: forbidTriggered,
            IsOnCausalPath: forbidTriggered,
            Children: forbidNodes);

        var permitGate = new DecisionTreeNode(
            NodeId: "gate-permit",
            NodeType: "PermitGate",
            Label: "Permit Grants Gate (Requires >= 1 Permit)",
            Operator: "OR",
            EvaluatedResult: permitTriggered,
            IsOnCausalPath: finalAllow || !forbidTriggered,
            Detail: (permitTriggered && forbidTriggered)
                ? "At least one Permit matched, but was overridden by the Forbid Gate."
                : null,
            Children: permitNodes);

        return new DecisionTreeNode(
            NodeId: "root",
            NodeType: "RootDecision",
            Label: finalAllow ? "Final Decision: ALLOW" : "Final Decision: DENY",
            Operator: "PERMIT_AND_NOT_FORBID",
            EvaluatedResult: finalAllow,
            IsOnCausalPath: true,
            Detail: finalAllow
                ? "Permitted: Permit Gate succeeded and Forbid Gate had 0 matches."
                : (forbidTriggered
                    ? "Explicit Deny: Forbid Gate matched an active guardrail policy."
                    : "Implicit Deny: 0 policies in the Permit Gate satisfied all scope and 'when' clauses."),
            Children: [forbidGate, permitGate]);
    }

    private static IReadOnlyList<DecisionTreeNode> DecomposePolicyAstClauses(
        string policyId,
        JsonElement astRoot,
        PlaygroundEntityContext ctx,
        bool overallPolicyMatched)
    {
        // Walks Cedar's canonical JSON AST: principal scope, action scope, resource scope,
        // and recursive 'conditions' (when / unless -> &&, ||, ==, in, contains) against ctx
        // to emit leaf & branch DecisionTreeNodes with ResolvedValues.
        return CedarAstExpressionEvaluator.EvaluatePolicyClauses(policyId, astRoot, ctx, overallPolicyMatched);
    }

    private static IReadOnlyList<DecisionTreeNode> MarkCausalClauses(
        IReadOnlyList<DecisionTreeNode> clauses,
        bool policyMatched,
        bool policyIsCausal)
    {
        if (!policyIsCausal) return clauses;
        // If a causal policy matched (true), all satisfied AND clauses contributed;
        // if a causal Permit failed (false), highlight the specific false clause(s) that blocked it!
        return clauses
            .Select(c => c with { IsOnCausalPath = policyMatched ? c.EvaluatedResult : !c.EvaluatedResult })
            .ToList();
    }
}
```

#### 8. Time-Aware Principal Hydrator & Temporary Role Reaper (`TimeAwareEntitySliceHydrator.cs`)
Enforces instantaneous zero-drift expiration on temporary roles during `/can`, `/permissions`, and `/explain`, paired with a background cleanup & compliance worker:

```csharp
using Dapper;
using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.Hosting;
using MonoCloud.Cedar;
using Npgsql;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Infrastructure.Pip;

public sealed record CachedRoleGrant(
    string GrantId,
    string RoleId,
    string GrantType,                 // "Permanent" | "Temporary"
    DateTimeOffset ValidFromUtc,
    DateTimeOffset? ExpiresAtUtc);

public sealed record CachedPrincipalState(
    string EntityType,
    string EntityId,
    IReadOnlyList<EntityRef> StaticParents,
    IReadOnlyList<CachedRoleGrant> RoleGrants,
    IReadOnlyDictionary<string, object?> Attributes);

public sealed class TimeAwareEntitySliceHydrator(
    HybridCache cache,
    NpgsqlDataSource dataSource,
    TimeProvider timeProvider)
{
    private static readonly TimeSpan StandardCacheTtl = TimeSpan.FromMinutes(5);

    public async ValueTask<(IReadOnlyList<Entity> PrincipalEntities, IReadOnlyList<string> ExpiredRoles)> HydratePrincipalAsync(
        CompiledTenantPolicyBundle bundle,
        EntityRef principalRef,
        IReadOnlyDictionary<string, object?>? transientAttrs,
        CancellationToken ct)
    {
        var now = timeProvider.GetUtcNow();
        var cacheKey = $"pip:principal:{bundle.AppId}:{principalRef.Type}:{principalRef.Id}";

        var state = await cache.GetOrCreateAsync(
            cacheKey,
            async token => await LoadPrincipalFromDbAsync(bundle.AppId, principalRef, token),
            new HybridCacheEntryOptions { Expiration = StandardCacheTtl },
            cancellationToken: ct);

        // ZERO-DRIFT FILTER: Evaluate role validity against exact current wall-clock UTC timestamp!
        var activeRoles = new List<EntityUid>();
        var recentlyExpired = new List<string>();
        var roleEntities = new List<Entity>();

        foreach (var parent in state.StaticParents)
        {
            var uid = bundle.QualifyEntity(parent.Type, parent.Id);
            activeRoles.Add(uid);
            roleEntities.Add(new Entity(uid, attributes: new Dictionary<string, Value>(), parents: []));
        }

        foreach (var grant in state.RoleGrants)
        {
            if (grant.ValidFromUtc > now)
                continue;

            if (grant.ExpiresAtUtc is { } exp && exp <= now)
            {
                // Immediately excluded the exact millisecond time passes — zero cron lag!
                recentlyExpired.Add($"{grant.RoleId} (expired at {exp:O})");
                continue;
            }

            var roleUid = bundle.QualifyEntity("Role", grant.RoleId);
            activeRoles.Add(roleUid);
            roleEntities.Add(new Entity(roleUid, attributes: new Dictionary<string, Value>(), parents: []));
        }

        var mergedAttrs = MergeAttributes(state.Attributes, transientAttrs);
        var principalEntity = new Entity(
            uid: bundle.QualifyEntity(principalRef.Type, principalRef.Id),
            attributes: CedarValueMapper.ToAttributeMap(mergedAttrs),
            parents: activeRoles);

        return ([principalEntity, .. roleEntities], recentlyExpired);
    }

    private async Task<CachedPrincipalState> LoadPrincipalFromDbAsync(
        string appId,
        EntityRef principal,
        CancellationToken ct)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        // Fetches base entity + all non-revoked Permanent & Temporary grants in a single round-trip
        var grants = (await conn.QueryAsync<CachedRoleGrant>(
            """
            SELECT grant_id AS GrantId,
                   role_id AS RoleId,
                   grant_type AS GrantType,
                   valid_from_utc AS ValidFromUtc,
                   expires_at_utc AS ExpiresAtUtc
            FROM principal_role_grants
            WHERE app_id = @AppId
              AND principal_type = @Type
              AND principal_id = @Id
              AND status = 'Active'
              AND (expires_at_utc IS NULL OR expires_at_utc > now() - interval '15 minutes');
            """,
            new { AppId = appId, principal.Type, principal.Id })).AsList();

        return new CachedPrincipalState(principal.Type, principal.Id, [], grants, new Dictionary<string, object?>());
    }

    private static IReadOnlyDictionary<string, object?> MergeAttributes(
        IReadOnlyDictionary<string, object?> stored,
        IReadOnlyDictionary<string, object?>? transient)
    {
        if (transient is null || transient.Count == 0) return stored;
        var copy = new Dictionary<string, object?>(stored);
        foreach (var kv in transient) copy[kv.Key] = kv.Value;
        return copy;
    }
}

/// <summary>
/// Background reaper that marks expired temporary role rows as 'Expired' for database hygiene & SIEM audit logs.
/// </summary>
public sealed class TemporaryRoleExpiryWorker(
    NpgsqlDataSource dataSource,
    HybridCache cache) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            await using var conn = await dataSource.OpenConnectionAsync(stoppingToken);
            var expired = await conn.QueryAsync<(string AppId, string PrincipalType, string PrincipalId, string RoleId)>(
                """
                UPDATE principal_role_grants
                SET status = 'Expired',
                    updated_at_utc = now()
                WHERE status = 'Active'
                  AND expires_at_utc IS NOT NULL
                  AND expires_at_utc <= now()
                RETURNING app_id, principal_type, principal_id, role_id;
                """);

            foreach (var row in expired)
            {
                await cache.RemoveAsync(
                    $"pip:principal:{row.AppId}:{row.PrincipalType}:{row.PrincipalId}",
                    stoppingToken);
            }
        }
    }
}
```

---

## 7. UI 1: Platform Administrator Portal Architecture (React SPA)

### 7.1 Frontend Tech Stack & Security Model
The Platform Administrator UI (`ui/platform-admin-portal`) provides governance, observability, version inspection, instant rollback, and AI-assisted policy authoring across all registered PaaS applications:

| Concern | Choice | Rationale |
| :--- | :--- | :--- |
| **Core Framework** | **React 19 + TypeScript + Vite** | Fast HMR, strict type safety generated directly from .NET OpenAPI specs (`openapi-typescript`). |
| **Routing & State** | **TanStack Router + TanStack Query v5** | URL-addressable version comparisons (`/apps/$appId/versions?compare=5&with=7`) and automatic cache invalidation upon version rollback. |
| **Policy & Diff Editor** | **`@monaco-editor/react`** (`Editor` + `DiffEditor`) | Custom Monarch syntax highlighter for `.cedar` and `.cedarschema`, line-by-line side-by-side diffs between historical and active versions. |
| **Design System** | **Tailwind CSS + `shadcn/ui` + Lucide Icons** | Accessible enterprise tables, confirmation dialogs, version badges, and split-pane drawers. |
| **Authentication** | **OIDC Authorization Code + PKCE** (`react-oidc-context`) | Enforces `Platform.Admin` role claim on all `/api/v1/admin/*` and version-activation endpoints. |

### 7.2 Information Architecture & Core Admin Workflows

```mermaid
flowchart LR
    Login["OIDC Admin Login\n(Platform.Admin Role)"] --> Directory["1. Applications Directory\n(/apps)"]
    Directory --> Overview["2. App Policy Workspace\n(/apps/:appId/policies)"]
    Overview --> ActiveView["Active Version Inspector\n(Read-Only .cedar + .cedarschema)"]
    Overview --> History["Version Timeline (v1..vN)\n(Active Badge + Activation Audit Log)"]
    History --> Diff["Side-by-Side Diff Viewer\n(Compare vX vs Active vY)"]
    Diff --> RollbackModal["Rollback Confirmation Modal\n(Mandatory Audit Reason -> POST /activate)"]
    RollbackModal -->|"Invalidates Query & Updates Badge"| Overview
    Overview --> Studio["3. Plain-English to Cedar Studio\n(POST /policies/generate - Preview Only)"]
    Studio -->|"Send Draft to Debugger"| Debugger["4. Interactive /explain Playground\n(Trace Permits, Forbids & Entity Snapshot)"]
```

1. **Global Applications Registry (`/apps`)**:
   - Displays all registered applications on the PaaS with search and status filters.
   - Columns: **Application Name & `AppId`**, **Cedar Namespace**, **Active Policy Badge** (e.g., `v5 ACTIVE` alongside an amber `Latest: v7 (Rolled Back)` indicator whenever `activeVersion < latestVersion`), **Total Versions**, **24h `/can` Volume & Deny %**, and **Last Updated**.
2. **Application Policy & Version History Workspace (`/apps/:appId/policies`)**:
   - **Left Pane — Immutable Version Timeline**: Lists every server-generated version (`v7`, `v6`, `v5`, ..., `v1`) in reverse chronological order with author, timestamp, `changeNotes`, SHA-256 short hash, and badges (`ACTIVE`, `LATEST`). Includes an **Activation Audit Tab** showing every historical publish, rollback, and roll-forward event.
   - **Center/Right Pane — Policy & Schema Inspector / Diff Viewer**:
     - **Single Version Mode**: Inspects the selected version's `.cedar` Policy Document, `.cedarschema`, and extracted Entities/Actions matrix.
     - **Diff Mode (`Compare with Active`)**: Renders Monaco's side-by-side `DiffEditor` comparing the currently `Active` version (left) against any selected historical version `v{k}` (right) so administrators see the exact `permit`/`forbid` lines that will change before rolling back.
   - **One-Click Rollback Action**: When viewing any historical version `v{k} != activeVersion`, the header displays **"Set v{k} as Active Version (Rollback)"**. Clicking opens a confirmation modal requiring an audit `reason` and executes `POST /api/v1/apps/{appId}/policy-bundles/versions/{k}/activate`.
3. **Plain-English to Cedar Studio (`/apps/:appId/studio`)**:
   - Textarea where admins or onboarded app teams describe orgs, roles, users, resources, and actions in plain English and click **Generate Cedar Policy (Preview)**.
   - Calls `POST /api/v1/apps/{appId}/policies/generate` and renders the returned `.cedar` and `.cedarschema` in Monaco with a **`Read-Only Preview — Not Applied`** banner and **`Cedar Compiler Verified`** badge. Users can copy/export the DSL, click **Test Draft in `/explain` Debugger**, or explicitly submit it via **Publish as New Version (`v{N+1}`)**.
4. **Interactive Decision Explain Debugger (`/apps/:appId/explain`)**:
   - Form for `(Principal, Action, Resource, Context)` calling `POST .../authorize/explain`, visually highlighting `MatchedAndPermitted` (green), `MatchedPermitOverriddenByForbid` (amber), and `MatchedForbidAndDenied` (red) policies alongside the JSON tree of the hydrated PIP entity snapshot.

### 7.3 React Admin Component Blueprint (`PolicyVersionHistoryWorkspace.tsx`)

```tsx
import React, { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { DiffEditor, Editor } from "@monaco-editor/react";

interface PolicyVersionSummary {
  version: number;
  isActive: boolean;
  changeNotes: string;
  createdBy: string;
  createdAtUtc: string;
  checksumSha256: string;
}

interface PolicyVersionDetail extends PolicyVersionSummary {
  schema: string;
  policies: string;
}

export const PolicyVersionHistoryWorkspace: React.FC<{ appId: string }> = ({ appId }) => {
  const queryClient = useQueryClient();
  const [selectedVersion, setSelectedVersion] = useState<number | null>(null);
  const [diffWithActive, setDiffWithActive] = useState<boolean>(true);
  const [rollbackReason, setRollbackReason] = useState<string>("");
  const [confirmOpen, setConfirmOpen] = useState<boolean>(false);

  const { data: versions = [] } = useQuery<PolicyVersionSummary[]>({
    queryKey: ["app-versions", appId],
    queryFn: () => fetch(`/api/v1/apps/${appId}/policy-bundles/versions`).then((r) => r.json()),
  });

  const activeSummary = versions.find((v) => v.isActive);
  const targetVer = selectedVersion ?? activeSummary?.version ?? null;

  const { data: activeBundle } = useQuery<PolicyVersionDetail>({
    queryKey: ["app-version-detail", appId, activeSummary?.version],
    enabled: !!activeSummary,
    queryFn: () =>
      fetch(`/api/v1/apps/${appId}/policy-bundles/versions/${activeSummary!.version}`).then((r) => r.json()),
  });

  const { data: selectedBundle } = useQuery<PolicyVersionDetail>({
    queryKey: ["app-version-detail", appId, targetVer],
    enabled: !!targetVer,
    queryFn: () =>
      fetch(`/api/v1/apps/${appId}/policy-bundles/versions/${targetVer}`).then((r) => r.json()),
  });

  const activateMutation = useMutation({
    mutationFn: async (versionToActivate: number) => {
      const res = await fetch(
        `/api/v1/apps/${appId}/policy-bundles/versions/${versionToActivate}/activate`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ reason: rollbackReason }),
        }
      );
      if (!res.ok) throw new Error("Failed to activate policy version");
      return res.json();
    },
    onSuccess: () => {
      setConfirmOpen(false);
      setRollbackReason("");
      queryClient.invalidateQueries({ queryKey: ["app-versions", appId] });
      queryClient.invalidateQueries({ queryKey: ["admin-apps"] });
    },
  });

  const isViewingHistorical =
    selectedBundle && activeSummary && selectedBundle.version !== activeSummary.version;

  return (
    <div className="grid grid-cols-12 h-[calc(100vh-4rem)] divide-x">
      {/* Left Sidebar: API-Managed Immutable Version List */}
      <aside className="col-span-3 overflow-y-auto p-4 space-y-2">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500">
          Policy Version History ({versions.length})
        </h2>
        {versions.map((v) => (
          <button
            key={v.version}
            onClick={() => setSelectedVersion(v.version)}
            className={`w-full text-left p-3 rounded-lg border transition ${
              targetVer === v.version ? "border-blue-600 bg-blue-50/50" : "border-slate-200"
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="font-mono font-bold">v{v.version}</span>
              {v.isActive && (
                <span className="px-2 py-0.5 text-xs font-semibold rounded-full bg-emerald-100 text-emerald-800">
                  ACTIVE
                </span>
              )}
            </div>
            <p className="text-xs text-slate-600 truncate mt-1">{v.changeNotes || "Policy bundle update"}</p>
            <p className="text-[11px] text-slate-400 mt-1">
              {new Date(v.createdAtUtc).toLocaleString()} · {v.createdBy}
            </p>
          </button>
        ))}
      </aside>

      {/* Main Content: Policy Document & Side-by-Side Diff against Active */}
      <main className="col-span-9 flex flex-col">
        <header className="flex items-center justify-between px-6 py-3 border-b bg-slate-50">
          <div>
            <h1 className="text-base font-semibold">
              {isViewingHistorical
                ? `Inspecting Historical Version v${selectedBundle.version} (Active: v${activeSummary.version})`
                : `Active Policy Document (v${activeSummary?.version ?? "-"})`}
            </h1>
          </div>
          <div className="flex items-center gap-3">
            {isViewingHistorical && (
              <>
                <label className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={diffWithActive}
                    onChange={(e) => setDiffWithActive(e.target.checked)}
                  />
                  Diff against Active (v{activeSummary.version})
                </label>
                <button
                  onClick={() => setConfirmOpen(true)}
                  className="px-4 py-1.5 text-sm font-medium text-white bg-amber-600 hover:bg-amber-700 rounded-md"
                >
                  Rollback / Set v{selectedBundle.version} as Active
                </button>
              </>
            )}
          </div>
        </header>

        <div className="flex-1">
          {isViewingHistorical && diffWithActive && activeBundle ? (
            <DiffEditor
              language="cedar"
              original={activeBundle.policies}
              modified={selectedBundle.policies}
              options={{ readOnly: true, renderSideBySide: true, minimap: { enabled: false } }}
            />
          ) : (
            <Editor
              language="cedar"
              value={selectedBundle?.policies ?? ""}
              options={{ readOnly: true, minimap: { enabled: false } }}
            />
          )}
        </div>

        {/* Rollback Confirmation Modal */}
        {confirmOpen && selectedBundle && activeSummary && (
          <div className="fixed inset-0 bg-black/40 flex items-center justify-center p-4 z-50">
            <div className="bg-white rounded-xl max-w-md w-full p-6 space-y-4 shadow-xl">
              <h3 className="text-lg font-bold">
                Activate Policy v{selectedBundle.version} for {appId}?
              </h3>
              <p className="text-sm text-slate-600">
                This will immediately switch live <code>/can</code> and <code>/permissions</code> evaluations
                from <strong>v{activeSummary.version}</strong> to <strong>v{selectedBundle.version}</strong>.
                Version v{activeSummary.version} remains preserved in history.
              </p>
              <textarea
                required
                rows={3}
                value={rollbackReason}
                onChange={(e) => setRollbackReason(e.target.value)}
                placeholder="Mandatory audit reason for activating this version..."
                className="w-full border rounded-md p-2 text-sm"
              />
              <div className="flex justify-end gap-2">
                <button onClick={() => setConfirmOpen(false)} className="px-4 py-2 text-sm border rounded-md">
                  Cancel
                </button>
                <button
                  disabled={!rollbackReason.trim() || activateMutation.isPending}
                  onClick={() => activateMutation.mutate(selectedBundle.version)}
                  className="px-4 py-2 text-sm font-semibold text-white bg-amber-600 rounded-md disabled:opacity-50"
                >
                  {activateMutation.isPending ? "Activating..." : `Confirm Activate v${selectedBundle.version}`}
                </button>
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
};
```

---

## 8. UI 2: Developer Policy Playground Architecture (React SPA)

### 8.1 Purpose & Distinction from Platform Admin Portal
While **UI 1 (`platform-admin-portal`)** serves Platform Administrators governing live application versions and rollbacks across the PaaS, **UI 2 (`ui/policy-playground`)** is a **self-service, zero-persistence Developer Sandbox** built specifically for consuming application developers to author, test, and visually debug Cedar policies before submitting them to `rbac_v3`.

| Dimension | UI 1: Platform Admin Portal (`platform-admin-portal`) | UI 2: Developer Policy Playground (`policy-playground`) |
| :--- | :--- | :--- |
| **Target Persona** | PaaS Platform Administrators & Governance / SecOps | Application Developers & App Architects |
| **Statefulness** | Stateful Control Plane (`GET /versions`, `POST /activate` rollback) | 100% Stateless Sandbox (`POST /api/v1/playground/evaluate`) + Shareable URL State |
| **Primary Inputs** | Registered `AppId` selection & immutable version history (`v1..vN`) | Custom `.cedar` Policy + Optional `.cedarschema` + User Principal, Role(s), Resource & Action |
| **Primary Visualization** | Monaco Side-by-Side Version `DiffEditor` & Rollback Audit Timeline | **Interactive Visual Policy Decision Tree (`@xyflow/react` + Dagre Auto-Layout)** |

### 8.2 Workspace Layout & Decision Tree Visualization Mechanics
The Policy Playground uses a three-pane interactive IDE layout:

```mermaid
flowchart TB
    subgraph Playground["Policy Playground UI (3-Pane Developer Sandbox)"]
        direction LR
        subgraph LeftPane["Pane 1: Cedar Policy & Schema Editor"]
            TemplatePicker["Starter Templates\n(RBAC, ABAC, Folder Hierarchy, NL-to-Cedar Import)"]
            MonacoCedar["Monaco Cedar DSL Editor\n(Live Syntax & Lint Markers)"]
        end

        subgraph CenterPane["Pane 2: Test Request Builder"]
            PrincipalInput["User Principal + Role Chips\n(e.g. User::alice, Roles: [Editor])\n+ Principal JSON Attributes"]
            ResourceInput["Target Resource + Parent Containers\n(e.g. Asset::ast_404, legalHold: true)\n+ Resource JSON Attributes"]
            ActionInput["Action Selector / Input\n(e.g. Action::Edit) + Request Context"]
            RunBtn["Evaluate & Render Decision Tree (Cmd/Ctrl + Enter)"]
        end

        subgraph RightPane["Pane 3: Verdict & Interactive Decision Tree"]
            VerdictBanner["Verdict Banner: ALLOWED (Green) / DENIED (Red)\n+ Resolution Summary & Latency (0.6ms)"]
            GraphCanvas["React Flow (@xyflow/react) Decision Tree Canvas\n- Root Decision Node\n- Forbid Gate vs Permit Gate\n- @id(...) Policy Nodes\n- Principal / Action / Resource / When AST Nodes\n- Highlighted Causal Path Edges"]
            ClauseInspector["Node Inspector Drawer\n(Shows Resolved Left vs Right Attribute Values)"]
        end
    end

    LeftPane --> RunBtn
    CenterPane --> RunBtn
    RunBtn -->|"POST /api/v1/playground/evaluate"| RightPane
```

**How the Visual Decision Tree Communicates "Why" Instantly:**
1. **Color-Coded Causal Path Highlighting**:
   - When an action is **ALLOWED**: Thick emerald-green animated edges trace from `Final Decision: ALLOW` $\rightarrow$ `Permit Gate` $\rightarrow$ the matching `@id("...")` policy $\rightarrow$ its `PrincipalScope` (showing `alice in Role::"Editor"`), `ActionScope`, `ResourceScope`, and satisfied `when` leaf nodes.
   - When an action is **DENIED by `forbid`**: Thick crimson-red animated edges trace from `Final Decision: DENY` $\rightarrow$ `Forbid Gate` $\rightarrow$ the triggered `@id("legal-hold-forbid")` policy $\rightarrow$ `resource.legalHold == true` (`true == true`), while any matched `permit` policy appears in amber (`PERMIT — Overridden by Forbid`) so the developer sees both rules' behavior at once!
   - When an action is **DENIED by Implicit Deny (0 Permits Matched)**: Dashed red causal edges point directly to the **exact failing leaf clause** inside each candidate `permit` policy (for instance, `PrincipalScope: principal in Role::"Publisher" -> FALSE [Actual Roles: Editor]` or `BinaryExpr: principal.departmentId == resource.departmentId -> FALSE ["dept_sales" != "dept_eng"]`).
2. **Bidirectional Editor Hover Sync**: Clicking any `@id("...")` policy node or `when` expression node in the Decision Tree highlights the corresponding lines in the left-hand Monaco Cedar Editor and opens the resolved runtime operand values (`leftValue` vs. `rightValue`).

### 8.3 React Policy Playground Component Blueprint (`PolicyPlaygroundWorkspace.tsx`)

```tsx
import React, { useMemo, useState } from "react";
import Editor from "@monaco-editor/react";
import {
  ReactFlow,
  Background,
  Controls,
  Node,
  Edge,
  Position,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";

export interface DecisionTreeNodeDto {
  nodeId: string;
  nodeType: string;
  label: string;
  operator?: string;
  evaluatedResult: boolean;
  isOnCausalPath: boolean;
  policyId?: string;
  effect?: "Permit" | "Forbid";
  detail?: string;
  resolvedValues?: Record<string, unknown>;
  children?: DecisionTreeNodeDto[];
}

interface PlaygroundResponse {
  allowed: boolean;
  decision: "Allow" | "Deny";
  resolutionOutcome: string;
  evaluationDurationMs: number;
  decisionTree: DecisionTreeNodeDto;
}

/**
 * Converts the hierarchical DecisionTreeNodeDto returned by .NET into positioned React Flow nodes & causal edges.
 */
function buildFlowGraph(root: DecisionTreeNodeDto, finalAllowed: boolean): { nodes: Node[]; edges: Edge[] } {
  const nodes: Node[] = [];
  const edges: Edge[] = [];
  let leafCounter = 0;

  function traverse(node: DecisionTreeNodeDto, depth: number): number {
    const children = node.children ?? [];
    let xPos: number;

    if (children.length === 0) {
      xPos = leafCounter * 280;
      leafCounter += 1;
    } else {
      const childXs = children.map((child) => {
        const childX = traverse(child, depth + 1);
        const causalColor = finalAllowed ? "#059669" : "#dc2626";
        edges.push({
          id: `${node.nodeId}->${child.nodeId}`,
          source: node.nodeId,
          target: child.nodeId,
          animated: child.isOnCausalPath,
          style: {
            stroke: child.isOnCausalPath ? causalColor : "#cbd5e1",
            strokeWidth: child.isOnCausalPath ? 3 : 1.5,
          },
        });
        return childX;
      });
      xPos = (Math.min(...childXs) + Math.max(...childXs)) / 2;
    }

    const borderClass = node.isOnCausalPath
      ? finalAllowed
        ? "2px solid #059669"
        : "2px solid #dc2626"
      : "1px solid #cbd5e1";

    const bgColor = node.isOnCausalPath
      ? finalAllowed
        ? "#ecfdf5"
        : "#fef2f2"
      : node.evaluatedResult
      ? "#fffbeb"
      : "#f8fafc";

    nodes.push({
      id: node.nodeId,
      position: { x: xPos, y: depth * 130 },
      sourcePosition: Position.Bottom,
      targetPosition: Position.Top,
      data: {
        label: (
          <div className="text-left text-xs space-y-1">
            <div className="font-semibold flex items-center justify-between gap-2">
              <span>{node.nodeType}</span>
              <span className={node.evaluatedResult ? "text-emerald-700" : "text-rose-700"}>
                {node.evaluatedResult ? "TRUE" : "FALSE"}
              </span>
            </div>
            <div className="font-mono text-[11px] break-words">{node.label}</div>
            {node.resolvedValues && (
              <div className="text-[10px] text-slate-500 bg-white/80 rounded p-1 font-mono">
                {JSON.stringify(node.resolvedValues)}
              </div>
            )}
          </div>
        ),
      },
      style: {
        width: 250,
        borderRadius: 10,
        padding: 8,
        border: borderClass,
        background: bgColor,
      },
    });

    return xPos;
  }

  traverse(root, 0);
  return { nodes, edges };
}

export const PolicyPlaygroundWorkspace: React.FC = () => {
  const [namespace, setNamespace] = useState("FleetMediaApp");
  const [policies, setPolicies] = useState(
    `@id("editor-dept-edit")\npermit(\n  principal in FleetMediaApp::Role::"Editor",\n  action == FleetMediaApp::Action::"Edit",\n  resource is FleetMediaApp::Asset\n)\nwhen {\n  principal.departmentId == resource.departmentId\n};\n\n@id("legal-hold-forbid")\nforbid(\n  principal,\n  action == FleetMediaApp::Action::"Edit",\n  resource is FleetMediaApp::Asset\n)\nwhen {\n  resource.legalHold == true\n};`
  );
  const [principalId, setPrincipalId] = useState("alice");
  const [rolesCsv, setRolesCsv] = useState("Editor");
  const [principalAttrs, setPrincipalAttrs] = useState('{"departmentId": "dept_eng"}');
  const [resourceType, setResourceType] = useState("Asset");
  const [resourceId, setResourceId] = useState("ast_404");
  const [resourceAttrs, setResourceAttrs] = useState('{"departmentId": "dept_eng", "legalHold": true}');
  const [action, setAction] = useState("Edit");
  const [result, setResult] = useState<PlaygroundResponse | null>(null);

  const runEvaluation = async () => {
    const res = await fetch("/api/v1/playground/evaluate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        namespace,
        policies,
        principal: {
          type: "User",
          id: principalId,
          roles: rolesCsv.split(",").map((r) => r.trim()).filter(Boolean),
          attributes: JSON.parse(principalAttrs || "{}"),
        },
        action,
        resource: {
          type: resourceType,
          id: resourceId,
          attributes: JSON.parse(resourceAttrs || "{}"),
        },
      }),
    });
    setResult(await res.json());
  };

  const graph = useMemo(
    () => (result ? buildFlowGraph(result.decisionTree, result.allowed) : { nodes: [], edges: [] }),
    [result]
  );

  return (
    <div className="grid grid-cols-12 h-screen divide-x">
      {/* Pane 1: Cedar Policy Editor */}
      <section className="col-span-4 flex flex-col">
        <div className="px-4 py-2.5 border-b bg-slate-50 flex items-center justify-between">
          <span className="font-semibold text-sm">1. Cedar Policy Document</span>
          <input
            value={namespace}
            onChange={(e) => setNamespace(e.target.value)}
            className="border rounded px-2 py-0.5 text-xs font-mono"
            placeholder="Namespace"
          />
        </div>
        <div className="flex-1">
          <Editor language="cedar" value={policies} onChange={(v) => setPolicies(v ?? "")} />
        </div>
      </section>

      {/* Pane 2: Principal, Role, Resource & Action Inputs */}
      <section className="col-span-3 p-4 space-y-4 overflow-y-auto bg-white">
        <h2 className="font-semibold text-sm border-b pb-2">2. Principal, Role & Resource</h2>
        <div className="space-y-2">
          <label className="block text-xs font-medium">User Principal ID</label>
          <input value={principalId} onChange={(e) => setPrincipalId(e.target.value)} className="w-full border rounded px-2 py-1 text-sm font-mono" />
          <label className="block text-xs font-medium">Assigned Roles (comma-separated)</label>
          <input value={rolesCsv} onChange={(e) => setRolesCsv(e.target.value)} className="w-full border rounded px-2 py-1 text-sm font-mono" />
          <label className="block text-xs font-medium">Principal Attributes (JSON)</label>
          <textarea rows={2} value={principalAttrs} onChange={(e) => setPrincipalAttrs(e.target.value)} className="w-full border rounded p-1.5 text-xs font-mono" />
        </div>

        <div className="space-y-2 pt-2 border-t">
          <label className="block text-xs font-medium">Resource Type & ID</label>
          <div className="grid grid-cols-2 gap-2">
            <input value={resourceType} onChange={(e) => setResourceType(e.target.value)} className="border rounded px-2 py-1 text-sm font-mono" />
            <input value={resourceId} onChange={(e) => setResourceId(e.target.value)} className="border rounded px-2 py-1 text-sm font-mono" />
          </div>
          <label className="block text-xs font-medium">Resource Attributes (JSON)</label>
          <textarea rows={3} value={resourceAttrs} onChange={(e) => setResourceAttrs(e.target.value)} className="w-full border rounded p-1.5 text-xs font-mono" />
        </div>

        <div className="space-y-2 pt-2 border-t">
          <label className="block text-xs font-medium">Action to Test</label>
          <input value={action} onChange={(e) => setAction(e.target.value)} className="w-full border rounded px-2 py-1 text-sm font-mono" />
        </div>

        <button
          onClick={runEvaluation}
          className="w-full py-2 text-sm font-semibold text-white bg-indigo-600 hover:bg-indigo-700 rounded-lg shadow"
        >
          Evaluate & Show Decision Tree
        </button>
      </section>

      {/* Pane 3: Allow/Deny Verdict & Interactive Decision Tree */}
      <section className="col-span-5 flex flex-col bg-slate-50">
        <div className="px-4 py-3 border-b bg-white flex items-center justify-between">
          <span className="font-semibold text-sm">3. Policy Decision Tree</span>
          {result && (
            <span
              className={`px-3 py-1 rounded-full text-xs font-bold ${
                result.allowed ? "bg-emerald-100 text-emerald-800" : "bg-rose-100 text-rose-800"
              }`}
            >
              {result.allowed ? "ALLOWED" : "DENIED"} · {result.resolutionOutcome} ({result.evaluationDurationMs.toFixed(2)} ms)
            </span>
          )}
        </div>
        <div className="flex-1">
          {result ? (
            <ReactFlow nodes={graph.nodes} edges={graph.edges} fitView>
              <Background />
              <Controls />
            </ReactFlow>
          ) : (
            <div className="h-full flex items-center justify-center text-sm text-slate-400">
              Click "Evaluate & Show Decision Tree" to visualize the causal policy evaluation graph.
            </div>
          )}
        </div>
      </section>
    </div>
  );
};
```

---

## 9. PostgreSQL Data Model (Multi-Tenant Control Plane, Versioning & PIP Store)

```sql
-- 1. Registered Tenant Applications (API owns both active_version and latest_version)
CREATE TABLE apps (
    app_id              TEXT PRIMARY KEY,
    namespace           TEXT NOT NULL UNIQUE,
    display_name        TEXT NOT NULL,
    engine_type         TEXT NOT NULL DEFAULT 'cedar', -- 'cedar' | 'spicedb'
    active_version      BIGINT NOT NULL DEFAULT 0,     -- Currently serving /can & /permissions
    latest_version      BIGINT NOT NULL DEFAULT 0,     -- Monotonic high-water mark (v1..vN)
    created_at_utc      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at_utc      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Immutable Server-Versioned Policy Bundles (Never overwritten or deleted on rollback)
CREATE TABLE policy_bundle_versions (
    app_id              TEXT NOT NULL REFERENCES apps(app_id),
    version             BIGINT NOT NULL,               -- Allocated atomically as (latest_version + 1)
    schema_source       TEXT NOT NULL,
    schema_json         JSONB NOT NULL,                -- Normalized Cedar JSON Schema for fast action indexing
    policies_source     TEXT NOT NULL,                 -- Raw .cedar DSL submitted by tenant
    change_notes        TEXT NULL,
    checksum_sha256     TEXT NOT NULL,
    created_by          TEXT NOT NULL,
    created_at_utc      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (app_id, version)
);

-- 3. Immutable Version Activation & Rollback Audit Trail
CREATE TABLE policy_activation_history (
    activation_id       BIGSERIAL PRIMARY KEY,
    app_id              TEXT NOT NULL REFERENCES apps(app_id),
    from_version        BIGINT NOT NULL,
    to_version          BIGINT NOT NULL,
    action_type         TEXT NOT NULL,                 -- 'Publish' | 'Rollback' | 'RollForward'
    reason              TEXT NOT NULL,
    acted_by            TEXT NOT NULL,
    acted_at_utc        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_policy_activation_app_time ON policy_activation_history (app_id, acted_at_utc DESC);

-- 4. Unified PIP Entity Store (Users, ServicePrincipals, ExternalApps, Synced Assets & Containers)
CREATE TABLE authz_entities (
    app_id              TEXT NOT NULL,
    entity_type         TEXT NOT NULL,       -- e.g., 'User', 'ServicePrincipal', 'ExternalApp', 'Asset', 'Folder'
    entity_id           TEXT NOT NULL,
    parent_refs         JSONB NOT NULL DEFAULT '[]'::jsonb, -- [{"type":"Folder","id":"f_1"}]
    attributes          JSONB NOT NULL DEFAULT '{}'::jsonb, -- Arbitrary ABAC attributes
    revision            BIGINT NOT NULL DEFAULT 1,
    updated_at_utc      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (app_id, entity_type, entity_id)
) PARTITION BY HASH (app_id);

CREATE INDEX idx_authz_entities_parents ON authz_entities USING GIN (parent_refs);

-- 5. Permanent & Short-Lived Temporary (JIT) Role Grants (Supports Users & Non-User Principals)
CREATE TABLE principal_role_grants (
    grant_id            TEXT PRIMARY KEY,
    app_id              TEXT NOT NULL REFERENCES apps(app_id),
    principal_type      TEXT NOT NULL,       -- 'User' | 'Operator' | 'ServicePrincipal' | 'ExternalApp'
    principal_id        TEXT NOT NULL,
    role_id             TEXT NOT NULL,       -- e.g., 'Editor', 'EmergencyReleaseApprover', 'CrossAppAnalytics'
    grant_type          TEXT NOT NULL,       -- 'Permanent' | 'Temporary'
    status              TEXT NOT NULL DEFAULT 'Active', -- 'Active' | 'Expired' | 'Revoked'
    valid_from_utc      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at_utc      TIMESTAMPTZ NULL,    -- Mandatory when grant_type = 'Temporary'
    reason              TEXT NULL,
    granted_by          TEXT NOT NULL,
    updated_at_utc      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_temp_role_expiry CHECK (
        (grant_type = 'Permanent' AND expires_at_utc IS NULL) OR
        (grant_type = 'Temporary' AND expires_at_utc IS NOT NULL AND expires_at_utc > valid_from_utc)
    )
);

CREATE INDEX idx_role_grants_lookup
    ON principal_role_grants (app_id, principal_type, principal_id)
    WHERE status = 'Active';

CREATE INDEX idx_role_grants_active_expiry
    ON principal_role_grants (expires_at_utc)
    WHERE status = 'Active' AND expires_at_utc IS NOT NULL;

-- 6. Registered Cross-App (M2M) Client Mapping (Binds OAuth2 client_id / mTLS subject -> Target App Principal)
CREATE TABLE app_m2m_clients (
    target_app_id       TEXT NOT NULL REFERENCES apps(app_id),
    oauth_client_id     TEXT NOT NULL,       -- Caller JWT 'azp'/'client_id' or SPIFFE ID
    principal_type      TEXT NOT NULL DEFAULT 'ExternalApp',
    principal_id        TEXT NOT NULL,       -- e.g., 'app_analytics_02'
    enabled             BOOLEAN NOT NULL DEFAULT true,
    created_at_utc      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (target_app_id, oauth_client_id)
);

-- Enforce strict tenant isolation via PostgreSQL Row-Level Security
ALTER TABLE authz_entities ENABLE ROW LEVEL SECURITY;
ALTER TABLE principal_role_grants ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant_entity_isolation ON authz_entities
    USING (app_id = current_setting('app.current_app_id', true));

CREATE POLICY tenant_role_grants_isolation ON principal_role_grants
    USING (app_id = current_setting('app.current_app_id', true));
```

**Recursive Ancestor Hydration Query (Single-Roundtrip Dapper Query on Cache Miss):**
When an Asset sits inside nested Folders (`Asset -> SubFolder -> RootFolder -> Portfolio`), PostgreSQL resolves the entire ancestor graph (capped at max depth 15 to prevent cycles) in a single indexed `WITH RECURSIVE` CTE and caches the flattened `EntitySlice` in `HybridCache` keyed by `slice:{appId}:{entityType}:{entityId}`.

---

## 10. Security, Consistency, & Operational Guardrails

### 10.1 Cache Consistency, Instant Rollback & Immediate Revocation
A common concern with caching PIP entities and compiled policies is stale permissions right after a rollback, role revocation, or policy change. Our architecture enforces **bounded millisecond eventual consistency with optional read-your-writes consistency**:
1. **Policy Publish & Rollback Propagation**: Both `POST /policy-bundles` and `POST /policy-bundles/versions/{version}/activate` broadcast on Redis Pub/Sub channel `authz:active-version-changed`. All .NET replicas swap the active `CompiledTenantPolicyBundle` pointer for `AppId` within **< 50 ms** (keeping recent historical `CompiledTenantPolicyBundle` versions warm in an LRU cache makes rollback literally a zero-compile pointer swap!).
2. **Role / Attribute Mutations**: `PUT /entities` and Asset Event Consumers call `HybridCache.RemoveAsync` (which evicts local L1 memory and broadcasts L1 eviction across replicas via Redis invalidation notifications).
3. **Consistency Token Header (`X-Authz-Min-Revision`)**: Mutation APIs return an `etag`/`revision` watermark. If a caller passes `X-Authz-Consistent: true` (or `minRevision`) on `/can`, the PIP Hydrator bypasses L1 cache if the cached revision is older than `minRevision`—providing Zanzibar-like **ZedToken** freshness semantics when needed!

### 10.2 Noisy-Neighbor, LLM Authoring & Untrusted DSL Sandboxing
Because external/internal application teams submit arbitrary DSL files and natural-language generation prompts, the Control Plane enforces strict quotas per `AppId`:
- **Schema & Policy Quotas**: Max 256 KB `.cedar` bundle size, max 500 policies per app, max 100 actions per resource type, max ancestor hierarchy depth of 15.
- **NL-to-Cedar & Playground Rate Limiting**: `POST .../policies/generate` and `POST /api/v1/playground/evaluate` are governed by dedicated token-bucket rate limits, enforce payload/prompt length caps, and **never** execute write transactions against the database.
- **Guaranteed Termination**: Unlike OPA/Rego or Turing-complete scripting engines, Cedar has **no loops or recursion**—every policy evaluation is mathematically guaranteed to terminate in bounded linear time relative to AST size and entity slice size.
- **Process Isolation Option**: `MonoCloud.Cedar` runs in-process via native Rust FFI (fastest: `< 0.5 ms`, battle-tested memory-safe Rust core). If corporate security policy prohibits native FFI libraries inside managed .NET API processes, the exact same `IAuthorizationEngine` interface can call a localhost Unix-domain-socket Rust **`cedar-agent` sidecar** container in the same Kubernetes Pod (~0.8 ms loopback overhead).

### 10.3 Auditability & Compliance
Every `/can` (and optionally `/permissions`) decision writes a lightweight `AuditDecisionRecord` (`Timestamp`, `AppId`, `PolicyVersion`, `Principal`, `Action`, `Resource`, `Allowed`, `DeterminingPolicyIds`, `CorrelationId`) to a bounded `System.Threading.Channels.Channel<AuditDecisionRecord>`. Background workers batch-insert records via `NpgsqlBinaryImporter` (`COPY`) into time-partitioned PostgreSQL tables or ship them via OpenTelemetry Logs to SIEM/ClickHouse without adding latency to the HTTP response.

---

## 11. Clustered Deployment Architecture (Kubernetes & Docker Compose for HA & Scale)

### 11.1 Workload Separation & Zero-Sticky-Session Clustering Principles
To guarantee sub-millisecond `/can` and `/permissions` SLAs even while administrators compile large policy bundles, invoke LLM policy generation, or process bursts of External Application entity events, the runtime splits into **three independently scalable stateless .NET workloads**, **two static React SPA workloads**, and an **HA stateful backing tier**:

1. **Zero Sticky Sessions Required**: Every `authz-pdp-api` pod holds an identical in-memory `ConcurrentDictionary<AppId, CompiledTenantPolicyBundle>`. On pod startup (`IHostedLifecycleService.StartingAsync`), a new pod pre-warms active policy bundles from PostgreSQL *before* its Kubernetes `/healthz/ready` probe turns green—meaning newly scaled pods serve traffic with **zero cold-start compilation jitter**.
2. **Cluster-Wide Synchronized Policy & Entity Cache**: Redis Sentinel/Cluster acts as both L2 `HybridCache` and a fan-out Pub/Sub bus (`authz:active-version-changed` + L1 eviction notifications). As a defense-in-depth fallback against transient Redis pub/sub disconnects, each PDP pod also runs a lightweight 15-second watermark check (`SELECT app_id, active_version FROM apps`) against PostgreSQL read replicas.
3. **Lock-Free Multi-Replica Workers**: Multiple `authz-worker` pods run concurrently for high availability:
   - `AssetEventConsumer` scales horizontally via **Kafka Consumer Group partitions** (or RabbitMQ competing consumers).
   - `TemporaryRoleExpiryWorker` uses `FOR UPDATE SKIP LOCKED` (`LIMIT 500`) in PostgreSQL so N worker replicas safely claim disjoint expired batches with **no leader-election single point of failure**.
4. **HTTP/2 gRPC Load Balancing in Kubernetes**: Standard Kubernetes `ClusterIP` Services load-balance at L4 (TCP connection), which pins persistent HTTP/2 gRPC streams to a single pod. Internal External Applications & PaaS Services connect via a **Headless Service (`authz-pdp-grpc-headless`, `clusterIP: None`)** using `Grpc.Net.Client`'s built-in `dns:///authz-pdp-grpc-headless:8081` round-robin balancer (or Envoy/Linkerd L7 mesh) so RPCs fan out evenly across every `authz-pdp-api` pod.

---

### 11.2 Kubernetes HA Topology (Pods, Deployments, StatefulSets & Services)

```mermaid
flowchart TB
    subgraph External["External & Platform Traffic"]
        ExtDevs["App Admins & Developers\n(HTTPS)"]
        PeerApps["Registered PaaS Apps\n(REST / HTTPS)"]
        AssetCluster["External App & PaaS Service Pods\n(Internal High-Throughput gRPC)"]
    end

    subgraph K8s["Kubernetes Cluster (Namespace: platform-authz, Multi-AZ)"]
        Ingress["Gateway API / Ingress Controller\n(Envoy / NGINX, TLS Termination & Path Routing)"]

        subgraph UIPods["Frontend Tier (Stateless NGINX Unprivileged)"]
            AdminSvc["Service: authz-admin-ui-svc\n(ClusterIP :8080)"] --> AdminPod["Deployment: authz-admin-portal\n(2 Replicas across AZs)"]
            PlaySvc["Service: authz-playground-ui-svc\n(ClusterIP :8080)"] --> PlayPod["Deployment: authz-policy-playground\n(2 Replicas across AZs)"]
        end

        subgraph ComputeTier[".NET Stateless Compute Tier (Multi-AZ + PDB)"]
            PdpSvc["Service: authz-pdp-svc (ClusterIP :8080)\n+ authz-pdp-grpc-headless (:8081)"]
            PdpPods["Deployment: authz-pdp-api\n(HPA: 3..30 Replicas)\n/can, /permissions, /explain, /playground"]

            CtrlSvc["Service: authz-control-svc\n(ClusterIP :8080)"]
            CtrlPods["Deployment: authz-control-api\n(HPA: 2..6 Replicas)\n/policy-bundles, /activate, /entities, /generate"]

            WorkerPods["Deployment: authz-worker\n(KEDA / HPA: 2..10 Replicas)\nAssetEventConsumer, RoleExpiryReaper, AuditSink"]
        end

        subgraph DataTier["Backing Infrastructure (Optional In-Chart OR Existing External BYO Services)"]
            PgPool["PostgreSQL Endpoint (In-Chart CNPG OR External RDS/CloudSQL/PG)\nvia externalPostgresql / existingSecret"]
            RedisSvc["Redis Endpoint (In-Chart StatefulSet OR External ElastiCache/Redis)\nvia externalRedis / existingSecret"]
            KafkaSvc[["Apache Kafka Endpoint (Optional: In-Chart Strimzi OR External MSK/Confluent/Kafka)\nvia externalKafka / existingSecret"]]
        end
    end

    ExtDevs --> Ingress
    PeerApps --> Ingress
    Ingress -->|"admin.authz.*"| AdminSvc
    Ingress -->|"playground.authz.*"| PlaySvc
    Ingress -->|"/api/v1/apps/*/authorize/*\n/api/v1/playground/*"| PdpSvc
    Ingress -->|"/api/v1/admin/*, /policy-bundles*\n/entities*, /policies/generate"| CtrlSvc

    AssetCluster -->|"dns:///authz-pdp-grpc-headless:8081\n(Client-Side Round-Robin gRPC)"| PdpSvc
    PdpSvc --> PdpPods
    CtrlSvc --> CtrlPods

    PdpPods -->|"Cache Miss Reads (RO)"| PgPool
    CtrlPods -->|"Transactional Writes (RW)"| PgPool
    WorkerPods -->|"Projections & Expiry Reaper (RW)"| PgPool

    PdpPods <-->|"L2 Cache + Subscribe ActiveVersion"| RedisSvc
    CtrlPods -->|"Evict + Publish ActiveVersion"| RedisSvc
    WorkerPods -->|"Evict Updated Entities"| RedisSvc

    KafkaSvc -.->|"Optional (when assetEventSync.enabled=true)"| WorkerPods
```

---

### 11.3 Complete Inventory of Kubernetes Workloads & Services

| Workload / K8s Kind | Name | Provisioned By Chart? | Replicas & Scaling | Exposed K8s `Service`(s) | Responsibilities & External BYO Behavior |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Deployment** | `authz-pdp-api` | **Always (Core)** | **3 – 30 pods** (`HPA` @ 65% CPU) | `authz-pdp-svc` (`:8080`)<br/>`authz-pdp-grpc-headless` (`:8081`) | Hot-path PDP (`/can`, `/permissions`, `/explain`, `/playground`). Connects to either in-chart or external PG/Redis via Helm secret resolvers. |
| **Deployment** | `authz-control-api` | **Always (Core)** | **2 – 6 pods** (`HPA` @ 70% CPU) | `authz-control-svc` (`:8080`) | Control Plane (`/policy-bundles`, `/activate`, `/entities`, `/temporary-roles`, `/admin/*`, `/policies/generate`). |
| **Deployment** | `authz-worker` | **Always (Core)** | **2 – 10 pods** (`HPA` / KEDA) | `authz-worker-metrics` (`:9090`) | Runs `TemporaryRoleExpiryWorker` & `AuditSinkWorker`; conditionally starts `AssetEventConsumer` only when `kafka.enabled` or `externalKafka.enabled` is `true`. |
| **Deployment** | `authz-admin-portal` | **Optional (`adminUi.enabled`)** | **2 – 4 pods** | `authz-admin-ui-svc` (`:8080`) | Serves **UI 1** (`platform-admin-portal` React SPA) via unprivileged `alpine-slim` NGINX. |
| **Deployment** | `authz-policy-playground` | **Optional (`playgroundUi.enabled`)** | **2 – 4 pods** | `authz-playground-ui-svc` (`:8080`) | Serves **UI 2** (`policy-playground` React SPA) via unprivileged `alpine-slim` NGINX. |
| **Deployment** | `authz-docs-site` | **Optional (`docsSite.enabled`)** | **1 – 2 pods** | `authz-docs-svc` (`:8080`) | Serves the **Docusaurus v3 Documentation Portal** (Developer Integration & Cloud Admin tracks). |
| **PostgreSQL** | `authz-postgres` | **Optional (`postgresql.enabled`)** | **3 pods** (if in-chart) or **0 pods** (if BYO) | `authz-pgbouncer-rw` / `-ro` *(skipped if external)* | Defaults to `postgresql.enabled: false` in production so enterprises wire existing RDS, CloudSQL, Azure Postgres, or shared CNPG clusters via `externalPostgresql`. |
| **Redis** | `authz-redis` | **Optional (`redis.enabled`)** | **3 pods** (if in-chart) or **0 pods** (if BYO / disabled) | `authz-redis-svc` *(skipped if external)* | Set `redis.enabled: false` + `externalRedis.*` to use existing ElastiCache / Managed Redis—or disable Redis entirely to fall back to L1 memory + PG watermark polling! |
| **Apache Kafka** | `authz-kafka` | **Optional (`kafka.enabled`)** | **3 pods** (if in-chart) or **0 pods** (if BYO / disabled) | `authz-kafka-bootstrap` *(skipped if external)* | Set `kafka.enabled: false` + `externalKafka.*` to connect to an existing platform Kafka cluster (MSK, Confluent, Strimzi)—or omit Kafka completely if apps push entities via REST (`PUT /entities`). |

---

### 11.4 Distroless Chiseled Container Optimization & Kubernetes Manifest Blueprint

#### Container Size Optimization Strategy (`.NET 10`)
Rather than using full OS images (~240 MB) or untrimmed `aspnet:10.0-noble-chiseled` (~115 MB), both `authz-api` and `authz-worker` multi-stage `Dockerfile`s build onto **`mcr.microsoft.com/dotnet/runtime-deps:10.0-noble-chiseled` (~16 MB base)**:
1. **Invariant Globalization (`InvariantGlobalization=true`)**: Removes ~28 MB of `libicu` binaries.
2. **Explicit Target-RID Pruning + `strip --strip-unneeded`**: Strips unused cross-OS (`win-*`, `osx-*`) native Rust binaries from `MonoCloud.Cedar` and debug symbols from `.so` files.
3. **Isolated `librdkafka`**: `Confluent.Kafka` is isolated inside `Platform.Authz.Messaging.Kafka` (referenced *only* by `Platform.Authz.Worker`), keeping ~18 MB of `librdkafka` native binaries out of API pods.
4. **Partial IL Trimming + Compressed Single-File**: Uses `PublishTrimmed=true` (`TrimMode=partial`), `PublishSingleFile=true`, `EnableCompressionInSingleFile=true`, and `IncludeNativeLibrariesForSelfExtract=false` (zero `/tmp` extraction on read-only rootfs pods).
5. **Zero-`curl` Built-In `--healthcheck` Mode**: Self-probes `/healthz/ready` (or worker heartbeat) with exit code `0`/`1` so zero shell or `curl` layers are installed.

#### Kubernetes Deployment Blueprint (`deploy/helm/rbac-v3`)

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: authz-pdp-api
  namespace: platform-authz
spec:
  replicas: 3
  strategy:
    type: RollingUpdate
    rollingUpdate:
      maxSurge: 2
      maxUnavailable: 0
  selector:
    matchLabels:
      app.kubernetes.io/name: authz-pdp-api
  template:
    metadata:
      labels:
        app.kubernetes.io/name: authz-pdp-api
    spec:
      topologySpreadConstraints:
        - maxSkew: 1
          topologyKey: topology.kubernetes.io/zone
          whenUnsatisfiable: ScheduleAnyway
          labelSelector:
            matchLabels:
              app.kubernetes.io/name: authz-pdp-api
      securityContext:
        runAsNonRoot: true
        runAsUser: 1654 # standard Microsoft .NET chiseled non-root UID
      containers:
        - name: pdp-api
          image: registry.platform.internal/rbac-v3/authz-api:1.0.0
          env:
            - name: AUTHZ_SERVER_ROLE
              value: "DataPlane"
            - name: ASPNETCORE_URLS
              value: "http://+:8080;http://+:8081"
            - name: ConnectionStrings__PostgresReadOnly
              valueFrom:
                secretKeyRef:
                  name: {{ include "rbac-v3.postgresSecretName" . }}
                  key: {{ include "rbac-v3.postgresRoSecretKey" . }}
            {{- if or .Values.redis.enabled .Values.externalRedis.enabled }}
            - name: ConnectionStrings__Redis
              valueFrom:
                secretKeyRef:
                  name: {{ include "rbac-v3.redisSecretName" . }}
                  key: {{ include "rbac-v3.redisSecretKey" . }}
            {{- end }}
          ports:
            - name: http
              containerPort: 8080
            - name: grpc
              containerPort: 8081
          readinessProbe:
            httpGet:
              path: /healthz/ready # Turns 200 OK only after active PolicyBundles are pre-warmed
              port: 8080
            initialDelaySeconds: 3
            periodSeconds: 5
          livenessProbe:
            httpGet:
              path: /healthz/live
              port: 8080
            periodSeconds: 10
          resources:
            requests:
              cpu: "500m"
              memory: "512Mi"
            limits:
              cpu: "2000m"
              memory: "1Gi"
---
apiVersion: v1
kind: Service
metadata:
  name: authz-pdp-svc
  namespace: platform-authz
spec:
  type: ClusterIP
  selector:
    app.kubernetes.io/name: authz-pdp-api
  ports:
    - name: http
      port: 8080
      targetPort: http
---
# Headless Service for even L7 client-side gRPC round-robin balancing from External Applications & PaaS Services
apiVersion: v1
kind: Service
metadata:
  name: authz-pdp-grpc-headless
  namespace: platform-authz
spec:
  clusterIP: None
  selector:
    app.kubernetes.io/name: authz-pdp-api
  ports:
    - name: grpc
      port: 8081
      targetPort: grpc
---
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: authz-pdp-hpa
  namespace: platform-authz
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: authz-pdp-api
  minReplicas: 3
  maxReplicas: 30
  metrics:
    - type: Resource
      resource:
        name: cpu
        target:
          type: Utilization
          averageUtilization: 65
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: authz-pdp-pdb
  namespace: platform-authz
spec:
  minAvailable: 2
  selector:
    matchLabels:
      app.kubernetes.io/name: authz-pdp-api
```

---

### 11.5 Helm Chart Design: Optional In-Chart vs. Bring-Your-Own Infrastructure (`deploy/helm/rbac-v3`)
In enterprise Kubernetes environments, PostgreSQL, Redis, and Apache Kafka are almost always **pre-existing platform/cloud services** (e.g., AWS RDS/ElastiCache/MSK, Azure Database/Managed Redis/Event Hubs Kafka, GCP CloudSQL/Memorystore, or shared in-cluster Operators).

The `rbac-v3` Helm chart decouples the `.NET` and React application pods from backing infrastructure via conditional subchart flags (`postgresql.enabled`, `redis.enabled`, `kafka.enabled`) and `external*` + `existingSecret` bindings:

#### 1. `Chart.yaml` (Conditional Subchart Dependencies)
```yaml
apiVersion: v2
name: rbac-v3
description: Multi-Tenant Cedar Authorization Service (.NET) & Admin/Playground UIs
type: application
version: 1.0.0
appVersion: "1.0.0"

dependencies:
  # All infrastructure subcharts are strictly optional and disabled cleanly when using existing infra
  - name: postgresql
    version: "16.x.x"
    repository: "https://charts.bitnami.com/bitnami"
    condition: postgresql.enabled
  - name: redis
    version: "20.x.x"
    repository: "https://charts.bitnami.com/bitnami"
    condition: redis.enabled
  - name: kafka
    version: "31.x.x"
    repository: "https://charts.bitnami.com/bitnami"
    condition: kafka.enabled
```

#### 2. `values.yaml` (Production BYO Infrastructure Configuration)
```yaml
# Core .NET & React Workloads
pdpApi:
  replicaCount: 3
  autoscaling: { enabled: true, minReplicas: 3, maxReplicas: 30, targetCPUUtilizationPercentage: 65 }

controlApi:
  replicaCount: 2
  autoscaling: { enabled: true, minReplicas: 2, maxReplicas: 6, targetCPUUtilizationPercentage: 70 }

worker:
  replicaCount: 2

adminUi:
  enabled: true
  replicaCount: 2

playgroundUi:
  enabled: true
  replicaCount: 2

# ---------------------------------------------------------------------------
# 1. PostgreSQL: In-Chart Disabled -> Connect to Existing Enterprise Postgres
# ---------------------------------------------------------------------------
postgresql:
  enabled: false # Set true ONLY for ephemeral dev/preview clusters

externalPostgresql:
  readWriteHost: "pg-rw.platform-db.svc.cluster.local" # Or AWS RDS / CloudSQL FQDN
  readOnlyHost: "pg-ro.platform-db.svc.cluster.local"
  port: 5432
  database: "rbac_v3"
  sslMode: "Require"
  # Reference a pre-existing Kubernetes Secret managed by ExternalSecrets / Vault
  existingSecret: "platform-existing-postgres-creds"
  readWriteConnectionKey: "connection-string-rw"
  readOnlyConnectionKey: "connection-string-ro"

# ---------------------------------------------------------------------------
# 2. Redis: Optional! In-Chart Disabled -> Connect to Existing Redis (or omit)
# ---------------------------------------------------------------------------
redis:
  enabled: false # Set true ONLY if Helm should spin up a dedicated Redis StatefulSet

externalRedis:
  enabled: true  # Set false to run without Redis (falls back to L1 Memory + PG watermark polling)
  endpoints: "clustercfg.platform-redis.cache.amazonaws.com:6379"
  useTls: true
  channelPrefix: "rbac_v3:" # Isolates Pub/Sub & L2 keys when sharing an existing Redis cluster!
  existingSecret: "platform-existing-redis-creds"
  connectionStringKey: "redis-connection"

# ---------------------------------------------------------------------------
# 3. Apache Kafka: Optional! In-Chart Disabled -> Connect to Existing Kafka (or omit)
# ---------------------------------------------------------------------------
kafka:
  enabled: false # Set true ONLY if Helm should deploy an in-chart KRaft Kafka cluster

externalKafka:
  enabled: true  # Set false if an external application pushes entities via REST instead of Kafka events
  bootstrapServers: "kafka-bootstrap.platform-messaging.svc.cluster.local:9092"
  topicAssetEvents: "platform.entities.lifecycle.v1"
  consumerGroupId: "rbac-v3-asset-projector"
  securityProtocol: "SASL_SSL" # PLAINTEXT | SSL | SASL_SSL
  saslMechanism: "SCRAM-SHA-512"
  existingSecret: "platform-existing-kafka-sasl"
  saslUsernameKey: "username"
  saslPasswordKey: "password"

# ---------------------------------------------------------------------------
# 4. Optional Enterprise LLM Endpoint (for POST .../policies/generate)
# ---------------------------------------------------------------------------
aiAuthoring:
  enabled: true # Set false in air-gapped environments to disable /policies/generate cleanly
  provider: "AzureOpenAI" # AzureOpenAI | GoogleGemini | OpenAI | Bedrock
  endpoint: "https://platform-ai-gateway.internal/v1"
  modelId: "gpt-4o"
  existingSecret: "platform-existing-llm-creds"
  apiKeySecretKey: "api-key"
```

#### 3. `templates/_helpers.tpl` (Transparent Endpoint & Secret Resolution)
```gotmpl
{{/*
Resolves the Secret name holding PostgreSQL RW/RO connection strings:
Uses the user's pre-existing K8s Secret if provided; otherwise generates a chart-managed Secret
pointing either to the bundled subchart service or to externalPostgresql host/port values.
*/}}
{{- define "rbac-v3.postgresSecretName" -}}
{{- if and (not .Values.postgresql.enabled) .Values.externalPostgresql.existingSecret -}}
  {{- .Values.externalPostgresql.existingSecret -}}
{{- else -}}
  {{- printf "%s-db-conn" (include "rbac-v3.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "rbac-v3.redisSecretName" -}}
{{- if and (not .Values.redis.enabled) .Values.externalRedis.existingSecret -}}
  {{- .Values.externalRedis.existingSecret -}}
{{- else -}}
  {{- printf "%s-redis-conn" (include "rbac-v3.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "rbac-v3.kafkaBootstrapServers" -}}
{{- if .Values.kafka.enabled -}}
  {{- printf "%s-kafka:9092" .Release.Name -}}
{{- else if .Values.externalKafka.enabled -}}
  {{- .Values.externalKafka.bootstrapServers -}}
{{- end -}}
{{- end -}}
```

> [!TIP]
> **Shared Multi-Service Infrastructure Hygiene:** Notice `externalRedis.channelPrefix: "rbac_v3:"` and `externalKafka.consumerGroupId: "rbac-v3-asset-projector"`. When plugging `rbac_v3` into an **already-existing shared platform Redis and Kafka cluster**, prefixing all `HybridCache` keys, Pub/Sub channels, and Kafka consumer groups guarantees zero key or topic collisions with other platform microservices sharing that infrastructure!

---

### 11.6 Clustered Docker Compose Topology (`deploy/docker-compose/docker-compose.cluster.yml`)
For local cluster validation, staging environments, or single-host / Swarm edge deployments, the exact same multi-replica architecture runs under Docker Compose using `deploy.replicas` behind an **Envoy / NGINX reverse-proxy gateway** (leveraging Docker's embedded DNS round-robin across scaled containers):

```yaml
name: rbac-v3-cluster

services:
  # 1. Edge Reverse Proxy & L7 HTTP/gRPC Load Balancer
  gateway:
    image: envoyproxy/envoy:v1.31-latest
    ports:
      - "8080:8080"   # Unified REST Gateway (/api/v1/*)
      - "8081:8081"   # Internal L7 Load-Balanced gRPC Endpoint
      - "3000:3000"   # UI 1: Platform Admin Portal
      - "3001:3001"   # UI 2: Policy Playground
    volumes:
      - ./envoy.yaml:/etc/envoy/envoy.yaml:ro
    depends_on:
      authz-pdp-api:
        condition: service_healthy
      authz-control-api:
        condition: service_healthy
    restart: unless-stopped

  # 2. Clustered Data Plane PDP (3 Replicas sharing Redis Pub/Sub & L2 Cache)
  authz-pdp-api:
    build:
      context: ../../
      dockerfile: src/Platform.Authz.Api/Dockerfile
    environment:
      AUTHZ_SERVER_ROLE: "DataPlane"
      ASPNETCORE_URLS: "http://+:8080;http://+:8081"
      ConnectionStrings__PostgresReadOnly: "Host=pgbouncer;Port=5432;Database=rbac_v3;Username=authz_app;Password=${PG_PASS}"
      ConnectionStrings__Redis: "redis-primary:6379,redis-replica:6379"
    deploy:
      replicas: 3
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8080/healthz/ready"]
      interval: 5s
      timeout: 2s
      retries: 5
    depends_on:
      pgbouncer:
        condition: service_started
      redis-primary:
        condition: service_healthy
    restart: unless-stopped

  # 3. Clustered Control Plane & NL-to-Cedar API (2 Replicas)
  authz-control-api:
    build:
      context: ../../
      dockerfile: src/Platform.Authz.Api/Dockerfile
    environment:
      AUTHZ_SERVER_ROLE: "ControlPlane"
      ASPNETCORE_URLS: "http://+:8080"
      ConnectionStrings__PostgresReadWrite: "Host=pgbouncer;Port=5432;Database=rbac_v3;Username=authz_app;Password=${PG_PASS}"
      ConnectionStrings__Redis: "redis-primary:6379"
      AI__Endpoint: "${LLM_ENDPOINT}"
      AI__ApiKey: "${LLM_API_KEY}"
    deploy:
      replicas: 2
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8080/healthz/ready"]
      interval: 5s
      timeout: 2s
      retries: 5
    depends_on:
      pgbouncer:
        condition: service_started
      redis-primary:
        condition: service_healthy
    restart: unless-stopped

  # 4. Clustered Background Workers (2 Replicas — Consumer Group + SKIP LOCKED Role Reaper)
  authz-worker:
    build:
      context: ../../
      dockerfile: src/Platform.Authz.Worker/Dockerfile
    environment:
      ConnectionStrings__PostgresReadWrite: "Host=pgbouncer;Port=5432;Database=rbac_v3;Username=authz_app;Password=${PG_PASS}"
      ConnectionStrings__Redis: "redis-primary:6379"
      Kafka__BootstrapServers: "kafka-1:9092,kafka-2:9092,kafka-3:9092"
    deploy:
      replicas: 2
    depends_on:
      pgbouncer:
        condition: service_started
      kafka-1:
        condition: service_started
      kafka-2:
        condition: service_started
      kafka-3:
        condition: service_started
    restart: unless-stopped

  # 5. UI 1: Platform Administrator Portal (2 Replicas)
  platform-admin-portal:
    build:
      context: ../../ui
      dockerfile: platform-admin-portal/Dockerfile
    deploy:
      replicas: 2
    restart: unless-stopped

  # 6. UI 2: Developer Policy Playground (2 Replicas)
  policy-playground:
    build:
      context: ../../ui
      dockerfile: policy-playground/Dockerfile
    deploy:
      replicas: 2
    restart: unless-stopped

  # 7. Stateful Backing Tier (PostgreSQL + PgBouncer, Redis Primary/Replica, 3-Node Apache Kafka KRaft Cluster)
  postgres-primary:
    image: postgres:16-alpine
    environment:
      POSTGRES_DB: rbac_v3
      POSTGRES_USER: authz_app
      POSTGRES_PASSWORD: "${PG_PASS}"
    volumes:
      - pg_data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U authz_app -d rbac_v3"]
      interval: 5s
      retries: 5
    restart: unless-stopped

  pgbouncer:
    image: edoburu/pgbouncer:latest
    environment:
      DATABASE_URL: "postgres://authz_app:${PG_PASS}@postgres-primary:5432/rbac_v3"
      POOL_MODE: transaction
      MAX_CLIENT_CONN: 1000
      DEFAULT_POOL_SIZE: 50
    depends_on:
      postgres-primary:
        condition: service_healthy
    restart: unless-stopped

  redis-primary:
    image: redis:7.4-alpine
    command: ["redis-server", "--appendonly", "yes"]
    volumes:
      - redis_data:/data
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 5s
      retries: 5
    restart: unless-stopped

  redis-replica:
    image: redis:7.4-alpine
    command: ["redis-server", "--replicaof", "redis-primary", "6379"]
    depends_on:
      redis-primary:
        condition: service_healthy
    restart: unless-stopped

  # Native Apache Kafka 3-Node HA Cluster in KRaft Mode (No ZooKeeper required)
  kafka-1:
    image: apache/kafka:3.9.0
    environment:
      KAFKA_NODE_ID: 1
      KAFKA_PROCESS_ROLES: "broker,controller"
      KAFKA_LISTENERS: "PLAINTEXT://:9092,CONTROLLER://:9093"
      KAFKA_ADVERTISED_LISTENERS: "PLAINTEXT://kafka-1:9092"
      KAFKA_CONTROLLER_LISTENER_NAMES: "CONTROLLER"
      KAFKA_CONTROLLER_QUORUM_VOTERS: "1@kafka-1:9093,2@kafka-2:9093,3@kafka-3:9093"
      KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR: 3
      KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR: 3
      KAFKA_TRANSACTION_STATE_LOG_MIN_ISR: 2
      CLUSTER_ID: "MkU3OEVBNTcwNTJENDM2Qk"
    volumes:
      - kafka1_data:/var/lib/kafka/data
    restart: unless-stopped

  kafka-2:
    image: apache/kafka:3.9.0
    environment:
      KAFKA_NODE_ID: 2
      KAFKA_PROCESS_ROLES: "broker,controller"
      KAFKA_LISTENERS: "PLAINTEXT://:9092,CONTROLLER://:9093"
      KAFKA_ADVERTISED_LISTENERS: "PLAINTEXT://kafka-2:9092"
      KAFKA_CONTROLLER_LISTENER_NAMES: "CONTROLLER"
      KAFKA_CONTROLLER_QUORUM_VOTERS: "1@kafka-1:9093,2@kafka-2:9093,3@kafka-3:9093"
      KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR: 3
      KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR: 3
      KAFKA_TRANSACTION_STATE_LOG_MIN_ISR: 2
      CLUSTER_ID: "MkU3OEVBNTcwNTJENDM2Qk"
    volumes:
      - kafka2_data:/var/lib/kafka/data
    restart: unless-stopped

  kafka-3:
    image: apache/kafka:3.9.0
    environment:
      KAFKA_NODE_ID: 3
      KAFKA_PROCESS_ROLES: "broker,controller"
      KAFKA_LISTENERS: "PLAINTEXT://:9092,CONTROLLER://:9093"
      KAFKA_ADVERTISED_LISTENERS: "PLAINTEXT://kafka-3:9092"
      KAFKA_CONTROLLER_LISTENER_NAMES: "CONTROLLER"
      KAFKA_CONTROLLER_QUORUM_VOTERS: "1@kafka-1:9093,2@kafka-2:9093,3@kafka-3:9093"
      KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR: 3
      KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR: 3
      KAFKA_TRANSACTION_STATE_LOG_MIN_ISR: 2
      CLUSTER_ID: "MkU3OEVBNTcwNTJENDM2Qk"
    volumes:
      - kafka3_data:/var/lib/kafka/data
    restart: unless-stopped

volumes:
  pg_data:
  redis_data:
  kafka1_data:
  kafka2_data:
  kafka3_data:
```

---

## 12. When to Add the Optional SpiceDB Adapter

Keep the `IAuthorizationEngine` seam ready and introduce `Platform.Authz.Engines.SpiceDb` (`Authzed.Net`) **only** if a specific tenant application exhibits **all three** of these traits:
1. Deep, cyclic, or cross-organization ad-hoc sharing graphs (e.g., 10+ levels of nested user groups sharing individual assets with external partner groups).
2. Millions of assets per user query requiring cursor-paginated `LookupResources` directly from the authorization engine without Asset Service pre-filtering.
3. Minimal reliance on pure multi-attribute ABAC rules.

If added later for specific ReBAC-heavy apps (`apps.engine_type = 'spicedb'`):
- `/can` maps to `PermissionsServiceClient.CheckPermissionAsync`.
- `/permissions` introspects definitions via `ReflectSchema` and calls `PermissionsServiceClient.CheckBulkPermissionsAsync` in a single gRPC batch.
- `/explain` maps to `CheckPermissionAsync` with `WithTracing = true`, translating SpiceDB's `DebugInformation` graph-walk tree and CEL caveat evaluation traces into the unified `ExplainDecisionResult` contract.

---

## 13. Phased Implementation Roadmap

| Phase | Milestone | Key Deliverables |
| :--- | :--- | :--- |
| **Phase 1: Core PDP & Versioned Control Plane** | Multi-tenant Cedar Engine & API Versioning | ASP.NET Core Minimal APIs, `MonoCloud.Cedar`, server-managed monotonic versioning (`v1..vN`) + rollback API, `/can`, `/permissions`, `/explain`, and stateless `/playground/evaluate` AST decision tree tracer. |
| **Phase 2: Dual React UIs & NL-to-Cedar** | Admin Console + Developer Policy Playground | **UI 1 (`platform-admin-portal`)** (App Directory, Monaco Version Diffs, One-Click Rollback) + **UI 2 (`policy-playground`)** (`@xyflow/react` Visual Policy Decision Tree) + stateless `POST .../policies/generate` (`M.E.AI` + Cedar compiler loop). |
| **Phase 3: Stateful PIP, JIT Roles & Asset Sync** | M2M Principals, Temporary Roles & Event Sync | `authz_entities` & `principal_role_grants` (with RLS & zero-drift JIT expiry), `app_m2m_clients`, `HybridCache` + Redis Pub/Sub hot-swap, Kafka Asset event consumers, internal gRPC `/can-batch`. |
| **Phase 4: Clustered HA & Enterprise Hardening** | Kubernetes / Compose Scale & Compliance | Helm/Kustomize manifests (`authz-pdp-api` HPA/PDB, Headless gRPC, `PgBouncer`, Redis Sentinel), clustered `docker-compose.cluster.yml`, OpenTelemetry dashboards, and batched SIEM audit sink. |
