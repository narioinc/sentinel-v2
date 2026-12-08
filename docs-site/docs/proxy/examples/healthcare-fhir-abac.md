---
id: healthcare-fhir-abac
title: "Use Case 2: Healthcare EHR Patient Records API (ABAC + Shadow Rollout)"
sidebar_label: "2. Healthcare EHR (ABAC)"
---

# Use Case 2: Healthcare EHR Patient Records API (ABAC + Shadow Rollout)

## Scenario

A hospital Electronic Health Record (EHR) API serves clinical patient charts and is rolling out a new billing microservice:
- Clinicians authenticate via OIDC JWT containing `sub`, `department` (e.g. `cardiology`), and `clearance` (`standard` vs `restricted`).
- Access to patient charts (`/api/v1/patients/{patient_id}/charts/{chart_id}`) enforces **Attribute-Based Access Control (ABAC)**:
  - `principal.attributes.department` and `principal.attributes.clearance` are extracted from the verified JWT.
  - `resource.parents` links `Chart` to its parent `Patient` (`{patient_id}` from URL path).
  - `resource.attributes.sensitivity` is extracted from the `X-Record-Sensitivity` header (defaulting to `"standard"` via `default` transform).
- A newly added billing export route (`/api/v1/billing/export`) runs in **`shadow` mode** first so compliance engineers can verify policy behavior against live traffic without disrupting billing workflows.

## Complete `sentinel-proxy.yaml`

```yaml
version: "1"

server:
  listen_addr: "0.0.0.0:8000"
  admin_listen_addr: "127.0.0.1:9090"
  max_body_bytes: 524288                # 512 KiB strict cap

upstream:
  port: 8440
  strip_client_headers:
    - "X-Sentinel-*"
    - "X-Clinician-Verified"
  inject_headers:
    decision: "X-Sentinel-Decision"
    policy_version: "X-Sentinel-Policy-Version"
    principal_id: "X-Sentinel-Principal-Id"

sentinel:
  transport: grpc
  endpoint: "${SENTINEL_PDP_ENDPOINT:-http://sentinel-rbac-v3-pdp-grpc-headless.rbac-v3.svc.cluster.local:8081}"
  app_id: "app_ehr_clinical"
  api_key: "${SENTINEL_API_KEY}"
  timeout_ms: 400
  on_pdp_error: deny                    # Strict fail-closed for HIPAA compliance
  enforcement_mode: enforce

jwt_verifiers:
  hospital_idp:
    issuer: "https://sso.metro-health.org"
    audience: "ehr-api"
    jwks_uri: "https://sso.metro-health.org/.well-known/jwks.json"
    verify_signature: true
    source:
      header: "Authorization"
      strip_prefix: "Bearer "

defaults:
  principal:
    type: { literal: "Clinician" }
    id:
      sources:
        - jwt_claim: sub
          verifier: hospital_idp
      transforms: [trim, lowercase]
      on_missing_status: 401
    roles:
      sources:
        - jwt_claim: clinical_roles
          verifier: hospital_idp
      required: false
    attributes:
      department:
        sources:
          - jwt_claim: department
            verifier: hospital_idp
        transforms: [trim, lowercase]
      clearance:
        sources:
          - jwt_claim: clearance_level
            verifier: hospital_idp
        transforms: [trim, lowercase, { default: "standard" }]

routes:
  # 1. Kubernetes probes
  - name: probes
    methods: [GET]
    paths: ["/healthz", "/readyz"]
    authz: bypass

  # 2. Patient clinical charts — strict ABAC enforcement with parent Patient entity
  - name: patient_chart
    methods: [GET, PUT]
    path: "/api/v1/patients/{patient_id}/charts/{chart_id}"
    authz: enforce
    action:
      method_map:
        GET: "ReadChart"
        PUT: "UpdateChart"
    resource:
      type: { literal: "Chart" }
      id: { path_param: chart_id }
      parents:
        - type: { literal: "Patient" }
          id: { path_param: patient_id }
      attributes:
        sensitivity:
          sources:
            - header: X-Record-Sensitivity
          transforms: [trim, lowercase, { default: "standard" }]

  # 3. Prescription order creation — inspect JSON body for controlled substance flag
  - name: create_prescription
    methods: [POST]
    path: "/api/v1/patients/{patient_id}/prescriptions"
    authz: enforce
    action: { literal: "Prescribe" }
    resource:
      type: { literal: "Patient" }
      id: { path_param: patient_id }
      attributes:
        controlledSubstance: { body_json: "$.medication.isControlled" }
        department: { body_json: "$.orderingDepartment" }

  # 4. New billing export endpoint — SHADOW mode for zero-risk policy validation
  - name: billing_export_shadow
    methods: [POST]
    path: "/api/v1/billing/export"
    authz: shadow
    action: { literal: "ExportBilling" }
    resource:
      type: { literal: "BillingBatch" }
      id: { body_json: "$.batchId" }

  # 5. Fail-closed catch-all
  - name: fallback_deny
    paths: ["/*"]
    authz: deny
```

## Matching Sentinel Cedar Policy (`app_ehr_clinical`)

```cedar
@id("attending-read-write-charts")
permit (
  principal in EhrApp::Role::"AttendingPhysician",
  action in [EhrApp::Action::"ReadChart", EhrApp::Action::"UpdateChart"],
  resource is EhrApp::Chart
);

@id("forbid-restricted-charts-without-clearance")
forbid (
  principal,
  action,
  resource is EhrApp::Chart
)
when {
  resource.sensitivity == "restricted" && principal.clearance != "restricted"
};

@id("controlled-substance-requires-attending")
forbid (
  principal,
  action == EhrApp::Action::"Prescribe",
  resource is EhrApp::Patient
)
when {
  resource.controlledSubstance == true && !(principal in EhrApp::Role::"AttendingPhysician")
};
```

## Verifying Shadow Rollout Metrics

Watch `shadow_deny` on the admin metrics endpoint (`:9090/metrics`) before flipping `billing_export_shadow` from `shadow` to `enforce`:

```bash
curl -s http://127.0.0.1:9090/metrics | grep sentinel_proxy_decisions_total
# sentinel_proxy_decisions_total{decision="allow"} 412
# sentinel_proxy_decisions_total{decision="deny"} 19
# sentinel_proxy_decisions_total{decision="shadow_deny"} 0
```
