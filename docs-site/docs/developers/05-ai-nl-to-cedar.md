---
id: ai-nl-to-cedar
title: 5. Plain-English to Cedar Generator
---

# Plain-English to Cedar Policy Authoring

When onboarding a new application or drafting complex rules, call `POST /api/v1/apps/{appId}/policies/generate` (or use the **Plain-English to Cedar Studio** tab in the Admin Portal) to translate natural-language business requirements into compiler-verified Cedar.

:::tip Strictly Non-Mutating
`POST /api/v1/apps/{appId}/policies/generate` **never** saves, versions, or activates the generated policy (`"persisted": false`). It returns the validated `.cedar` policy document and `.cedarschema` purely as an HTTP response so you can review, test in `/explain` or the Policy Playground, and submit via source control/CI.
:::

## Request Example

```bash
curl -X POST http://localhost:8080/api/v1/apps/app_brand_dam/policies/generate \
  -H "Content-Type: application/json" \
  -H "X-App-Id: app_brand_dam" \
  -d '{
    "description": "Users in roles '\''Viewer'\'', '\''Editor'\'', and '\''ComplianceOfficer'\'' have a departmentId attribute. Assets live inside folders and have departmentId, status ('\''Published'\'' or '\''Draft'\''), and legalHold. Viewers can '\''View'\'' and '\''Download'\'' Published assets in their department. Editors can '\''View'\'', '\''Upload'\'', and '\''Edit'\'' assets in their department. Nobody can Edit or Delete when legalHold is true.",
    "useExistingSchema": false,
    "allowSchemaExtensions": true
  }'
```

## How Compiler-in-the-Loop Verification Works
1. Constructs a schema-grounded prompt scoped to your application's `Namespace`.
2. Calls the configured `Microsoft.Extensions.AI` `IChatClient` (`OpenAI`, `AzureOpenAI`, or `GoogleGemini`—with an offline deterministic synthesizer fallback when running in local/air-gapped dev environments without API keys).
3. Compiles and type-checks the candidate schema and policies through `MonoCloud.Cedar` (`Schema.Parse` + `PolicySet.ParsePolicies` + `Validate`). Any compiler error is automatically fed back into the repair loop (up to 3 iterations) before returning `compilerValidated: true`.
