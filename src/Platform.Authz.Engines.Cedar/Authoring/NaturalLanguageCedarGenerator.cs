using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.AI;
using Microsoft.Extensions.Logging;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Telemetry;
using Platform.Authz.Engines.Cedar.Compilation;

namespace Platform.Authz.Engines.Cedar.Authoring;

/// <summary>
/// Stateless Plain-English to Cedar Policy Generator.
/// Uses Microsoft.Extensions.AI (IChatClient) when an LLM endpoint/key is configured,
/// or falls back to a deterministic rule-extraction synthesizer when offline,
/// always validating the output through MonoCloud.Cedar's strict compiler without persisting anything.
/// </summary>
public sealed partial class NaturalLanguageCedarGenerator(
    IAuthzStore store,
    CedarBundleCompiler compiler,
    ILogger<NaturalLanguageCedarGenerator> logger,
    IChatClient? chatClient = null) : INaturalLanguageCedarGenerator
{
    private const int MaxRepairAttempts = 3;

    public async Task<GenerateCedarResponse> GenerateAsync(
        string appId,
        GenerateCedarRequest request,
        CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.ai.generate_cedar");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.ai_mode", chatClient is not null ? "llm" : "deterministic");

        if (string.IsNullOrWhiteSpace(request.Description))
            throw new AuthzValidationException("A plain-English 'description' is required to generate a Cedar policy.");

        var app = await store.GetAppAsync(appId, ct)
            ?? throw new KeyNotFoundException($"Application '{appId}' is not registered.");

        string? existingSchema = null;
        if (request.UseExistingSchema && app.ActiveVersion > 0)
        {
            var activeVer = await store.GetPolicyVersionAsync(appId, app.ActiveVersion, ct);
            existingSchema = activeVer?.SchemaSource;
        }

        if (chatClient is not null)
        {
            try
            {
                return await GenerateWithLlmCompilerLoopAsync(app.AppId, app.Namespace, existingSchema, request, ct);
            }
            catch (Exception ex) when (ex is not AuthzValidationException)
            {
                logger.LogWarning(ex, "LLM provider call failed; falling back to deterministic Cedar synthesizer.");
            }
        }

        return SynthesizeDeterministically(app.AppId, app.Namespace, existingSchema, request);
    }

    public async Task<GenerateCedarResponse> GenerateStatelessAsync(
        PlaygroundGenerateRequest request,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(request.Description))
            throw new AuthzValidationException("A plain-English 'description' is required to generate a Cedar schema and policy.");

        var ns = string.IsNullOrWhiteSpace(request.Namespace) ? "CustomApp" : request.Namespace.Trim();
        var genReq = new GenerateCedarRequest(request.Description, UseExistingSchema: false, AllowSchemaExtensions: true);

        if (chatClient is not null)
        {
            try
            {
                return await GenerateWithLlmCompilerLoopAsync("playground", ns, null, genReq, ct);
            }
            catch (Exception ex) when (ex is not AuthzValidationException)
            {
                logger.LogWarning(ex, "LLM provider call failed; falling back to deterministic Cedar synthesizer.");
            }
        }

        return SynthesizeDeterministically("playground", ns, null, genReq);
    }

    private async Task<GenerateCedarResponse> GenerateWithLlmCompilerLoopAsync(
        string appId,
        string ns,
        string? existingSchema,
        GenerateCedarRequest request,
        CancellationToken ct)
    {
        var messages = new List<ChatMessage>
        {
            new(ChatRole.System, BuildSystemPrompt(ns, existingSchema, request.AllowSchemaExtensions)),
            new(ChatRole.User, request.Description)
        };

        IReadOnlyList<string> lastErrors = [];

        for (int attempt = 0; attempt < MaxRepairAttempts; attempt++)
        {
            var response = await chatClient!.GetResponseAsync(messages, cancellationToken: ct);
            var parsed = TryExtractJsonDraft(response.Text);
            if (parsed is null)
            {
                messages.Add(new ChatMessage(ChatRole.Assistant, response.Text));
                messages.Add(new ChatMessage(ChatRole.User, "Respond strictly with valid JSON matching { \"schema\": \"...\", \"policies\": \"...\", \"explanation\": [...] }."));
                continue;
            }

            var schemaToCheck = (!request.AllowSchemaExtensions && !string.IsNullOrWhiteSpace(existingSchema))
                ? existingSchema!
                : parsed.Schema;

            try
            {
                compiler.Compile(appId, ns, 0, schemaToCheck, parsed.Policies, strictValidation: true);
                return new GenerateCedarResponse(
                    AppId: appId,
                    Namespace: ns,
                    Persisted: false,
                    CompilerValidated: true,
                    GenerationSource: "LLM_CompilerVerified",
                    RepairIterationsUsed: attempt,
                    GeneratedSchema: schemaToCheck,
                    GeneratedPolicies: parsed.Policies,
                    Explanation: parsed.Explanation,
                    SuggestedTestAssertions: []);
            }
            catch (AuthzValidationException vex)
            {
                lastErrors = vex.Errors;
                messages.Add(new ChatMessage(ChatRole.Assistant, response.Text));
                messages.Add(new ChatMessage(
                    ChatRole.User,
                    $"Cedar Strict Validator reported compiler errors:\n{string.Join("\n", vex.Errors)}\nFix all errors and return the corrected JSON."));
            }
        }

        throw new AuthzValidationException(
            "Failed to generate a compiler-valid Cedar policy within the repair budget.",
            lastErrors);
    }

    private GenerateCedarResponse SynthesizeDeterministically(
        string appId,
        string ns,
        string? existingSchema,
        GenerateCedarRequest request)
    {
        var desc = request.Description;

        // Extract quoted identifiers or capitalized domain terms for roles, actions, and resources
        var roles = ExtractQuotedOrDefault(desc, RoleHintRegex(), ["Viewer", "Editor", "Admin"]);
        var actions = ExtractQuotedOrDefault(desc, ActionHintRegex(), ["View", "Download", "Edit", "Upload", "Approve", "Delete"]);
        var resourceType = DetectResourceType(desc);
        var hasDepartment = desc.Contains("department", StringComparison.OrdinalIgnoreCase);
        var hasRegion = desc.Contains("region", StringComparison.OrdinalIgnoreCase);
        var hasClearance = desc.Contains("clearance", StringComparison.OrdinalIgnoreCase);
        var hasClassification = desc.Contains("classification", StringComparison.OrdinalIgnoreCase);
        var hasTenant = desc.Contains("tenant", StringComparison.OrdinalIgnoreCase);
        var hasLegalHold = desc.Contains("legalHold", StringComparison.OrdinalIgnoreCase) ||
                           desc.Contains("legal hold", StringComparison.OrdinalIgnoreCase);
        var hasArchived = desc.Contains("archived", StringComparison.OrdinalIgnoreCase) ||
                          desc.Contains("archive", StringComparison.OrdinalIgnoreCase);
        var hasStatus = desc.Contains("status", StringComparison.OrdinalIgnoreCase) ||
                        desc.Contains("Published", StringComparison.OrdinalIgnoreCase) ||
                        desc.Contains("Draft", StringComparison.OrdinalIgnoreCase);
        var hasFolder = desc.Contains("folder", StringComparison.OrdinalIgnoreCase);
        var hasWorkspace = desc.Contains("workspace", StringComparison.OrdinalIgnoreCase);
        var hasOrg = desc.Contains("organization", StringComparison.OrdinalIgnoreCase);

        string schema;
        if (!request.AllowSchemaExtensions && !string.IsNullOrWhiteSpace(existingSchema))
        {
            schema = existingSchema!;
        }
        else
        {
            var userAttrList = new List<string>();
            if (hasDepartment) userAttrList.Add("departmentId: String");
            if (hasRegion) userAttrList.Add("region: String");
            if (hasClearance) userAttrList.Add("clearanceLevel: Long");
            if (hasTenant) userAttrList.Add("tenantId: String");

            var assetAttrs = new List<string> { "owner: User" };
            if (hasDepartment) assetAttrs.Add("departmentId: String");
            if (hasRegion) assetAttrs.Add("region: String");
            if (hasClassification) assetAttrs.Add("classification: String");
            if (hasClearance) assetAttrs.Add("classificationLevel: Long");
            if (hasTenant) assetAttrs.Add("tenantId: String");
            if (hasStatus) assetAttrs.Add("status: String");
            if (hasLegalHold) assetAttrs.Add("legalHold: Bool");
            if (hasArchived) assetAttrs.Add("isArchived: Bool");

            var containerDecls = new List<string>();
            if (hasOrg) containerDecls.Add("  entity Organization;");
            if (hasWorkspace) containerDecls.Add(hasOrg ? "  entity Workspace in [Organization];" : "  entity Workspace;");
            if (hasFolder)
            {
                var fp = new List<string> { "Folder" };
                if (hasWorkspace) fp.Add("Workspace");
                if (hasOrg) fp.Add("Organization");
                containerDecls.Add($"  entity Folder in [{string.Join(", ", fp)}];");
            }

            var resParentList = new List<string>();
            if (hasFolder) resParentList.Add("Folder");
            else if (hasWorkspace) resParentList.Add("Workspace");
            else if (hasOrg) resParentList.Add("Organization");
            var assetParents = resParentList.Count > 0 ? $" in [{string.Join(", ", resParentList)}]" : "";

            var userParentList = new List<string> { "Role" };
            if (hasOrg) userParentList.Add("Organization");
            var userParents = $"[{string.Join(", ", userParentList)}]";
            var userAttrsBlock = userAttrList.Count > 0 ? $" {{\n    {string.Join(",\n    ", userAttrList)}\n  }}" : "";
            var containerBlock = containerDecls.Count > 0 ? string.Join("\n", containerDecls) + "\n" : "";
            var actionList = string.Join(", ", actions.Select(a => $"\"{a}\""));

            schema =
                $$"""
                namespace {{ns}} {
                {{containerBlock}}  entity Role;
                  entity User in {{userParents}}{{userAttrsBlock}};
                  entity {{resourceType}}{{assetParents}} {
                    {{string.Join(",\n    ", assetAttrs)}}
                  };

                  action {{actionList}} appliesTo {
                    principal: [User],
                    resource: [{{resourceType}}]
                  };
                }
                """;
        }

        var policyBlocks = new List<string>();
        var explanations = new List<string>();
        explanations.Add($"Generated Cedar schema for namespace '{ns}' with principal 'User', resource '{resourceType}', and actions [{string.Join(", ", actions)}].");

        var readActions = actions
            .Where(a => a.Equals("View", StringComparison.OrdinalIgnoreCase) ||
                        a.Equals("Read", StringComparison.OrdinalIgnoreCase) ||
                        a.Equals("Download", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (readActions.Count == 0) readActions.Add(actions[0]);

        var writeActions = actions
            .Where(a => !a.Equals("Delete", StringComparison.OrdinalIgnoreCase))
            .ToList();

        // 1. Reader / Viewer role policy
        var viewerRole = roles.First();
        var viewerWhen = new List<string>();
        if (hasDepartment) viewerWhen.Add("principal.departmentId == resource.departmentId");
        if (hasRegion) viewerWhen.Add("principal.region == resource.region");
        if (hasTenant) viewerWhen.Add("principal.tenantId == resource.tenantId");
        if (hasClearance) viewerWhen.Add("principal.clearanceLevel >= resource.classificationLevel");
        if (hasStatus && desc.Contains("Published", StringComparison.OrdinalIgnoreCase))
            viewerWhen.Add("resource.status == \"Published\"");

        policyBlocks.Add(
            $$"""
            @id("{{viewerRole.ToLowerInvariant()}}-read-access")
            permit (
              principal in {{ns}}::Role::"{{viewerRole}}",
              action in [{{string.Join(", ", readActions.Select(a => $"{ns}::Action::\"{a}\""))}}],
              resource is {{ns}}::{{resourceType}}
            ){{(viewerWhen.Count > 0 ? $"\nwhen {{\n  {string.Join(" &&\n  ", viewerWhen)}\n}}" : "")}};
            """);
        explanations.Add($"Granted role '{viewerRole}' read access ({string.Join(", ", readActions)}) scoped to {ns}::{resourceType}.");

        // 2. Editor / Contributor role policy
        if (roles.Count >= 2)
        {
            var editorRole = roles[1];
            var editorWhen = new List<string>();
            if (hasDepartment) editorWhen.Add("principal.departmentId == resource.departmentId");
            if (hasRegion) editorWhen.Add("principal.region == resource.region");
            if (hasTenant) editorWhen.Add("principal.tenantId == resource.tenantId");

            policyBlocks.Add(
                $$"""
                @id("{{editorRole.ToLowerInvariant()}}-collaborator-access")
                permit (
                  principal in {{ns}}::Role::"{{editorRole}}",
                  action in [{{string.Join(", ", writeActions.Select(a => $"{ns}::Action::\"{a}\""))}}],
                  resource is {{ns}}::{{resourceType}}
                ){{(editorWhen.Count > 0 ? $"\nwhen {{\n  {string.Join(" &&\n  ", editorWhen)}\n}}" : "")}};
                """);
            explanations.Add($"Granted role '{editorRole}' write/collaboration actions ({string.Join(", ", writeActions)}).");
        }

        // 3. Admin / Compliance / Approver role policy
        if (roles.Count >= 3)
        {
            var adminRole = roles[2];
            policyBlocks.Add(
                $$"""
                @id("{{adminRole.ToLowerInvariant()}}-full-oversight")
                permit (
                  principal in {{ns}}::Role::"{{adminRole}}",
                  action,
                  resource is {{ns}}::{{resourceType}}
                );
                """);
            explanations.Add($"Granted role '{adminRole}' organization-wide oversight across all declared actions.");
        }

        // 4. Ownership rule
        if (schema.Contains("owner: User", StringComparison.Ordinal))
        {
            policyBlocks.Add(
                $$"""
                @id("owner-self-service")
                permit (
                  principal,
                  action in [{{string.Join(", ", readActions.Select(a => $"{ns}::Action::\"{a}\""))}}],
                  resource is {{ns}}::{{resourceType}}
                )
                when {
                  resource.owner == principal
                };
                """);
            explanations.Add($"Included owner self-service rule allowing owners to read their own {resourceType} resources.");
        }

        // 5. Explicit Forbid Guardrails (legalHold / archived)
        if (hasLegalHold && schema.Contains("legalHold: Bool", StringComparison.Ordinal))
        {
            var mutating = actions
                .Where(a => a.Contains("Edit", StringComparison.OrdinalIgnoreCase) ||
                            a.Contains("Delete", StringComparison.OrdinalIgnoreCase) ||
                            a.Contains("Upload", StringComparison.OrdinalIgnoreCase))
                .DefaultIfEmpty(actions[^1])
                .Select(a => $"{ns}::Action::\"{a}\"");

            policyBlocks.Add(
                $$"""
                @id("forbid-legal-hold-mutations")
                forbid (
                  principal,
                  action in [{{string.Join(", ", mutating)}}],
                  resource is {{ns}}::{{resourceType}}
                )
                when {
                  resource.legalHold == true
                };
                """);
            explanations.Add("Added an explicit 'forbid' guardrail blocking mutations and deletions while 'resource.legalHold == true'.");
        }
        else if (hasArchived && schema.Contains("isArchived: Bool", StringComparison.Ordinal))
        {
            var mutating = actions
                .Where(a => !readActions.Contains(a, StringComparer.OrdinalIgnoreCase))
                .DefaultIfEmpty(actions[^1])
                .Select(a => $"{ns}::Action::\"{a}\"");

            policyBlocks.Add(
                $$"""
                @id("forbid-archived-mutations")
                forbid (
                  principal,
                  action in [{{string.Join(", ", mutating)}}],
                  resource is {{ns}}::{{resourceType}}
                )
                when {
                  resource.isArchived == true
                };
                """);
            explanations.Add($"Added an explicit 'forbid' guardrail preventing modifications on archived {resourceType} resources.");
        }

        var policiesText = string.Join("\n\n", policyBlocks);

        // Compile & validate strictly through MonoCloud.Cedar to guarantee 100% valid Cedar output!
        compiler.Compile(appId, ns, 0, schema, policiesText, strictValidation: true);

        var samplePrincipalAttrs = new Dictionary<string, object?>();
        if (hasDepartment) samplePrincipalAttrs["departmentId"] = "dept_emea";
        if (hasRegion) samplePrincipalAttrs["region"] = "us-east";
        if (hasClearance) samplePrincipalAttrs["clearanceLevel"] = 4L;
        if (hasTenant) samplePrincipalAttrs["tenantId"] = "tenant_acme";

        var sampleResourceAttrs = new Dictionary<string, object?>
        {
            ["owner"] = new Dictionary<string, object?> { ["type"] = "User", ["id"] = "u_owner" }
        };
        if (hasDepartment) sampleResourceAttrs["departmentId"] = "dept_emea";
        if (hasRegion) sampleResourceAttrs["region"] = "us-east";
        if (hasClassification) sampleResourceAttrs["classification"] = "Internal";
        if (hasClearance) sampleResourceAttrs["classificationLevel"] = 3L;
        if (hasTenant) sampleResourceAttrs["tenantId"] = "tenant_acme";
        if (hasStatus) sampleResourceAttrs["status"] = "Published";
        if (hasLegalHold) sampleResourceAttrs["legalHold"] = false;
        if (hasArchived) sampleResourceAttrs["isArchived"] = false;

        var assertions = new List<PolicyAssertionDto>
        {
            new(
                Description: $"{viewerRole} can {readActions[0]} matching {resourceType}",
                Principal: new EntityInputDto("User", "u_sample", [new EntityRefDto("Role", viewerRole)], samplePrincipalAttrs),
                Action: readActions[0],
                Resource: new EntityInputDto(resourceType, "res_sample", [], sampleResourceAttrs),
                ExpectedAllowed: true)
        };

        return new GenerateCedarResponse(
            AppId: appId,
            Namespace: ns,
            Persisted: false,
            CompilerValidated: true,
            GenerationSource: "DeterministicSynthesizer_CompilerVerified",
            RepairIterationsUsed: 0,
            GeneratedSchema: schema,
            GeneratedPolicies: policiesText,
            Explanation: explanations,
            SuggestedTestAssertions: assertions);
    }

    private static string DetectResourceType(string desc)
    {
        if (desc.Contains("document", StringComparison.OrdinalIgnoreCase)) return "Document";
        if (desc.Contains("invoice", StringComparison.OrdinalIgnoreCase)) return "Invoice";
        if (desc.Contains("project", StringComparison.OrdinalIgnoreCase)) return "Project";
        if (desc.Contains("device", StringComparison.OrdinalIgnoreCase)) return "Device";
        if (desc.Contains("record", StringComparison.OrdinalIgnoreCase)) return "Record";
        return "Asset";
    }

    private static List<string> ExtractQuotedOrDefault(string input, Regex hintRegex, IReadOnlyList<string> defaults)
    {
        var found = new List<string>();
        foreach (Match m in hintRegex.Matches(input))
        {
            var groupText = m.Groups[1].Value;
            foreach (Match q in QuotedTokenRegex().Matches(groupText))
            {
                var token = q.Groups[1].Value.Trim();
                if (IsValidIdentifier(token) && !found.Contains(token, StringComparer.OrdinalIgnoreCase))
                    found.Add(token);
            }
        }
        return found.Count > 0 ? found : [.. defaults];
    }

    private static bool IsValidIdentifier(string s) =>
        s.Length is >= 2 and <= 40 && s.All(c => char.IsLetterOrDigit(c) || c == '_');

    private static LlmDraftPayload? TryExtractJsonDraft(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var start = raw.IndexOf('{');
        var end = raw.LastIndexOf('}');
        if (start < 0 || end <= start) return null;
        try
        {
            return JsonSerializer.Deserialize<LlmDraftPayload>(
                raw[start..(end + 1)],
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        }
        catch
        {
            return null;
        }
    }

    private static string BuildSystemPrompt(string ns, string? existingSchema, bool allowExtensions) =>
        $$"""
        You are an AWS Cedar v4 policy compiler assistant.
        Convert the user's plain-English authorization description into a valid Cedar schema and policy set.
        Return ONLY valid JSON of shape:
        {
          "schema": "namespace {{ns}} { ... }",
          "policies": "@id(\"rule-1\") permit(...);",
          "explanation": ["..."]
        }
        Rules:
        1. All entity types and actions MUST live inside 'namespace {{ns}}'.
        2. Every policy MUST include an '@id("kebab-case-name")' annotation.
        3. Do NOT apply or persist anything; output valid Cedar text only.
        {{(existingSchema is not null ? $"Existing schema:\n{existingSchema}\nAllow schema extensions: {allowExtensions}" : "")}}
        """;

    private sealed record LlmDraftPayload(
        string Schema,
        string Policies,
        IReadOnlyList<string> Explanation);

    [GeneratedRegex(@"(?:roles?|groups?)\s*(?:\([^)]+\)|:[^.;]+)", RegexOptions.IgnoreCase)]
    private static partial Regex RoleHintRegex();

    [GeneratedRegex(@"(?:actions?|can)\s*(?:\([^)]+\)|[^.;]+)", RegexOptions.IgnoreCase)]
    private static partial Regex ActionHintRegex();

    [GeneratedRegex(@"['""]([A-Za-z][A-Za-z0-9_]+)['""]")]
    private static partial Regex QuotedTokenRegex();
}
