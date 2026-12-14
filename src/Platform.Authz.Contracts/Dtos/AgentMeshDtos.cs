namespace Platform.Authz.Contracts.Dtos;

/// <summary>
/// A single interface, A2A skill/endpoint, or MCP tool/resource exposed by an AI agent.
/// </summary>
public sealed record AgentInterfaceDto(
    string Name,
    string Protocol = "a2a",
    bool HasExternalSideEffects = false,
    string Sensitivity = "low",
    string? Description = null);

/// <summary>
/// A registered AI agent participating in a Sentinel Agent Mesh.
/// </summary>
public sealed record AgentNodeDto(
    string AgentId,
    string DisplayName,
    string? Description,
    string Tier,          // orchestrator | specialist | worker | external
    string Protocol,      // a2a | mcp | http | grpc
    string TrustLevel,    // internal | partner | untrusted
    string Status,        // active | suspended
    string IdentityMode,  // sentinel_m2m_key | oidc_jwt | mtls_spiffe
    string PrincipalId,
    string? M2mKeyId,
    string? M2mKeyPrefix,
    IReadOnlyList<AgentInterfaceDto> Interfaces,
    IReadOnlyDictionary<string, string>? Tags,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record UpsertAgentNodeRequest(
    string AgentId,
    string DisplayName,
    string? Description = null,
    string Tier = "specialist",
    string Protocol = "a2a",
    string TrustLevel = "internal",
    string Status = "active",
    string IdentityMode = "sentinel_m2m_key",
    string? PrincipalId = null,
    IReadOnlyList<AgentInterfaceDto>? Interfaces = null,
    IReadOnlyDictionary<string, string>? Tags = null);

public sealed record UpdateAgentStatusRequest(string Status);

/// <summary>
/// Fine-grained runtime conditions attached to an inter-agent authorization edge.
/// </summary>
public sealed record AgentMeshRuleConditionsDto(
    bool SameTenantOnly = true,
    bool WorkflowScoped = false,
    int? MaxDelegationDepth = null,
    IReadOnlyList<string>? AllowedOriginRoles = null,
    bool RequireHitlApproval = false);

/// <summary>
/// A directed authorization rule governing how a source agent or tier can invoke a target agent/interface.
/// </summary>
public sealed record AgentMeshRuleDto(
    string RuleId,
    string Name,
    string? Description,
    string Effect,          // permit | forbid
    string SourceType,      // agent | tier
    string SourceId,        // agentId or tier name (orchestrator|specialist|worker|external)
    string TargetAgentId,   // agentId or "*"
    IReadOnlyList<string> TargetInterfaces, // specific interface/tool names or ["*"]
    IReadOnlyList<string> Actions,          // order_work, get_update, check_completion, cancel_work, invoke_tool, read_resource, get_prompt, list_capabilities
    AgentMeshRuleConditionsDto Conditions,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record UpsertAgentMeshRuleRequest(
    string? RuleId,
    string Name,
    string? Description = null,
    string Effect = "permit",
    string SourceType = "agent",
    string SourceId = "",
    string TargetAgentId = "*",
    IReadOnlyList<string>? TargetInterfaces = null,
    IReadOnlyList<string>? Actions = null,
    AgentMeshRuleConditionsDto? Conditions = null);

/// <summary>
/// Global deterministic Cedar forbid guardrails enforced across the entire Agent Mesh.
/// </summary>
public sealed record AgentMeshGuardrailsDto(
    int MaxGlobalDelegationDepth = 3,
    bool BlockSelfInvocationLoops = true,
    bool BlockCrossTenantCalls = true,
    bool BlockUntrustedSideEffects = true,
    bool RequireSignedDelegationChain = true,
    bool DefaultDenyUnregisteredAgents = true);

/// <summary>
/// Full state of an application's Sentinel Agent Mesh.
/// </summary>
public sealed record AgentMeshStateDto(
    string AppId,
    string Namespace,
    string PolicyId,
    int? LastCompiledVersion,
    int ActivePolicyVersion,
    bool HasUnpublishedChanges,
    IReadOnlyList<AgentNodeDto> Agents,
    IReadOnlyList<AgentMeshRuleDto> Rules,
    AgentMeshGuardrailsDto Guardrails,
    DateTimeOffset UpdatedAtUtc);

public sealed record CompileAgentMeshResponse(
    string AppId,
    string Namespace,
    string PolicyId,
    string Schema,
    string Policies,
    string? ActivePolicies,
    int RegisteredAgents,
    int ActiveRules,
    int GuardrailRules,
    IReadOnlyList<string> Warnings);

public sealed record PublishAgentMeshRequest(
    string? ChangeNotes = null,
    string? PolicyId = null);

public sealed record PublishAgentMeshResponse(
    string AppId,
    string PolicyId,
    string Status,             // Published | PendingApproval
    int? AssignedVersion,
    string? ChangeRequestId,
    string ChecksumSha256,
    string Schema,
    string Policies);

public sealed record SimulateAgentCallRequest(
    string CallingAgentId,
    string TargetAgentId,
    string? TargetInterface = null,
    string Action = "order_work",
    string? TenantId = "tenant_default",
    string? TargetTenantId = null,
    string? WorkflowId = "wf_demo_001",
    string? TargetWorkflowId = null,
    int DelegationDepth = 1,
    string? OriginRole = "developer",
    bool HitlApproved = false,
    bool DelegationSigned = true,
    IReadOnlyList<string>? AgentChain = null,
    bool UseDraftMesh = true);

public sealed record SimulateAgentCallResponse(
    string Decision,           // ALLOW | DENY
    string CallingAgentId,
    string TargetAgentId,
    string Action,
    string ResourceId,
    IReadOnlyList<string> MatchedPolicyIds,
    IReadOnlyList<string> Diagnostics,
    bool UsedCompiledDraft);

public sealed record IssueAgentKeyRequest(
    string? Name = null,
    int LifetimeMinutes = 43200); // 30 days default

public sealed record IssueAgentKeyResponse(
    string AgentId,
    string KeyId,
    string KeyPrefix,
    string PlainTextKey,
    DateTimeOffset ExpiresAtUtc);

public sealed record AgentProxyConfigResponse(
    string AgentId,
    string Protocol,
    string Format,
    string Content);
