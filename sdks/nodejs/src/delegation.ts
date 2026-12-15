import crypto from "node:crypto";
import { SentinelOtelSpan } from "./types.js";

export const DELEGATION_HEADER = "X-Sentinel-Delegation";

export interface DelegationChainPayload {
  root_principal: string;
  origin_role: string;
  tenant_id: string;
  workflow_id: string;
  delegation_depth: number;
  max_depth: number;
  agent_chain: string[];
  allowed_scopes: string[];
  hitl_approved: boolean;
  expires_at_unix: number;
}

export interface StartDelegationOptions {
  rootPrincipal: string;
  originRole: string;
  tenantId: string;
  workflowId: string;
  allowedScopes?: string[];
  maxDepth?: number;
  ttlSeconds?: number;
  hitlApproved?: boolean;
}

export class DelegationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DelegationError";
  }
}

function b64UrlEncode(buf: Buffer): string {
  return buf.toString("base64url");
}

function hmacSha256(secret: string | Buffer, payloadB64: string): Buffer {
  return crypto.createHmac("sha256", secret).update(payloadB64, "ascii").digest();
}

export class DelegationChain {
  public readonly payload: DelegationChainPayload;

  constructor(payload: DelegationChainPayload) {
    this.payload = {
      ...payload,
      agent_chain: [...payload.agent_chain],
      allowed_scopes: [...payload.allowed_scopes],
    };
  }

  static start(opts: StartDelegationOptions): DelegationChain {
    const rootPrincipal = opts.rootPrincipal.trim();
    if (!rootPrincipal) {
      throw new DelegationError("rootPrincipal is required");
    }
    const maxDepth = opts.maxDepth ?? 3;
    if (maxDepth < 1) {
      throw new DelegationError("maxDepth must be >= 1");
    }
    const ttl = Math.max(30, opts.ttlSeconds ?? 900);
    const scopes = Array.from(
      new Set(
        opts.allowedScopes ?? [
          "order_work",
          "get_update",
          "check_completion",
          "invoke_tool",
        ]
      )
    );

    return new DelegationChain({
      root_principal: rootPrincipal,
      origin_role: opts.originRole.trim(),
      tenant_id: opts.tenantId.trim(),
      workflow_id: opts.workflowId.trim(),
      delegation_depth: 0,
      max_depth: maxDepth,
      agent_chain: [],
      allowed_scopes: scopes,
      hitl_approved: opts.hitlApproved ?? false,
      expires_at_unix: Math.floor(Date.now() / 1000) + ttl,
    });
  }

  nextHop(
    callingAgentId: string,
    opts?: { attenuateScopes?: string[]; hitlApproved?: boolean }
  ): DelegationChain {
    const agent = callingAgentId.trim();
    if (!agent) {
      throw new DelegationError("callingAgentId is required");
    }
    if (this.payload.agent_chain.includes(agent)) {
      throw new DelegationError(
        `Agent invocation loop detected: '${agent}' already exists in agent_chain`
      );
    }
    const nextDepth = this.payload.delegation_depth + 1;
    if (nextDepth > this.payload.max_depth) {
      throw new DelegationError(
        `Delegation depth ${nextDepth} exceeds max_depth ${this.payload.max_depth}`
      );
    }

    const nextScopes = opts?.attenuateScopes
      ? this.payload.allowed_scopes.filter((s) =>
          opts.attenuateScopes!.includes(s)
        )
      : [...this.payload.allowed_scopes];

    return new DelegationChain({
      ...this.payload,
      delegation_depth: nextDepth,
      agent_chain: [...this.payload.agent_chain, agent],
      allowed_scopes: nextScopes,
      hitl_approved:
        opts?.hitlApproved === undefined
          ? this.payload.hitl_approved
          : this.payload.hitl_approved || opts.hitlApproved,
    });
  }

  sign(secret: string | Buffer): string {
    const payloadB64 = b64UrlEncode(Buffer.from(JSON.stringify(this.payload), "utf8"));
    const sigB64 = b64UrlEncode(hmacSha256(secret, payloadB64));
    return `${payloadB64}.${sigB64}`;
  }

  toHeaders(secret: string | Buffer): Record<string, string> {
    return { [DELEGATION_HEADER]: this.sign(secret) };
  }

  static verify(
    token: string,
    secret: string | Buffer,
    nowUnix?: number
  ): DelegationChain {
    const parts = token.trim().split(".");
    if (parts.length !== 2) {
      throw new DelegationError("Malformed X-Sentinel-Delegation token");
    }
    const [payloadB64, sigB64] = parts;
    const provided = Buffer.from(sigB64, "base64url");
    const expected = hmacSha256(secret, payloadB64);

    if (
      provided.length !== expected.length ||
      !crypto.timingSafeEqual(provided, expected)
    ) {
      throw new DelegationError("Invalid X-Sentinel-Delegation HMAC-SHA256 signature");
    }

    let parsed: DelegationChainPayload;
    try {
      parsed = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"));
    } catch {
      throw new DelegationError("Malformed delegation payload JSON");
    }

    const now = nowUnix ?? Math.floor(Date.now() / 1000);
    if (parsed.expires_at_unix > 0 && now > parsed.expires_at_unix) {
      throw new DelegationError("X-Sentinel-Delegation token has expired");
    }
    if (parsed.delegation_depth > parsed.max_depth) {
      throw new DelegationError(
        `Delegation depth ${parsed.delegation_depth} exceeds max_depth ${parsed.max_depth}`
      );
    }

    return new DelegationChain(parsed);
  }

  static fromHeaders(
    headers: Record<string, string | string[] | undefined>,
    secret: string | Buffer
  ): DelegationChain {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === DELEGATION_HEADER.toLowerCase() && v) {
        const raw = Array.isArray(v) ? v[0] : v;
        return DelegationChain.verify(raw, secret);
      }
    }
    throw new DelegationError(`Missing ${DELEGATION_HEADER} header`);
  }

  /**
   * Attaches Sentinel Agent Mesh delegation attributes to an OpenTelemetry span
   * (zero-cost no-op when span is undefined).
   */
  attachToSpan(span?: SentinelOtelSpan, operation = "delegation"): void {
    if (!span?.setAttribute) return;
    span.setAttribute("sentinel.delegation.operation", operation);
    span.setAttribute("sentinel.delegation.depth", this.payload.delegation_depth);
    span.setAttribute("sentinel.delegation.max_depth", this.payload.max_depth);
    span.setAttribute("sentinel.delegation.root_principal", this.payload.root_principal);
    span.setAttribute("sentinel.delegation.workflow_id", this.payload.workflow_id);
    span.setAttribute("sentinel.delegation.tenant_id", this.payload.tenant_id);
    span.setAttribute("sentinel.delegation.hitl_approved", this.payload.hitl_approved);
  }

  toSentinelContext(delegationSigned = true, span?: SentinelOtelSpan): Record<string, unknown> {
    this.attachToSpan(span, "to_sentinel_context");
    return {
      workflow_id: this.payload.workflow_id,
      delegation_depth: this.payload.delegation_depth,
      origin_role: this.payload.origin_role,
      hitl_approved: this.payload.hitl_approved,
      delegation_signed: delegationSigned,
      root_principal: this.payload.root_principal,
      agent_chain: [...this.payload.agent_chain],
      allowed_scopes: [...this.payload.allowed_scopes],
    };
  }
}
