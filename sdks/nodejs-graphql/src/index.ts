export interface EntityRef {
  type: string;
  id: string;
}

export interface PrincipalInput {
  type: string;
  id: string;
  roles?: string[];
  attributes?: Record<string, unknown>;
}

export interface ResourceInput {
  type: string;
  id: string;
  parents?: EntityRef[];
  attributes?: Record<string, unknown>;
}

export interface CanBatchItem {
  correlationId: string;
  action: string;
  resource: ResourceInput;
}

export interface CanBatchRequest {
  principal: PrincipalInput;
  items: CanBatchItem[];
  context?: Record<string, unknown>;
  tenantId?: string;
}

export interface CanBatchItemResult {
  correlationId: string;
  allowed: boolean;
  determiningPolicies: string[];
}

export interface CanBatchResponse {
  policyVersion: number;
  results: CanBatchItemResult[];
  evaluationDurationMs: number;
  policyId?: string;
  tenantId?: string;
}

/** Minimal interface satisfied by `@sentinel-authz/sdk` `SentinelClient.authz` (or any mock in tests). */
export interface SentinelBatchAuthorizer {
  canBatch(req: CanBatchRequest, appId?: string): Promise<CanBatchResponse>;
}

export interface SentinelGraphqlContext {
  sentinelAuthz?: SentinelGraphqlDataLoader;
  [key: string]: unknown;
}

export class SentinelGraphqlForbiddenError extends Error {
  public readonly extensions: Record<string, unknown>;

  constructor(
    message: string,
    details: { action: string; resourceType: string; resourceId: string }
  ) {
    super(message);
    this.name = "SentinelGraphqlForbiddenError";
    this.extensions = {
      code: "FORBIDDEN",
      sentinelAction: details.action,
      sentinelResourceType: details.resourceType,
      sentinelResourceId: details.resourceId,
    };
  }
}

export interface SentinelGraphqlDataLoaderOptions {
  authorizer: SentinelBatchAuthorizer;
  principal: PrincipalInput;
  appId?: string;
  tenantId?: string;
  baseContext?: Record<string, unknown>;
  /** Maximum items per Sentinel CheckCanBatch RPC (default: 100). */
  maxBatchSize?: number;
}

interface PendingCheck {
  key: string;
  action: string;
  resource: ResourceInput;
  resolve: (allowed: boolean) => void;
  reject: (err: unknown) => void;
}

/**
 * Per-request microtask-batched DataLoader that collapses N concurrent GraphQL
 * field/resolver authorization checks into a single Sentinel `CheckCanBatch` call,
 * with per-request memoization so repeated checks incur zero extra RPCs.
 */
export class SentinelGraphqlDataLoader {
  private readonly authorizer: SentinelBatchAuthorizer;
  private readonly principal: PrincipalInput;
  private readonly appId?: string;
  private readonly tenantId?: string;
  private readonly baseContext?: Record<string, unknown>;
  private readonly maxBatchSize: number;

  private readonly cache = new Map<string, Promise<boolean>>();
  private queue: PendingCheck[] = [];
  private scheduled = false;

  constructor(options: SentinelGraphqlDataLoaderOptions) {
    this.authorizer = options.authorizer;
    this.principal = options.principal;
    this.appId = options.appId;
    this.tenantId = options.tenantId;
    this.baseContext = options.baseContext;
    this.maxBatchSize = Math.max(1, options.maxBatchSize ?? 100);
  }

  /** Queues an authorization check for the current microtask tick and returns whether it is allowed. */
  public can(action: string, resource: ResourceInput): Promise<boolean> {
    const key = this.cacheKey(action, resource);
    const cached = this.cache.get(key);
    if (cached) return cached;

    const promise = new Promise<boolean>((resolve, reject) => {
      this.queue.push({ key, action, resource, resolve, reject });
      if (!this.scheduled) {
        this.scheduled = true;
        queueMicrotask(() => {
          void this.flush();
        });
      }
    });

    this.cache.set(key, promise);
    return promise;
  }

  /** Checks authorization and throws `SentinelGraphqlForbiddenError` if denied. */
  public async requireCan(action: string, resource: ResourceInput): Promise<void> {
    const allowed = await this.can(action, resource);
    if (!allowed) {
      throw new SentinelGraphqlForbiddenError(
        `Access denied for action '${action}' on ${resource.type}::"${resource.id}"`,
        { action, resourceType: resource.type, resourceId: resource.id }
      );
    }
  }

  /** Filters an array of objects concurrently in a single batched Sentinel RPC. */
  public async filterAuthorized<T>(
    items: readonly T[],
    action: string,
    toResource: (item: T) => ResourceInput
  ): Promise<T[]> {
    const decisions = await Promise.all(items.map((item) => this.can(action, toResource(item))));
    return items.filter((_, idx) => decisions[idx]);
  }

  private cacheKey(action: string, resource: ResourceInput): string {
    const parents = resource.parents?.map((p) => `${p.type}:${p.id}`).join(",") ?? "";
    const attrs = resource.attributes ? JSON.stringify(resource.attributes) : "";
    return `${action}|${resource.type}|${resource.id}|${parents}|${attrs}`;
  }

  private async flush(): Promise<void> {
    this.scheduled = false;
    const batch = this.queue;
    this.queue = [];
    if (batch.length === 0) return;

    for (let offset = 0; offset < batch.length; offset += this.maxBatchSize) {
      const slice = batch.slice(offset, offset + this.maxBatchSize);
      const req: CanBatchRequest = {
        principal: this.principal,
        tenantId: this.tenantId,
        context: this.baseContext,
        items: slice.map((item, idx) => ({
          correlationId: `gql-${offset + idx}`,
          action: item.action,
          resource: item.resource,
        })),
      };

      try {
        const res = await this.authorizer.canBatch(req, this.appId);
        const byId = new Map<string, boolean>();
        for (const r of res.results) {
          byId.set(r.correlationId, r.allowed);
        }
        slice.forEach((item, idx) => {
          const cid = `gql-${offset + idx}`;
          // Fail closed if correlationId is missing from response
          item.resolve(byId.get(cid) === true);
        });
      } catch (err) {
        for (const item of slice) {
          item.reject(err);
        }
      }
    }
  }
}

export type AuthzDenyBehavior = "THROW" | "NULL";

export interface AuthzRule<TSource = any, TArgs = Record<string, any>, TContext extends SentinelGraphqlContext = SentinelGraphqlContext> {
  action: string;
  resourceType: string;
  /** Argument name containing the resource ID (e.g. `"id"` on a Query/Mutation). */
  idArg?: string;
  /** Parent object field containing the resource ID (e.g. `"id"` on an `Invoice` field). */
  idField?: string;
  /** Custom resource builder for hierarchical parents or attributes. */
  resolveResource?: (source: TSource, args: TArgs, context: TContext) => ResourceInput;
  /** Behavior when denied: `"THROW"` (default) raises `FORBIDDEN`, `"NULL"` masks the field to `null`. */
  onDeny?: AuthzDenyBehavior;
}

export type FieldResolver<TSource = any, TArgs = Record<string, any>, TContext extends SentinelGraphqlContext = SentinelGraphqlContext, TResult = any> = (
  source: TSource,
  args: TArgs,
  context: TContext,
  info?: unknown
) => TResult | Promise<TResult>;

/**
 * Wraps any GraphQL resolver (Apollo Server, GraphQL Yoga, Mercurius, Envelop)
 * with Sentinel batched authorization.
 */
export function wrapResolverWithAuthz<
  TSource = any,
  TArgs extends Record<string, any> = Record<string, any>,
  TContext extends SentinelGraphqlContext = SentinelGraphqlContext,
  TResult = any
>(
  resolver: FieldResolver<TSource, TArgs, TContext, TResult>,
  rule: AuthzRule<TSource, TArgs, TContext>
): FieldResolver<TSource, TArgs, TContext, TResult | null> {
  return async (source, args, context, info) => {
    const loader = context?.sentinelAuthz;
    if (!loader) {
      throw new SentinelGraphqlForbiddenError(
        "SentinelGraphqlDataLoader is missing from GraphQL context ('context.sentinelAuthz').",
        { action: rule.action, resourceType: rule.resourceType, resourceId: "_missing_context" }
      );
    }

    const resource: ResourceInput = rule.resolveResource
      ? rule.resolveResource(source, args, context)
      : {
          type: rule.resourceType,
          id: String(
            (rule.idArg ? args?.[rule.idArg] : undefined) ??
              (rule.idField ? (source as Record<string, unknown> | null)?.[rule.idField] : undefined) ??
              (source as Record<string, unknown> | null)?.id ??
              "_root"
          ),
        };

    const allowed = await loader.can(rule.action, resource);
    if (!allowed) {
      if (rule.onDeny === "NULL") {
        return null;
      }
      throw new SentinelGraphqlForbiddenError(
        `Access denied for action '${rule.action}' on ${resource.type}::"${resource.id}"`,
        { action: rule.action, resourceType: resource.type, resourceId: resource.id }
      );
    }

    return resolver(source, args, context, info);
  };
}

/** SDL definition string for the `@authz` GraphQL schema directive. */
export const SENTINEL_AUTHZ_DIRECTIVE_SDL = /* GraphQL */ `
  enum SentinelDenyBehavior {
    THROW
    NULL
  }

  directive @authz(
    action: String!
    resourceType: String!
    idArg: String
    idField: String
    onDeny: SentinelDenyBehavior = THROW
  ) on FIELD_DEFINITION
`;

export interface SentinelApolloPluginOptions<TContext extends SentinelGraphqlContext = SentinelGraphqlContext> {
  authorizer: SentinelBatchAuthorizer;
  appId?: string;
  resolvePrincipal: (contextValue: TContext) => PrincipalInput | Promise<PrincipalInput>;
  resolveTenantId?: (contextValue: TContext) => string | undefined | Promise<string | undefined>;
  resolveContext?: (contextValue: TContext) => Record<string, unknown> | undefined | Promise<Record<string, unknown> | undefined>;
  maxBatchSize?: number;
}

/**
 * Drop-in Apollo Server v4 plugin that attaches a fresh per-request
 * `SentinelGraphqlDataLoader` onto `contextValue.sentinelAuthz`.
 */
export function createSentinelApolloPlugin<TContext extends SentinelGraphqlContext = SentinelGraphqlContext>(
  options: SentinelApolloPluginOptions<TContext>
) {
  return {
    async requestDidStart(requestContext: { contextValue: TContext }) {
      const ctx = requestContext.contextValue;
      const principal = await options.resolvePrincipal(ctx);
      const tenantId = options.resolveTenantId ? await options.resolveTenantId(ctx) : undefined;
      const baseContext = options.resolveContext ? await options.resolveContext(ctx) : undefined;
      ctx.sentinelAuthz = new SentinelGraphqlDataLoader({
        authorizer: options.authorizer,
        principal,
        appId: options.appId,
        tenantId,
        baseContext,
        maxBatchSize: options.maxBatchSize,
      });
    },
  };
}
