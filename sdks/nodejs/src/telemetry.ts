import { SentinelClientOptions, SentinelLogLevel, SentinelLogger, SentinelOtelSpan } from "./types.js";

const LEVEL_RANK: Record<SentinelLogLevel, number> = {
  silent: 0,
  error: 1,
  warn: 2,
  info: 3,
  trace: 4,
};

export function createConsoleLogger(minLevel: SentinelLogLevel = "warn"): SentinelLogger {
  const rank = LEVEL_RANK[minLevel] ?? LEVEL_RANK.warn;
  const emit = (level: Exclude<SentinelLogLevel, "silent">, msg: string, meta?: Record<string, unknown>) => {
    if (rank < LEVEL_RANK[level]) return;
    const payload = meta ? ` ${JSON.stringify(meta)}` : "";
    const line = `[sentinel-sdk] [${level.toUpperCase()}] ${msg}${payload}`;
    if (level === "error") console.error(line);
    else if (level === "warn") console.warn(line);
    else if (level === "info") console.info(line);
    else console.debug(line);
  };
  return {
    info: (msg, meta) => emit("info", msg, meta),
    warn: (msg, meta) => emit("warn", msg, meta),
    error: (msg, meta) => emit("error", msg, meta),
    trace: (msg, meta) => emit("trace", msg, meta),
  };
}

let cachedOtelApi: any | null | undefined = undefined;

async function tryLoadOtelApi(): Promise<any | null> {
  if (cachedOtelApi !== undefined) return cachedOtelApi;
  try {
    // Dynamic import so @opentelemetry/api is strictly optional for wrapper apps
    const modName = "@opentelemetry/api";
    cachedOtelApi = await import(modName);
  } catch {
    cachedOtelApi = null;
  }
  return cachedOtelApi;
}

export class SentinelTelemetryHelper {
  public readonly logger: SentinelLogger;
  public readonly otelEnabled: boolean;
  public readonly slowThresholdMs: number;
  private readonly transport: string;
  private readonly customTracer: SentinelClientOptions["otelTracer"];

  constructor(options: SentinelClientOptions) {
    this.logger = options.logger ?? createConsoleLogger(options.logLevel ?? "warn");
    this.otelEnabled = options.enableOpenTelemetry === true;
    this.slowThresholdMs = options.slowRequestThresholdMs ?? 250;
    this.transport = options.transport ?? "http";
    this.customTracer = options.otelTracer;
  }

  public logInitialized(options: SentinelClientOptions): void {
    const endpoint =
      this.transport === "grpc" && options.grpcEndpoint ? options.grpcEndpoint : options.endpoint;
    this.logger.info("Sentinel SDK initialized", {
      transport: this.transport,
      endpoint,
      defaultAppId: options.defaultAppId ?? "(none)",
      timeoutMs: options.timeoutMs ?? 5000,
      otelEnabled: this.otelEnabled,
    });
  }

  public async startSpan(
    operation: string,
    target: string
  ): Promise<{ span?: SentinelOtelSpan; traceparent?: string }> {
    if (!this.otelEnabled) return {};

    if (this.customTracer) {
      const span = this.customTracer.startSpan(`sentinel.sdk.${operation}`, {
        attributes: {
          "sentinel.transport": this.transport,
          "sentinel.operation": operation,
          "sentinel.target": target,
        },
      });
      return { span };
    }

    const otel = await tryLoadOtelApi();
    if (!otel?.trace) return {};

    const tracer = otel.trace.getTracer("@sentinel-authz/sdk", "2.0.0");
    const span = tracer.startSpan(`sentinel.sdk.${operation}`, {
      kind: otel.SpanKind?.CLIENT ?? 2,
      attributes: {
        "sentinel.transport": this.transport,
        "sentinel.operation": operation,
        "sentinel.target": target,
      },
    });
    const sc = span.spanContext?.();
    const traceparent =
      sc?.traceId && sc?.spanId
        ? `00-${sc.traceId}-${sc.spanId}-${(sc.traceFlags ?? 1).toString(16).padStart(2, "0")}`
        : undefined;
    return { span, traceparent };
  }

  public logTraceStart(operation: string, target: string, traceparent?: string): void {
    this.logger.trace("Outgoing Sentinel request", {
      transport: this.transport,
      operation,
      target,
      traceparent: traceparent ?? "(none)",
    });
  }

  public logSuccess(
    operation: string,
    target: string,
    durationMs: number,
    span?: SentinelOtelSpan
  ): void {
    span?.setAttribute?.("sentinel.duration_ms", Math.round(durationMs * 1000) / 1000);
    span?.setStatus?.({ code: 1 });
    span?.end?.();

    if (durationMs >= this.slowThresholdMs) {
      this.logger.warn("Sentinel SDK slow request", {
        transport: this.transport,
        operation,
        target,
        durationMs: Math.round(durationMs * 100) / 100,
        thresholdMs: this.slowThresholdMs,
      });
    } else {
      this.logger.trace("Sentinel request completed", {
        transport: this.transport,
        operation,
        target,
        status: "OK",
        durationMs: Math.round(durationMs * 100) / 100,
      });
    }
  }

  public logFailure(
    operation: string,
    target: string,
    durationMs: number,
    err: unknown,
    statusCode?: number,
    span?: SentinelOtelSpan
  ): void {
    const message = err instanceof Error ? err.message : String(err);
    span?.setAttribute?.("sentinel.duration_ms", Math.round(durationMs * 1000) / 1000);
    if (statusCode !== undefined) span?.setAttribute?.("http.response.status_code", statusCode);
    span?.setStatus?.({ code: 2, message });
    span?.end?.();

    if (statusCode !== undefined && statusCode >= 400 && statusCode < 500) {
      this.logger.warn("Sentinel request rejected", {
        transport: this.transport,
        operation,
        target,
        statusCode,
        durationMs: Math.round(durationMs * 100) / 100,
        detail: message,
      });
    } else {
      this.logger.error("Sentinel request failed", {
        transport: this.transport,
        operation,
        target,
        statusCode: statusCode ?? "transport",
        durationMs: Math.round(durationMs * 100) / 100,
        detail: message,
      });
    }
  }
}
