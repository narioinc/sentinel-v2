package io.sentinel.authz;

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.util.Map;

/**
 * Structured logging (INFO, WARNING, ERROR, TRACE) via JDK {@link System.Logger}
 * (automatically bridges to SLF4J, Logback, Log4j2, or JUL) plus optional OpenTelemetry
 * span/traceparent hooks for wrapper applications.
 */
public final class SentinelTelemetry {
    public interface SpanHandle extends AutoCloseable {
        default String traceparent() { return null; }
        default void setAttribute(String key, Object value) {}
        default void recordError(Throwable error) {}
        @Override
        default void close() {}
    }

    @FunctionalInterface
    public interface SpanStarter {
        SpanHandle startSpan(String operation, String target, Map<String, Object> attributes);
    }

    private static final SpanHandle NOOP_SPAN = new SpanHandle() {};

    private final Logger logger;
    private final boolean otelEnabled;
    private final SpanStarter spanStarter;
    private final double slowThresholdMs;
    private final String transport;

    SentinelTelemetry(SentinelClientOptions options) {
        this.logger = options.getLogger() != null ? options.getLogger() : System.getLogger("io.sentinel.authz.sdk");
        this.otelEnabled = options.isEnableOpenTelemetry();
        this.spanStarter = options.getSpanStarter();
        this.slowThresholdMs = options.getSlowRequestThresholdMs();
        this.transport = options.getTransport().name().toLowerCase();
    }

    void logInitialized(SentinelClientOptions options) {
        String ep = options.getTransport() == Transport.GRPC ? options.getGrpcEndpoint() : options.getEndpoint();
        logger.log(Level.INFO,
                "Sentinel SDK initialized: transport={0}, endpoint={1}, defaultAppId={2}, timeoutMs={3}, otelEnabled={4}",
                transport,
                ep,
                options.getDefaultAppId() != null ? options.getDefaultAppId() : "(none)",
                options.getTimeout().toMillis(),
                otelEnabled);
    }

    SpanHandle startSpan(String operation, String target) {
        if (!otelEnabled || spanStarter == null) {
            return NOOP_SPAN;
        }
        return spanStarter.startSpan("sentinel.sdk." + operation, target, Map.of(
                "sentinel.transport", transport,
                "sentinel.operation", operation,
                "sentinel.target", target
        ));
    }

    void logTraceStart(String operation, String target, String traceparent) {
        if (logger.isLoggable(Level.TRACE)) {
            logger.log(Level.TRACE,
                    "Sentinel SDK -> {0} ({1}) target={2} traceparent={3}",
                    operation, transport, target, traceparent != null ? traceparent : "(none)");
        }
    }

    void logSuccess(String operation, String target, double durationMs, SpanHandle span) {
        span.setAttribute("sentinel.duration_ms", Math.round(durationMs * 1000.0) / 1000.0);
        if (durationMs >= slowThresholdMs) {
            logger.log(Level.WARNING,
                    "Sentinel SDK slow request: operation={0}, transport={1}, target={2}, durationMs={3}, thresholdMs={4}",
                    operation, transport, target, String.format("%.2f", durationMs), slowThresholdMs);
        } else if (logger.isLoggable(Level.TRACE)) {
            logger.log(Level.TRACE,
                    "Sentinel SDK <- {0} ({1}) target={2} status=OK durationMs={3}",
                    operation, transport, target, String.format("%.2f", durationMs));
        }
    }

    void logFailure(String operation, String target, double durationMs, Throwable error, int statusCode, SpanHandle span) {
        span.setAttribute("sentinel.duration_ms", Math.round(durationMs * 1000.0) / 1000.0);
        if (statusCode > 0) {
            span.setAttribute("http.response.status_code", statusCode);
        }
        span.recordError(error);

        if (statusCode >= 400 && statusCode < 500) {
            logger.log(Level.WARNING,
                    "Sentinel SDK rejected ({0}): operation={1}, transport={2}, target={3}, durationMs={4}, detail={5}",
                    statusCode, operation, transport, target, String.format("%.2f", durationMs), error.getMessage());
        } else {
            logger.log(Level.ERROR,
                    "Sentinel SDK failure (" + (statusCode > 0 ? statusCode : "transport")
                            + "): operation=" + operation + ", transport=" + transport
                            + ", target=" + target + ", durationMs=" + String.format("%.2f", durationMs),
                    error);
        }
    }
}
