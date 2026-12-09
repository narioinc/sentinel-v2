from __future__ import annotations

import logging
import time
from contextlib import contextmanager
from typing import Any, Iterator, Optional

from .models import SentinelClientOptions, Transport

TRACE_LEVEL = 5
logging.addLevelName(TRACE_LEVEL, "TRACE")


class SentinelTelemetryHelper:
    """
    Structured logging (INFO, WARN, ERROR, TRACE) + optional OpenTelemetry tracing
    for the Sentinel Python SDK. OpenTelemetry is imported lazily ONLY when
    `options.enable_opentelemetry=True` and `opentelemetry-api` is installed in
    the wrapper application.
    """

    def __init__(self, options: SentinelClientOptions):
        self._logger = options.logger or logging.getLogger("sentinel_authz")
        self._otel_enabled = bool(options.enable_opentelemetry)
        self._slow_threshold_ms = float(options.slow_request_threshold_ms)
        self._transport = options.transport.value
        self._otel_trace: Any = None
        self._otel_propagate: Any = None

        if self._otel_enabled:
            try:
                from opentelemetry import propagate, trace  # type: ignore

                self._otel_trace = trace
                self._otel_propagate = propagate
            except ImportError:
                self._logger.warning(
                    "Sentinel SDK enable_opentelemetry=True but 'opentelemetry-api' is not installed; tracing disabled."
                )
                self._otel_enabled = False

    def log_initialized(self, options: SentinelClientOptions) -> None:
        endpoint = (
            options.grpc_endpoint
            if options.transport == Transport.GRPC and options.grpc_endpoint
            else options.endpoint
        )
        self._logger.info(
            "Sentinel SDK initialized: transport=%s endpoint=%s default_app_id=%s timeout_s=%.2f otel_enabled=%s",
            self._transport,
            endpoint,
            options.default_app_id or "(none)",
            options.timeout_seconds,
            self._otel_enabled,
        )

    def trace(self, msg: str, *args: Any) -> None:
        if self._logger.isEnabledFor(TRACE_LEVEL):
            self._logger.log(TRACE_LEVEL, msg, *args)

    @contextmanager
    def instrument(
        self, operation: str, target: str, carrier: Optional[dict[str, str]] = None
    ) -> Iterator[dict[str, Any]]:
        start = time.perf_counter()
        state: dict[str, Any] = {"status_code": None}
        span_cm: Any = None
        span: Any = None

        if self._otel_enabled and self._otel_trace is not None:
            tracer = self._otel_trace.get_tracer("sentinel_authz", "2.0.0")
            span_cm = tracer.start_as_current_span(f"sentinel.sdk.{operation}")
            span = span_cm.__enter__()
            span.set_attribute("sentinel.transport", self._transport)
            span.set_attribute("sentinel.operation", operation)
            span.set_attribute("sentinel.target", target)
            if carrier is not None and self._otel_propagate is not None:
                self._otel_propagate.inject(carrier)

        traceparent = carrier.get("traceparent") if carrier else None
        self.trace(
            "Sentinel SDK -> %s (%s) target=%s traceparent=%s",
            operation,
            self._transport,
            target,
            traceparent or "(none)",
        )

        try:
            yield state
        except Exception as exc:
            duration_ms = (time.perf_counter() - start) * 1000.0
            status_code = state.get("status_code") or getattr(exc, "status_code", None)
            if span is not None:
                span.set_attribute("sentinel.duration_ms", round(duration_ms, 3))
                if status_code is not None:
                    span.set_attribute("http.response.status_code", int(status_code))
                span.record_exception(exc)
                span_cm.__exit__(type(exc), exc, exc.__traceback__)
            if isinstance(status_code, int) and 400 <= status_code < 500:
                self._logger.warning(
                    "Sentinel SDK rejected (%s): operation=%s transport=%s target=%s duration_ms=%.2f detail=%s",
                    status_code,
                    operation,
                    self._transport,
                    target,
                    duration_ms,
                    str(exc),
                )
            else:
                self._logger.error(
                    "Sentinel SDK failure (%s): operation=%s transport=%s target=%s duration_ms=%.2f detail=%s",
                    status_code if status_code is not None else "transport",
                    operation,
                    self._transport,
                    target,
                    duration_ms,
                    str(exc),
                )
            raise
        else:
            duration_ms = (time.perf_counter() - start) * 1000.0
            if span is not None:
                span.set_attribute("sentinel.duration_ms", round(duration_ms, 3))
                span_cm.__exit__(None, None, None)
            if duration_ms >= self._slow_threshold_ms:
                self._logger.warning(
                    "Sentinel SDK slow request: operation=%s transport=%s target=%s duration_ms=%.2f threshold_ms=%.0f",
                    operation,
                    self._transport,
                    target,
                    duration_ms,
                    self._slow_threshold_ms,
                )
            else:
                self.trace(
                    "Sentinel SDK <- %s (%s) target=%s status=OK duration_ms=%.2f",
                    operation,
                    self._transport,
                    target,
                    duration_ms,
                )
