import json
import logging
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from sentinel_authz import (
    CanRequest,
    PrincipalInput,
    ResourceInput,
    SentinelClient,
    SentinelClientOptions,
    SentinelError,
    SentinelForbiddenError,
    SentinelNotFoundError,
    SentinelUnauthorizedError,
    SentinelValidationError,
    Transport,
)
from sentinel_authz.telemetry import TRACE_LEVEL


class _RecordingHandler(logging.Handler):
    def __init__(self):
        super().__init__(level=TRACE_LEVEL)
        self.records: list[tuple[int, str]] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append((record.levelno, self.format(record)))


class _MockSentinelHandler(BaseHTTPRequestHandler):
    seen_headers: list[dict[str, str]] = []
    delay_seconds: float = 0.0

    def _record_and_delay(self):
        self.__class__.seen_headers.append({k.lower(): v for k, v in self.headers.items()})
        if self.__class__.delay_seconds > 0:
            time.sleep(self.__class__.delay_seconds)

    def _send_json(self, code: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self._record_and_delay()
        if self.path.endswith("/authorize/can"):
            self._send_json(200, {"allowed": True, "decision": "Allow", "policyVersion": 2})
        elif self.path.endswith("/authorize/can-batch"):
            self._send_json(200, {"policyVersion": 2, "results": [{"correlationId": "c1", "allowed": True}]})
        elif self.path.endswith("/authorize/permissions"):
            self._send_json(200, {"policyVersion": 2, "permissions": ["View", "Edit"]})
        elif self.path.endswith("/authorize/explain"):
            self._send_json(200, {"allowed": True, "decision": "Allow", "determiningPolicies": ["p1"]})
        else:
            self._send_json(403, {"title": "Denied"})

    def do_GET(self):
        self._record_and_delay()
        status_map = {
            "/api/v1/apps/a400/policies": 400,
            "/api/v1/apps/a401/policies": 401,
            "/api/v1/apps/a403/policies": 403,
            "/api/v1/apps/a404/policies": 404,
            "/api/v1/apps/a422/policies": 422,
            "/api/v1/apps/a500/policies": 500,
        }
        code = status_map.get(self.path, 403)
        self._send_json(code, {"title": f"err-{code}"})

    def do_DELETE(self):
        self._record_and_delay()
        if self.path.endswith("/k-ok"):
            self.send_response(204)
            self.end_headers()
        else:
            self._send_json(404, {"title": "not found"})

    def log_message(self, format, *args):
        pass


class TestSentinelPythonSdk(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), _MockSentinelHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _MockSentinelHandler.seen_headers.clear()
        _MockSentinelHandler.delay_seconds = 0.0

    def test_auth_headers_and_data_plane_methods(self):
        with SentinelClient(
            SentinelClientOptions(
                endpoint=f"http://127.0.0.1:{self.port}",
                transport=Transport.HTTP,
                default_app_id="app_demo",
                api_key="snt_live_py_key",
                platform_admin_key="adm_py",
                oauth_client_id="m2m_py",
                bearer_token_provider=lambda: "jwt_py",
                auth_headers_provider=lambda _ctx: {"X-Custom-Hmac": "sig-py"},
            )
        ) as client:
            can = client.authz.can(
                CanRequest(
                    principal=PrincipalInput("User", "alice"),
                    action="View",
                    resource=ResourceInput("Document", "doc1"),
                )
            )
            self.assertTrue(can["allowed"])
            h = _MockSentinelHandler.seen_headers[0]
            self.assertEqual(h.get("x-api-key"), "snt_live_py_key")
            self.assertEqual(h.get("authorization"), "Bearer jwt_py")
            self.assertEqual(h.get("x-platform-admin-key"), "adm_py")
            self.assertEqual(h.get("x-oauth-client-id"), "m2m_py")
            self.assertEqual(h.get("x-custom-hmac"), "sig-py")

            batch = client.authz.can_batch({"principal": {"type": "User", "id": "alice"}, "items": []})
            self.assertTrue(batch["results"][0]["allowed"])

            perms = client.authz.permissions({"principal": {"type": "User", "id": "alice"}, "resource": {"type": "Doc", "id": "1"}})
            self.assertIn("Edit", perms["permissions"])

            explain = client.authz.explain({"principal": {"type": "User", "id": "alice"}, "action": "View", "resource": {"type": "Doc", "id": "1"}})
            self.assertEqual(explain["determiningPolicies"], ["p1"])

    def test_delete_and_error_status_mapping(self):
        with SentinelClient(
            SentinelClientOptions(endpoint=f"http://127.0.0.1:{self.port}", default_app_id="app_demo")
        ) as client:
            self.assertTrue(client.api_keys.revoke("k-ok"))
            self.assertFalse(client.api_keys.revoke("k-missing"))

            with self.assertRaises(SentinelValidationError):
                client.policies.list("a400")
            with self.assertRaises(SentinelValidationError):
                client.policies.list("a422")
            with self.assertRaises(SentinelUnauthorizedError):
                client.policies.list("a401")
            with self.assertRaises(SentinelForbiddenError):
                client.policies.list("a403")
            with self.assertRaises(SentinelNotFoundError):
                client.policies.list("a404")
            with self.assertRaises(SentinelError):
                client.policies.list("a500")

    def test_missing_app_id_raises_value_error(self):
        with SentinelClient(SentinelClientOptions(endpoint=f"http://127.0.0.1:{self.port}")) as client:
            with self.assertRaises(ValueError):
                client.policies.list()

    def test_structured_logging_levels_and_otel_graceful_fallback(self):
        logger = logging.getLogger("sentinel_py_unit_test")
        logger.setLevel(TRACE_LEVEL)
        logger.propagate = False
        rec = _RecordingHandler()
        logger.handlers = [rec]

        with SentinelClient(
            SentinelClientOptions(
                endpoint=f"http://127.0.0.1:{self.port}",
                default_app_id="app_obs",
                api_key="snt_live_never_log_me",
                logger=logger,
                enable_opentelemetry=True,
                slow_request_threshold_ms=10.0,
            )
        ) as client:
            # INFO on init without leaking API key
            self.assertTrue(any(lvl == logging.INFO and "initialized" in msg for lvl, msg in rec.records))
            self.assertFalse(any("snt_live_never_log_me" in msg for _, msg in rec.records))

            # TRACE on normal call
            client.authz.can(CanRequest(PrincipalInput("User", "a"), "View", ResourceInput("Doc", "1")))
            self.assertTrue(any(lvl == TRACE_LEVEL and "status=OK" in msg for lvl, msg in rec.records))

            # WARN on slow call
            _MockSentinelHandler.delay_seconds = 0.025
            client.authz.can(CanRequest(PrincipalInput("User", "a"), "View", ResourceInput("Doc", "1")))
            _MockSentinelHandler.delay_seconds = 0.0
            self.assertTrue(any(lvl == logging.WARNING and "slow request" in msg for lvl, msg in rec.records))

            # WARN on 403
            with self.assertRaises(SentinelForbiddenError):
                client.policies.list("a403")
            self.assertTrue(any(lvl == logging.WARNING and "rejected (403)" in msg for lvl, msg in rec.records))

            # ERROR on 500
            with self.assertRaises(SentinelError):
                client.policies.list("a500")
            self.assertTrue(any(lvl == logging.ERROR and "failure (500)" in msg for lvl, msg in rec.records))


if __name__ == "__main__":
    unittest.main()
