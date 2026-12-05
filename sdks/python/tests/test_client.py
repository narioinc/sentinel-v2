import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from sentinel_authz import (
    CanRequest,
    PrincipalInput,
    ResourceInput,
    SentinelClient,
    SentinelClientOptions,
    SentinelForbiddenError,
    Transport,
)


class _MockSentinelHandler(BaseHTTPRequestHandler):
    seen_keys = []

    def do_POST(self):
        self.__class__.seen_keys.append(self.headers.get("X-Api-Key"))
        if self.path == "/api/v1/apps/app_demo/authorize/can":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"allowed": True, "decision": "Allow", "policyVersion": 1}).encode("utf-8"))
            return
        self.send_response(403)
        self.end_headers()
        self.wfile.write(b'{"title":"API Key Policy Denied"}')

    def do_GET(self):
        self.__class__.seen_keys.append(self.headers.get("X-Api-Key"))
        self.send_response(403)
        self.end_headers()
        self.wfile.write(b'{"title":"API Key Policy Denied"}')

    def log_message(self, format, *args):
        pass


class TestSentinelPythonSdk(unittest.TestCase):
    def test_http_can_and_forbidden_mapping(self):
        server = HTTPServer(("127.0.0.1", 0), _MockSentinelHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with SentinelClient(
                SentinelClientOptions(
                    endpoint=f"http://127.0.0.1:{port}",
                    transport=Transport.HTTP,
                    default_app_id="app_demo",
                    api_key="snt_live_py_key",
                )
            ) as client:
                res = client.authz.can(
                    CanRequest(
                        principal=PrincipalInput("User", "alice"),
                        action="View",
                        resource=ResourceInput("Document", "doc1"),
                    )
                )
                self.assertTrue(res["allowed"])
                self.assertIn("snt_live_py_key", _MockSentinelHandler.seen_keys)

                with self.assertRaises(SentinelForbiddenError):
                    client.tenants.list()
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
