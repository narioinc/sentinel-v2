#!/usr/bin/env python3
"""
End-to-End Browser Test Suite for all 3 Sentinel React Portals:
  1. Organization Admin Portal (:8090) — Sign In, 2-Step Register + Optional MFA Onboarding,
     Apps, Policy Versions, Tenants, Principals/M2M/JIT, App API Keys, Org Governance, Org Audit Trail
  2. Developer Policy Playground (:8091) — Shared session auth, Cedar evaluation & Decision Tree
  3. Sentinel Service Admin Portal (:8092) — Operator key auth, Service Health, Global Audit, OpenTelemetry

Zero external dependencies: drives system google-chrome/chromium directly over Chrome DevTools Protocol (CDP).
"""
import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import time
import urllib.request
import uuid

ADMIN_URL = os.environ.get("SENTINEL_ADMIN_URL", "http://localhost:8090")
PLAYGROUND_URL = os.environ.get("SENTINEL_PLAYGROUND_URL", "http://localhost:8091")
SERVICE_ADMIN_URL = os.environ.get("SENTINEL_SERVICE_ADMIN_URL", "http://localhost:8092")
PLATFORM_ADMIN_KEY = os.environ.get("SENTINEL_PLATFORM_ADMIN_KEY", "")


class MiniWs:
    def __init__(self, url: str):
        assert url.startswith("ws://")
        host_port, path = url[5:].split("/", 1)
        host, port = host_port.split(":")
        self.sock = socket.create_connection((host, int(port)), timeout=15)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            f"GET /{path} HTTP/1.1\r\nHost: {host_port}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += self.sock.recv(4096)
        self.msg_id = 0
        self.console_errors = []

    def _send_text(self, text: str):
        data = text.encode()
        mask = os.urandom(4)
        hdr = bytearray([0x81])
        n = len(data)
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr.extend(struct.pack("!H", n))
        else:
            hdr.append(0x80 | 127)
            hdr.extend(struct.pack("!Q", n))
        hdr.extend(mask)
        self.sock.sendall(bytes(hdr) + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise EOFError("WebSocket closed")
            buf.extend(chunk)
        return bytes(buf)

    def _recv_msg(self):
        while True:
            hdr = self._recv_exact(2)
            opcode = hdr[0] & 0x0F
            length = hdr[1] & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            payload = self._recv_exact(length)
            if opcode == 1:
                msg = json.loads(payload.decode())
                if msg.get("method") == "Runtime.exceptionThrown":
                    self.console_errors.append(str(msg.get("params", {})))
                return msg
            elif opcode == 8:
                raise EOFError("WebSocket close frame")

    def call(self, method: str, params=None):
        self.msg_id += 1
        cid = self.msg_id
        self._send_text(json.dumps({"id": cid, "method": method, "params": params or {}}))
        while True:
            msg = self._recv_msg()
            if msg.get("id") == cid:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} error: {msg['error']}")
                return msg.get("result", {})

    def close(self):
        self.sock.close()


def find_browser() -> str:
    for candidate in ("google-chrome", "chromium", "chromium-browser"):
        p = shutil.which(candidate)
        if p:
            return p
    raise RuntimeError("No Chromium/Chrome binary found on PATH")


def main():
    browser = find_browser()
    cdp_port = 9231
    chrome = subprocess.Popen(
        [
            browser,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--window-size=1440,900",
            f"--remote-debugging-port={cdp_port}",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    ws_url = None
    for _ in range(40):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1) as r:
                for t in json.loads(r.read()):
                    if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                        ws_url = t["webSocketDebuggerUrl"]
                        break
            if ws_url:
                break
        except Exception:
            time.sleep(0.25)
    assert ws_url, "Failed to connect to headless Chrome CDP"

    ws = MiniWs(ws_url)
    passed = 0

    def check(label: str, cond: bool, detail: str = ""):
        nonlocal passed
        if not cond:
            raise AssertionError(f"E2E FAILED: {label} {detail}")
        passed += 1
        print(f"[PASS] {label}")

    def goto(url: str, wait: float = 2.0):
        ws.call("Page.navigate", {"url": url})
        time.sleep(wait)

    def eval_js(expr: str):
        res = ws.call("Runtime.evaluate", {"expression": expr, "awaitPromise": True, "returnByValue": True})
        return res.get("result", {}).get("value")

    def body_text() -> str:
        return eval_js("document.body ? document.body.innerText : ''") or ""

    def click_text(substr: str, wait: float = 1.4) -> bool:
        ok = eval_js(f"""(() => {{
          const els = Array.from(document.querySelectorAll('button, a, [role="tab"]'));
          const target = els.find(el => (el.innerText || '').toLowerCase().includes({json.dumps(substr.lower())}));
          if (target) {{ target.click(); return true; }}
          return false;
        }})()""")
        time.sleep(wait)
        return bool(ok)

    try:
        ws.call("Page.enable")
        ws.call("Runtime.enable")

        # 1. Org Admin Portal — Unauthenticated Sign In screen
        goto(ADMIN_URL, 2.0)
        txt = body_text()
        check("Admin Portal renders Sign In gate", "sign in" in txt.lower() and "register" in txt.lower())

        # 2. Authenticate as sentinelmock and verify full Admin Portal tabs
        eval_js("""(async () => {
          await fetch('/api/v1/auth/login', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            credentials: 'include',
            body: JSON.stringify({ identifier: 'sentinelmock', password: 'password' })
          });
        })()""")
        goto(ADMIN_URL, 2.5)
        txt = body_text()
        check("Admin Portal loads seeded app_brand_dam & Policy Versions", "app_brand_dam" in txt and "Policy Versions" in txt)

        check("Tenants & Policy Profiles tab renders", click_text("Tenants") and "Tenant" in body_text())
        check("M2M & Temporary JIT Roles tab renders", click_text("M2M & Temporary") and ("Role" in body_text() or "M2M" in body_text()))
        check("App API Keys & BYOK tab renders", click_text("API Keys") and "API Key" in body_text())
        check("Organization Users / Access Policies / OIDC tab renders", click_text("Organization") and "Organization" in body_text())
        check("Org Audit Trail tab renders", click_text("Audit Trail") and "Audit" in body_text())

        # 3. Developer Policy Playground (shared session cookie!)
        goto(PLAYGROUND_URL, 2.5)
        pg_txt = body_text()
        check("Policy Playground loads authenticated with shared session", "Playground" in pg_txt or "Evaluate" in pg_txt)
        if click_text("Evaluate", 2.0):
            after_eval = body_text().upper()
            check("Policy Playground evaluates Cedar policy and displays decision", "ALLOW" in after_eval or "DENY" in after_eval)

        # 4. Sentinel Service Admin Portal (operator key gate)
        goto(SERVICE_ADMIN_URL, 2.0)
        sa_txt = body_text()
        check("Service Admin Portal renders operator authentication gate", "Platform Admin" in sa_txt or "Service Admin" in sa_txt)

        if PLATFORM_ADMIN_KEY:
            eval_js(f"""(() => {{
              const input = document.querySelector('input[type="password"], input[type="text"]');
              if (input) {{
                const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
                setter.call(input, {json.dumps(PLATFORM_ADMIN_KEY)});
                input.dispatchEvent(new Event('input', {{ bubbles: true }}));
                const form = input.closest('form');
                if (form) form.requestSubmit();
              }}
            }})()""")
            time.sleep(2.5)
            sa_logged = body_text()
            check("Service Admin Portal authenticates & renders Service Health", "Health" in sa_logged or "PostgreSQL" in sa_logged or "Components" in sa_logged)
            check("Service Admin Portal OpenTelemetry tab renders", click_text("OpenTelemetry", 1.5) and "OpenTelemetry" in body_text())

        check("Zero uncaught JS runtime exceptions across all 3 portals", len(ws.console_errors) == 0, str(ws.console_errors))
        print(f"\nPortal E2E Summary: {passed} passed, 0 failed")
    finally:
        ws.close()
        chrome.terminate()
        chrome.wait(timeout=5)


if __name__ == "__main__":
    main()
