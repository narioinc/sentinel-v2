#!/usr/bin/env python3
"""
Cross-Language SDK & Data-Plane Conformance Runner.
Executes `tests/sdk-conformance/cases.json` against a live Sentinel PDP (:8082)
verifying CheckCan, CheckCanBatch, GetPermissions, ExplainDecision, 401 invalid key,
and 403 least-privilege key enforcement.
"""
import json
import os
import pathlib
import sys
import urllib.error
import urllib.request

PDP_URL = os.environ.get("SENTINEL_PDP_HTTP_URL", "http://127.0.0.1:8082").rstrip("/")
CONTROL_URL = os.environ.get("SENTINEL_CONTROL_URL", "http://127.0.0.1:8080").rstrip("/")
ADMIN_KEY = os.environ.get("SENTINEL_PLATFORM_ADMIN_KEY", "")


def http_json(url: str, method: str, headers: dict, body=None):
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode() if body is not None else None,
        headers={**headers, "Content-Type": "application/json"},
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw}


def main():
    assert ADMIN_KEY, "SENTINEL_PLATFORM_ADMIN_KEY must be set"
    cases_path = pathlib.Path(__file__).parent / "cases.json"
    spec = json.loads(cases_path.read_text())
    app_id = spec["appId"]

    # Mint a fresh scoped authorize:check + authorize:explain key
    st, key_resp = http_json(
        f"{CONTROL_URL}/api/v1/apps/{app_id}/api-keys",
        "POST",
        {"X-Platform-Admin-Key": ADMIN_KEY},
        {
            "name": "sdk-conformance-runner",
            "policy": {
                "statements": [
                    {"effect": "Allow", "resources": ["authorize"], "actions": ["check", "explain"]}
                ]
            },
        },
    )
    assert st == 201, f"Failed to mint conformance key: {st} {key_resp}"
    api_key = key_resp.get("plainTextKey") or key_resp.get("apiKey") or ""
    assert api_key, "No plaintext key returned"
    key_hdr = {"X-API-Key": api_key}

    passed = 0

    def ok(msg: str):
        nonlocal passed
        passed += 1
        print(f"[PASS] {msg}")

    # 1. CheckCan cases
    for c in spec["canCases"]:
        st, res = http_json(
            f"{PDP_URL}/api/v1/apps/{app_id}/authorize/can",
            "POST",
            key_hdr,
            {"principal": c["principal"], "action": c["action"], "resource": c["resource"]},
        )
        assert st == 200, f"{c['name']}: HTTP {st} {res}"
        assert res["allowed"] is c["expectedAllowed"], f"{c['name']}: expected {c['expectedAllowed']}, got {res}"
        ok(f"CheckCan::{c['name']} -> {res['allowed']}")

    # 2. CheckCanBatch case
    bc = spec["batchCase"]
    st, res = http_json(
        f"{PDP_URL}/api/v1/apps/{app_id}/authorize/can-batch",
        "POST",
        key_hdr,
        {
            "principal": bc["principal"],
            "items": [
                {"correlationId": i["correlationId"], "action": i["action"], "resource": i["resource"]}
                for i in bc["items"]
            ],
        },
    )
    assert st == 200, f"CheckCanBatch: HTTP {st} {res}"
    by_id = {r["correlationId"]: r["allowed"] for r in res["results"]}
    for item in bc["items"]:
        assert by_id[item["correlationId"]] is item["expectedAllowed"]
    ok(f"CheckCanBatch::mixed ({len(bc['items'])} items)")

    # 3. GetPermissions case
    pc = spec["permissionsCase"]
    st, res = http_json(
        f"{PDP_URL}/api/v1/apps/{app_id}/authorize/permissions",
        "POST",
        key_hdr,
        {"principal": pc["principal"], "resource": pc["resource"]},
    )
    assert st == 200, f"GetPermissions: HTTP {st} {res}"
    perms = set(res["permissions"])
    for a in pc["mustContain"]:
        assert a in perms, f"Expected {a} in {perms}"
    for a in pc["mustNotContain"]:
        assert a not in perms, f"Did not expect {a} in {perms}"
    ok(f"GetPermissions::Viewer -> {sorted(perms)}")

    # 4. ExplainDecision case
    st, res = http_json(
        f"{PDP_URL}/api/v1/apps/{app_id}/authorize/explain",
        "POST",
        key_hdr,
        {
            "principal": {"type": "User", "id": "alice"},
            "action": "View",
            "resource": {"type": "Asset", "id": "hero-banner-q4"},
        },
    )
    assert st == 200 and res["allowed"] is True and len(res.get("determiningPolicies", [])) > 0
    ok(f"ExplainDecision::owner-self-service -> {res['determiningPolicies']}")

    # 5. Negative auth: invalid API key -> 401
    st, _ = http_json(
        f"{PDP_URL}/api/v1/apps/{app_id}/authorize/can",
        "POST",
        {"X-API-Key": "snt_live_invalid_key_0000"},
        {"principal": {"type": "User", "id": "alice"}, "action": "View", "resource": {"type": "Asset", "id": "hero-banner-q4"}},
    )
    assert st == 401, f"Expected 401 for invalid key, got {st}"
    ok("Negative::InvalidKey -> 401")

    # 6. Negative auth: authorize-only key on control plane -> 403
    st, _ = http_json(f"{CONTROL_URL}/api/v1/apps/{app_id}/policies", "GET", key_hdr)
    assert st == 403, f"Expected 403 for authorize-only key on /policies, got {st}"
    ok("Negative::LeastPrivilegeKey -> 403 on /policies")

    print(f"\nSDK Conformance Summary: {passed} passed, 0 failed")


if __name__ == "__main__":
    main()
