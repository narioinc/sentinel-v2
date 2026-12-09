#!/usr/bin/env python3
"""
Live End-to-End Test: Keycloak 26.1 as BOTH OIDC and SAML 2.0 Identity Provider
against Sentinel running in local Minikube.

Verifies:
  1. Provision real Keycloak realm (`sentinel-e2e`), groups (`Sentinel-Admins`, `Sentinel-Devs`),
     and real Keycloak users (`kc-admin@example.com`, `kc-dev@example.com`).
  2. Configure real Keycloak OIDC Client (Authorization Code + PKCE + `groups` claim mapper)
     and register it in Sentinel (`/api/v1/org/oidc-providers`).
  3. Perform real browser-flow OIDC login (`GET /api/v1/auth/oidc/{id}/start` -> Keycloak HTML login
     form POST -> `GET /api/v1/auth/oidc/{id}/callback` -> `sentinel_session` cookie -> `/api/v1/auth/me`
     verifying JIT provisioning & `Admin` role from Keycloak group!).
  4. Configure real Keycloak SAML 2.0 Client (using Keycloak's real realm RSA X.509 signing certificate,
     `email` / `name` / `groups` SAML attribute mappers) and register it in Sentinel (`/api/v1/org/saml-providers`).
  5. Perform real browser-flow SAML 2.0 login (`GET /api/v1/auth/saml/{id}/start` -> Keycloak HTML login
     form POST -> Keycloak auto-submit signed `SAMLResponse` -> `POST /api/v1/auth/saml/{id}/acs` ->
     `sentinel_session` cookie -> `/api/v1/auth/me` verifying JIT provisioning & `Developer` role!).
"""

from __future__ import annotations

import html
import http.cookiejar
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

SENTINEL_URL = os.environ.get("SENTINEL_CONTROL_URL", "http://127.0.0.1:8080").rstrip("/")
KEYCLOAK_BROWSER_URL = os.environ.get("KEYCLOAK_BROWSER_URL", "http://127.0.0.1:8180").rstrip("/")
# Inside Minikube, Sentinel talks to Keycloak over cluster DNS OR port-forwarded URL
KEYCLOAK_INTERNAL_URL = os.environ.get("KEYCLOAK_INTERNAL_URL", "http://keycloak.rbac-v3.svc.cluster.local:8080").rstrip("/")
REALM = os.environ.get("KEYCLOAK_REALM", "sentinel-e2e")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_opener(follow_redirects: bool = False):
    cj = http.cookiejar.CookieJar()
    handlers = [urllib.request.HTTPCookieProcessor(cj)]
    if not follow_redirects:
        handlers.append(NoRedirect())
    return urllib.request.build_opener(*handlers), cj


def http_json(method: str, url: str, body=None, headers=None, opener=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    op = opener or urllib.request.build_opener()
    try:
        with op.open(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw.strip() else None)
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        return e.code, raw


def kc_admin_token() -> str:
    form = urllib.parse.urlencode({
        "grant_type": "password",
        "client_id": "admin-cli",
        "username": "admin",
        "password": "admin",
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{KEYCLOAK_BROWSER_URL}/realms/master/protocol/openid-connect/token",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))["access_token"]


def setup_keycloak_realm_and_users(token: str) -> tuple[str, str]:
    auth = {"Authorization": f"Bearer {token}"}

    # 1. Recreate realm cleanly
    http_json("DELETE", f"{KEYCLOAK_BROWSER_URL}/admin/realms/{REALM}", headers=auth)
    status, _ = http_json(
        "POST",
        f"{KEYCLOAK_BROWSER_URL}/admin/realms",
        {"realm": REALM, "enabled": True, "sslRequired": "none"},
        headers=auth,
    )
    assert status in (201, 409), f"Failed creating realm: {status}"

    # 2. Create groups
    group_ids = {}
    for gname in ("Sentinel-Admins", "Sentinel-Devs"):
        http_json("POST", f"{KEYCLOAK_BROWSER_URL}/admin/realms/{REALM}/groups", {"name": gname}, headers=auth)
    _, groups = http_json("GET", f"{KEYCLOAK_BROWSER_URL}/admin/realms/{REALM}/groups", headers=auth)
    for g in groups:
        group_ids[g["name"]] = g["id"]

    # 3. Create users + set passwords + assign groups
    for username, email, first, last, group_name in [
        ("kc-admin", "kc-admin@example.com", "Keycloak", "Admin", "Sentinel-Admins"),
        ("kc-dev", "kc-dev@example.com", "Keycloak", "Developer", "Sentinel-Devs"),
    ]:
        st, _ = http_json(
            "POST",
            f"{KEYCLOAK_BROWSER_URL}/admin/realms/{REALM}/users",
            {
                "username": username,
                "email": email,
                "firstName": first,
                "lastName": last,
                "enabled": True,
                "emailVerified": True,
                "credentials": [{"type": "password", "value": "Password123!", "temporary": False}],
            },
            headers=auth,
        )
        assert st == 201, f"Failed creating user {username}: {st}"
        _, found = http_json("GET", f"{KEYCLOAK_BROWSER_URL}/admin/realms/{REALM}/users?username={username}", headers=auth)
        uid = found[0]["id"]
        st_g, _ = http_json(
            "PUT",
            f"{KEYCLOAK_BROWSER_URL}/admin/realms/{REALM}/users/{uid}/groups/{group_ids[group_name]}",
            headers=auth,
        )
        assert st_g == 204, f"Failed assigning group {group_name}: {st_g}"

    # 4. Create OIDC Client with groups mapper
    oidc_secret = "sentinel-kc-oidc-secret-123"
    st, _ = http_json(
        "POST",
        f"{KEYCLOAK_BROWSER_URL}/admin/realms/{REALM}/clients",
        {
            "clientId": "sentinel-oidc-client",
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": False,
            "secret": oidc_secret,
            "standardFlowEnabled": True,
            "redirectUris": [f"{SENTINEL_URL}/api/v1/auth/oidc/keycloak-oidc/callback", "http://localhost:*/api/v1/auth/oidc/*"],
            "attributes": {"pkce.code.challenge.method": "S256"},
            "protocolMappers": [
                {
                    "name": "groups",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-group-membership-mapper",
                    "config": {
                        "full.path": "false",
                        "id.token.claim": "true",
                        "access.token.claim": "true",
                        "userinfo.token.claim": "true",
                        "claim.name": "groups",
                    },
                }
            ],
        },
        headers=auth,
    )
    assert st == 201, f"Failed creating OIDC client: {st}"

    # 5. Create SAML 2.0 Client with email, name & groups attribute mappers
    sp_entity_id = f"{SENTINEL_URL}/api/v1/auth/saml/keycloak-saml/metadata"
    acs_url = f"{SENTINEL_URL}/api/v1/auth/saml/keycloak-saml/acs"
    st, _ = http_json(
        "POST",
        f"{KEYCLOAK_BROWSER_URL}/admin/realms/{REALM}/clients",
        {
            "clientId": sp_entity_id,
            "name": "Sentinel SAML 2.0 SP",
            "enabled": True,
            "protocol": "saml",
            "frontchannelLogout": False,
            "redirectUris": [acs_url],
            "attributes": {
                "saml.authnstatement": "true",
                "saml.assertion.signature": "true",
                "saml.server.signature": "true",
                "saml.client.signature": "false",
                "saml.force.post.binding": "true",
                "saml_force_name_id_format": "true",
                "saml_name_id_format": "email",
                "saml_assertion_consumer_url_post": acs_url,
            },
            "protocolMappers": [
                {
                    "name": "email",
                    "protocol": "saml",
                    "protocolMapper": "saml-user-property-mapper",
                    "config": {
                        "user.attribute": "email",
                        "attribute.name": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
                        "attribute.nameformat": "Basic",
                    },
                },
                {
                    "name": "displayName",
                    "protocol": "saml",
                    "protocolMapper": "saml-user-property-mapper",
                    "config": {
                        "user.attribute": "firstName",
                        "attribute.name": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
                        "attribute.nameformat": "Basic",
                    },
                },
                {
                    "name": "groups",
                    "protocol": "saml",
                    "protocolMapper": "saml-group-membership-mapper",
                    "config": {
                        "attribute.name": "groups",
                        "attribute.nameformat": "Basic",
                        "full.path": "false",
                        "single": "false",
                    },
                },
            ],
        },
        headers=auth,
    )
    assert st == 201, f"Failed creating SAML client: {st}"

    # 6. Fetch realm RSA signing certificate from Keycloak SAML IdP descriptor
    with urllib.request.urlopen(f"{KEYCLOAK_BROWSER_URL}/realms/{REALM}/protocol/saml/descriptor", timeout=20) as r:
        idp_meta = r.read().decode("utf-8")
    m = re.search(r"<ds:X509Certificate>\s*([^<]+?)\s*</ds:X509Certificate>", idp_meta)
    assert m, "Could not extract X509Certificate from Keycloak SAML descriptor"
    cert_b64 = re.sub(r"\s+", "", m.group(1))
    cert_pem = "-----BEGIN CERTIFICATE-----\n" + "\n".join(cert_b64[i : i + 64] for i in range(0, len(cert_b64), 64)) + "\n-----END CERTIFICATE-----"

    return oidc_secret, cert_pem


def run_browser_login_on_keycloak(opener, start_url: str, username: str, password: str) -> tuple[int, str, dict]:
    """Starts SSO at Sentinel, follows redirect to Keycloak, submits Keycloak's real login form."""
    # Step 1: Sentinel /start -> 302 to Keycloak
    req = urllib.request.Request(start_url, method="GET")
    try:
        opener.open(req, timeout=20)
        raise AssertionError("Expected 302 redirect from Sentinel /start")
    except urllib.error.HTTPError as e:
        assert e.code in (302, 303), f"Expected 302 from /start, got {e.code}: {e.read().decode()}"
        kc_auth_url = e.headers["Location"]

    # Rewrite cluster-internal Keycloak URL to local port-forwarded URL for our browser simulator
    kc_auth_url = kc_auth_url.replace(KEYCLOAK_INTERNAL_URL, KEYCLOAK_BROWSER_URL)

    # Step 2: Load Keycloak login HTML page & capture all Set-Cookie values (including Secure over localhost)
    with opener.open(urllib.request.Request(kc_auth_url, method="GET"), timeout=20) as resp:
        login_html = resp.read().decode("utf-8")
        raw_cookies = resp.headers.get_all("Set-Cookie") or []

    kc_cookie_pairs = [c.split(";", 1)[0].strip() for c in raw_cookies if "=" in c]
    kc_cookie_header = "; ".join(kc_cookie_pairs)

    m_action = re.search(r'<form[^>]+id="kc-form-login"[^>]+action="([^"]+)"', login_html)
    if not m_action:
        m_action = re.search(r'<form[^>]+action="([^"]+)"[^>]+id="kc-form-login"', login_html)
    assert m_action, f"Could not find Keycloak login form action in HTML (len={len(login_html)})"
    action_url = html.unescape(m_action.group(1)).replace(KEYCLOAK_INTERNAL_URL, KEYCLOAK_BROWSER_URL)

    # Step 3: Submit credentials to Keycloak with its session cookies
    form_data = urllib.parse.urlencode({"username": username, "password": password, "credentialId": ""}).encode("utf-8")
    post_hdrs = {"Content-Type": "application/x-www-form-urlencoded"}
    if kc_cookie_header:
        post_hdrs["Cookie"] = kc_cookie_header
    post_req = urllib.request.Request(
        action_url,
        data=form_data,
        headers=post_hdrs,
        method="POST",
    )
    try:
        with opener.open(post_req, timeout=20) as resp:
            return resp.status, resp.read().decode("utf-8"), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace"), dict(e.headers)


def main():
    print(f"=== Live Keycloak OIDC + SAML 2.0 E2E Test ===")
    print(f"Sentinel: {SENTINEL_URL} | Keycloak (browser): {KEYCLOAK_BROWSER_URL} | Keycloak (internal): {KEYCLOAK_INTERNAL_URL}")

    # 1. Provision Keycloak realm, users, OIDC client & SAML client
    kc_tok = kc_admin_token()
    oidc_secret, idp_cert_pem = setup_keycloak_realm_and_users(kc_tok)
    print("[PASS] Keycloak realm 'sentinel-e2e', users (kc-admin, kc-dev), OIDC client & SAML 2.0 client provisioned")

    # 2. Log in to Sentinel as Org Admin (sentinelmock / password)
    admin_op, _ = make_opener(follow_redirects=False)
    st, login_body = http_json(
        "POST",
        f"{SENTINEL_URL}/api/v1/auth/login",
        {"identifier": "sentinelmock", "password": "password"},
        opener=admin_op,
    )
    assert st == 200, f"Sentinel admin login failed: {st} {login_body}"

    # 3. Register Keycloak OIDC provider in Sentinel
    # Note: IssuerUrl uses KEYCLOAK_INTERNAL_URL so Sentinel pods in Minikube reach Keycloak's discovery/token/JWKS directly!
    # We test with KEYCLOAK_BROWSER_URL when running in-process or KEYCLOAK_INTERNAL_URL in Minikube.
    oidc_issuer = f"{KEYCLOAK_INTERNAL_URL}/realms/{REALM}"
    st, body = http_json(
        "POST",
        f"{SENTINEL_URL}/api/v1/org/oidc-providers",
        {
            "providerId": "keycloak-oidc",
            "displayName": "Keycloak Corporate OIDC",
            "providerType": "GenericOidc",
            "issuerUrl": oidc_issuer,
            "clientId": "sentinel-oidc-client",
            "clientSecret": oidc_secret,
            "scopes": "openid profile email",
            "enabled": True,
            "autoProvisionUsers": True,
            "defaultAppIds": ["app_brand_dam"],
            "groupClaimName": "groups",
            "groupMappings": {
                "Sentinel-Admins": {"role": "Admin", "assignedAppIds": ["app_brand_dam"]}
            },
        },
        opener=admin_op,
    )
    assert st in (200, 201), f"Failed registering OIDC provider in Sentinel: {st} {body}"
    print("[PASS] Registered Keycloak OIDC provider in Sentinel")

    # 4. Register Keycloak SAML 2.0 provider in Sentinel
    sp_entity_id = f"{SENTINEL_URL}/api/v1/auth/saml/keycloak-saml/metadata"
    st, body = http_json(
        "POST",
        f"{SENTINEL_URL}/api/v1/org/saml-providers",
        {
            "providerId": "keycloak-saml",
            "displayName": "Keycloak Corporate SAML 2.0",
            "providerType": "GenericSaml",
            "idpEntityId": f"{KEYCLOAK_INTERNAL_URL}/realms/{REALM}",
            "ssoUrl": f"{KEYCLOAK_INTERNAL_URL}/realms/{REALM}/protocol/saml",
            "idpCertificatePem": idp_cert_pem,
            "spEntityId": sp_entity_id,
            "enabled": True,
            "autoProvisionUsers": True,
            "defaultAppIds": ["app_brand_dam"],
            "groupsAttribute": "groups",
            "groupMappings": {
                "Sentinel-Devs": {"role": "Developer", "assignedAppIds": ["app_brand_dam"]}
            },
        },
        opener=admin_op,
    )
    assert st in (200, 201), f"Failed registering SAML provider in Sentinel: {st} {body}"
    print("[PASS] Registered Keycloak SAML 2.0 provider in Sentinel")

    # 5. Live OIDC Login Flow with real Keycloak user `kc-admin` (group: Sentinel-Admins -> Sentinel Admin!)
    oidc_op, _ = make_opener(follow_redirects=False)
    code, body, hdrs = run_browser_login_on_keycloak(
        oidc_op,
        f"{SENTINEL_URL}/api/v1/auth/oidc/keycloak-oidc/start?returnUrl=/console",
        "kc-admin",
        "Password123!",
    )
    assert code in (302, 303), f"Expected 302 callback redirect from Keycloak OIDC, got {code}: {re.sub(r'<[^>]+>', ' ', body)[:500]}"
    cb_url = hdrs["Location"]
    assert "/api/v1/auth/oidc/keycloak-oidc/callback" in cb_url, f"Unexpected callback URL: {cb_url}"

    # Follow callback to Sentinel -> sets sentinel_session cookie + 302 to /console
    try:
        oidc_op.open(urllib.request.Request(cb_url, method="GET"), timeout=20)
        raise AssertionError("Expected 302 redirect from Sentinel OIDC callback")
    except urllib.error.HTTPError as e:
        assert e.code in (302, 303), f"OIDC callback failed: {e.code} {e.read().decode()}"
        assert e.headers.get("Location") == "/console"

    st, me_oidc = http_json("GET", f"{SENTINEL_URL}/api/v1/auth/me", opener=oidc_op)
    assert st == 200, f"Expected 200 on /auth/me after OIDC login, got {st}"
    assert me_oidc["email"] == "kc-admin@example.com", f"Unexpected OIDC email: {me_oidc}"
    assert me_oidc["role"] == "Admin", f"Expected Admin role from Keycloak group mapping, got {me_oidc['role']}"
    print(f"[PASS] Live Keycloak OIDC login succeeded: user={me_oidc['email']} role={me_oidc['role']} provider={me_oidc['authProvider']}")

    # 6. Live SAML 2.0 Login Flow with real Keycloak user `kc-dev` (group: Sentinel-Devs -> Sentinel Developer!)
    saml_op, _ = make_opener(follow_redirects=False)
    code, saml_post_html, hdrs = run_browser_login_on_keycloak(
        saml_op,
        f"{SENTINEL_URL}/api/v1/auth/saml/keycloak-saml/start?returnUrl=/playground",
        "kc-dev",
        "Password123!",
    )
    assert code == 200, f"Expected 200 HTML auto-POST form from Keycloak SAML, got {code}: {saml_post_html[:300]}"
    m_saml = re.search(r'name="SAMLResponse"\s+value="([^"]+)"', saml_post_html)
    m_relay = re.search(r'name="RelayState"\s+value="([^"]*)"', saml_post_html)
    assert m_saml, "Could not extract signed SAMLResponse from Keycloak auto-POST form"
    saml_response_b64 = html.unescape(m_saml.group(1))
    relay_state = html.unescape(m_relay.group(1)) if m_relay else "/playground"

    acs_form = urllib.parse.urlencode({"SAMLResponse": saml_response_b64, "RelayState": relay_state}).encode("utf-8")
    acs_req = urllib.request.Request(
        f"{SENTINEL_URL}/api/v1/auth/saml/keycloak-saml/acs",
        data=acs_form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        saml_op.open(acs_req, timeout=20)
        raise AssertionError("Expected 302 redirect from Sentinel SAML ACS")
    except urllib.error.HTTPError as e:
        assert e.code in (302, 303), f"SAML ACS failed: {e.code} {e.read().decode()}"
        assert e.headers.get("Location") == "/playground"

    st, me_saml = http_json("GET", f"{SENTINEL_URL}/api/v1/auth/me", opener=saml_op)
    assert st == 200, f"Expected 200 on /auth/me after SAML login, got {st}"
    assert me_saml["email"] == "kc-dev@example.com", f"Unexpected SAML email: {me_saml}"
    assert me_saml["role"] == "Developer", f"Expected Developer role from Keycloak SAML group mapping, got {me_saml['role']}"
    print(f"[PASS] Live Keycloak SAML 2.0 login succeeded: user={me_saml['email']} role={me_saml['role']} provider={me_saml['authProvider']}")

    # 7. Replay of the exact same Keycloak-signed SAMLResponse MUST be rejected with 401!
    replay_op, _ = make_opener(follow_redirects=False)
    try:
        replay_op.open(acs_req, timeout=20)
        raise AssertionError("Expected 401 on SAML replay")
    except urllib.error.HTTPError as e:
        assert e.code == 401, f"Expected 401 on SAML replay, got {e.code}"
    print("[PASS] Keycloak SAML 2.0 assertion replay rejected with 401 Unauthorized")

    print("\nALL LIVE KEYCLOAK OIDC & SAML 2.0 E2E CHECKS PASSED!")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        sys.exit(1)
