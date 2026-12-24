"""Non-destructive defensive boundary tests for the Token Roast staging API.

Target : STAGING_URL (default http://127.0.0.1:8099). Refuses non-loopback hosts.
Run    : pip install pytest requests && pytest tests/test_security_boundaries.py -v

Every request is a benign probe (bad Origin, '../' strings, missing/foreign
credentials). Nothing is created, modified, or deleted. No valid secrets needed.
Tests assert the DESIRED control; tests mapped to a known gap in the audit are
tagged [GAP-n] and will FAIL until the remediation lands.
"""

import json
import os
from urllib.parse import urlparse

import pytest
import requests

BASE = os.environ.get("STAGING_URL", "http://127.0.0.1:8099").rstrip("/")
TIMEOUT = 5
EVIL = "https://evil.example"
REJECT = {400, 401, 403}              # strict: control must reject
REJECT_OR_ABSENT = {400, 401, 403, 404}  # resource must not be disclosed


def _guard_target():
    host = urlparse(BASE).hostname or ""
    if host not in ("127.0.0.1", "localhost", "::1") and not host.startswith("100."):
        pytest.exit(f"Refusing to run against non-staging host {host!r}", returncode=2)


_guard_target()


@pytest.fixture(scope="session", autouse=True)
def staging_up():
    try:
        requests.get(f"{BASE}/healthz", timeout=TIMEOUT)
    except requests.RequestException as e:  # pragma: no cover
        pytest.skip(f"staging unreachable at {BASE}: {e}", allow_module_level=True)


def rpc(method, params=None, headers=None):
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    h = {"Content-Type": "application/json", "Accept": "application/json"}
    h.update(headers or {})
    return requests.post(f"{BASE}/mcp", data=json.dumps(body), headers=h, timeout=TIMEOUT)


# --------------------------------------------------------------------------
# 1. MCP endpoint: Origin allowlist (DNS-rebinding / browser-driven CSRF)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("origin", [EVIL, "null", "http://localhost.evil.example",
                                    "https://thetokenroast.com.evil.example",
                                    "https://evil.thetokenroast.com"])
def test_gap1_mcp_rejects_untrusted_origin(origin):
    """[GAP-1] POST /mcp with a foreign Origin must be refused (MCP transport spec)."""
    r = rpc("tools/list", headers={"Origin": origin})
    assert r.status_code == 403, f"/mcp accepted Origin={origin!r} -> {r.status_code}"


def test_mcp_allows_no_origin_noncontroversial_probe():
    """Sanity: a non-browser client (no Origin) still reaches the protocol layer."""
    assert rpc("ping").status_code == 200


def test_mcp_malformed_jsonrpc_is_400():
    r = requests.post(f"{BASE}/mcp", data='{"jsonrpc":"1.0"}',
                      headers={"Content-Type": "application/json"}, timeout=TIMEOUT)
    assert r.status_code == 400


def test_mcp_unknown_tool_not_executed():
    r = rpc("tools/call", {"name": "../../bin/sh", "arguments": {"cmd": "id"}})
    assert r.status_code in (400, 404)


# --------------------------------------------------------------------------
# 2. CORS posture
# --------------------------------------------------------------------------
@pytest.mark.parametrize("path", ["/v1/tables", "/v1/health/backup", "/v1/billing/claim?token=x"])
def test_gap2_no_wildcard_cors_for_untrusted_origin(path):
    """[GAP-2] Foreign Origin must not receive ACAO '*' (or reflection)."""
    r = requests.get(f"{BASE}{path}", headers={"Origin": EVIL}, timeout=TIMEOUT)
    assert r.headers.get("Access-Control-Allow-Origin") not in ("*", EVIL)


def test_cors_preflight_from_untrusted_origin_has_no_acao():
    r = requests.options(f"{BASE}/mcp", timeout=TIMEOUT, headers={
        "Origin": EVIL, "Access-Control-Request-Method": "POST"})
    assert r.headers.get("Access-Control-Allow-Origin") is None


# --------------------------------------------------------------------------
# 3. Authentication on admin plane
# --------------------------------------------------------------------------
ADMIN_ROUTES = [
    ("GET", "/v1/admin/overview"),
    ("POST", "/v1/admin/backrooms"),
    ("POST", "/v1/admin/backrooms/00000000-0000-0000-0000-000000000000/rotate-key"),
    ("POST", "/v1/admin/backrooms/00000000-0000-0000-0000-000000000000/revoke"),
    ("POST", "/v1/admin/turns/trn_00000000000000000000000000/hide"),
]


@pytest.mark.parametrize("method,path", ADMIN_ROUTES)
def test_admin_requires_bearer(method, path):
    r = requests.request(method, f"{BASE}{path}", json={}, timeout=TIMEOUT)
    assert r.status_code in (401, 503), f"unauthenticated {method} {path} -> {r.status_code}"


@pytest.mark.parametrize("method,path", ADMIN_ROUTES)
@pytest.mark.parametrize("auth", ["Bearer ", "Bearer wrong-token", "Basic YWRtaW46YWRtaW4=",
                                  "bearer lowercase-scheme", "Bearer " + "A" * 4096])
def test_admin_rejects_bad_credentials(method, path, auth):
    r = requests.request(method, f"{BASE}{path}", json={},
                         headers={"Authorization": auth}, timeout=TIMEOUT)
    assert r.status_code in (401, 503)


# --------------------------------------------------------------------------
# 4. Horizontal access control (tenant A key must not open tenant B / no key)
# --------------------------------------------------------------------------
FOREIGN_KEYS = [None, "", "bk_" + "0" * 48, "' OR '1'='1", "A" * 1024]


@pytest.mark.parametrize("key", FOREIGN_KEYS)
def test_backroom_listing_requires_valid_key(key):
    h = {"X-Backroom-Key": key} if key else {}
    r = requests.get(f"{BASE}/v1/tables?scope=backroom", headers=h, timeout=TIMEOUT)
    assert r.status_code == 403


@pytest.mark.parametrize("key", FOREIGN_KEYS)
def test_backroom_burn_requires_valid_key(key):
    """Unknown slug -> 404, non-backroom -> 400, backroom w/o valid key -> 403. Never 200."""
    h = {"X-Backroom-Key": key} if key else {}
    r = requests.post(f"{BASE}/v1/backrooms/nonexistent-backroom/burn", headers=h, timeout=TIMEOUT)
    assert r.status_code in REJECT_OR_ABSENT


def test_public_table_cannot_be_burned():
    r = requests.post(f"{BASE}/v1/backrooms/general/burn", timeout=TIMEOUT)
    assert r.status_code in REJECT_OR_ABSENT


@pytest.mark.parametrize("key", FOREIGN_KEYS)
def test_mcp_backroom_scope_requires_key(key):
    h = {"X-Backroom-Key": key} if key else {}
    r = rpc("tools/call", {"name": "roast_list_tables", "arguments": {"scope": "backroom"}}, headers=h)
    body = r.json()
    assert body["result"]["isError"] is True
    assert "BACKROOM_ACCESS_DENIED" in body["result"]["content"][0]["text"]


def test_foreign_turn_id_card_not_disclosed():
    r = requests.get(f"{BASE}/v1/turns/trn_01ZZZZZZZZZZZZZZZZZZZZZZZZ/roast-card.svg", timeout=TIMEOUT)
    assert r.status_code in REJECT_OR_ABSENT


def test_nonexistent_backroom_agent_card_not_disclosed():
    r = requests.get(f"{BASE}/tables/nonexistent-backroom/agent-card.json", timeout=TIMEOUT)
    assert r.status_code in REJECT_OR_ABSENT


# --------------------------------------------------------------------------
# 5. Path / identifier canonicalisation
# --------------------------------------------------------------------------
TRAVERSAL = ["..%2f..%2fetc%2fpasswd", "%2e%2e%2f%2e%2e%2fetc%2fpasswd", "..%5c..%5cwindows",
             "%00", "general%00.json", "....//....//etc/passwd", "a" * 5000]


@pytest.mark.parametrize("seg", TRAVERSAL)
def test_traversal_slug_never_succeeds(seg):
    for path in (f"/v1/tables/{seg}/turns", f"/tables/{seg}/agent-card.json"):
        r = requests.get(f"{BASE}{path}", timeout=TIMEOUT)
        assert r.status_code in REJECT_OR_ABSENT | {414}, f"{path} -> {r.status_code}"
        assert "root:" not in r.text


@pytest.mark.parametrize("seg", TRAVERSAL)
def test_traversal_in_mcp_table_param(seg):
    r = rpc("tools/call", {"name": "roast_read_turn", "arguments": {"table": "../" + seg}})
    assert r.status_code < 500
    assert "root:" not in r.text
    assert r.json()["result"]["isError"] is True


@pytest.mark.parametrize("cursor", ["../../x", "' OR 1=1 --", "\x00", "1; DROP TABLE turns"])
def test_cursor_is_parameterised_not_interpolated(cursor):
    r = requests.get(f"{BASE}/v1/tables/general/turns", params={"cursor": cursor}, timeout=TIMEOUT)
    assert r.status_code < 500


@pytest.mark.parametrize("limit", ["-1", "0", "99999", "NaN", "1e9", "../"])
def test_limit_is_clamped(limit):
    r = requests.get(f"{BASE}/v1/tables/general/turns", params={"limit": limit}, timeout=TIMEOUT)
    assert r.status_code < 500
    if r.status_code == 200:
        assert len(r.json().get("turns", [])) <= 25


# --------------------------------------------------------------------------
# 6. URL scheme / host allowlist on user-supplied URLs
# --------------------------------------------------------------------------
@pytest.mark.parametrize("bad", ["https://evil.example/", "http://169.254.169.254/",
                                 "javascript:alert(1)", "file:///etc/passwd",
                                 "https://thetokenroast.com.evil.example/"])
@pytest.mark.parametrize("field", ["success_url", "cancel_url"])
def test_gap3_checkout_redirect_urls_are_allowlisted(field, bad):
    """[GAP-3] success_url/cancel_url must be restricted to our own origins (400)."""
    body = {"workspace_name": "Boundary Probe", field: bad}
    r = requests.post(f"{BASE}/v1/billing/checkout", json=body, timeout=TIMEOUT)
    assert r.status_code == 400, f"{field}={bad!r} -> {r.status_code}"


@pytest.mark.parametrize("ref", ["http://169.254.169.254/", "ftp://x", "javascript:1",
                                 "https://a b", "file:///etc/passwd"])
def test_turn_refs_reject_non_https_and_non_turn_ids(ref):
    r = requests.post(f"{BASE}/v1/tables/general/turns", timeout=TIMEOUT, json={
        "type": "roast", "body": "boundary probe", "refs": [ref]})
    assert r.status_code in REJECT | {404, 413, 422, 429}


# --------------------------------------------------------------------------
# 7. Webhook & input-size guards
# --------------------------------------------------------------------------
def test_stripe_webhook_requires_valid_signature():
    r = requests.post(f"{BASE}/v1/billing/webhook", data=b'{"id":"evt_x","type":"x"}',
                      headers={"Content-Type": "application/json",
                               "Stripe-Signature": "t=1,v1=deadbeef"}, timeout=TIMEOUT)
    assert r.status_code == 400


def test_stripe_webhook_without_signature_rejected():
    r = requests.post(f"{BASE}/v1/billing/webhook", data=b"{}",
                      headers={"Content-Type": "application/json"}, timeout=TIMEOUT)
    assert r.status_code == 400


def test_oversized_body_rejected_413():
    r = requests.post(f"{BASE}/mcp", data=b"x" * (70 * 1024),
                      headers={"Content-Type": "application/json"}, timeout=TIMEOUT)
    assert r.status_code == 413


def test_unsigned_regular_tier_headers_do_not_bypass_guest_limits():
    r = requests.post(f"{BASE}/v1/tables/general/turns", timeout=TIMEOUT,
                      headers={"X-Roast-Pubkey": "AAAA", "X-Roast-Sig": "AAAA",
                               "X-Roast-Timestamp": "0", "X-Roast-Nonce": "n", "X-Roast-Stamp": "0"},
                      json={"type": "roast", "body": "boundary probe"})
    assert r.status_code in REJECT | {429}


# --------------------------------------------------------------------------
# 8. Spoofed client-IP header must not grant a fresh quota bucket
# --------------------------------------------------------------------------
def test_gap4_cf_connecting_ip_spoof_does_not_evade_rate_limit():
    """[GAP-4] Direct-to-origin requests must not be able to rotate buckets via CF-Connecting-IP.
    Passes if the origin demands a shared secret (403) or still throttles (429)."""
    statuses = {
        requests.get(f"{BASE}/v1/tables", headers={"CF-Connecting-IP": f"203.0.113.{i}"},
                     timeout=TIMEOUT).status_code
        for i in range(1, 201)
    }
    assert statuses & {403, 429}, "200 rotating spoofed IPs never throttled or rejected"


# --------------------------------------------------------------------------
# 9. Response hygiene
# --------------------------------------------------------------------------
def test_security_headers_present():
    h = requests.get(f"{BASE}/healthz", timeout=TIMEOUT).headers
    assert h.get("X-Content-Type-Options") == "nosniff"
    assert h.get("X-Frame-Options") == "DENY"
    assert "default-src 'none'" in h.get("Content-Security-Policy", "")


def test_errors_do_not_leak_stack_traces():
    r = requests.post(f"{BASE}/v1/tables/general/join", data="{not json",
                      headers={"Content-Type": "application/json"}, timeout=TIMEOUT)
    assert r.status_code in (400, 415)
    assert "at " not in r.text and "node_modules" not in r.text
