"""Sandbox whitelist guard tests (Guixu task 开-A-02).

The guard is default-OFF (upstream parity) and enabled in the sandbox image via
HEXSTRIKE_SANDBOX_DENY_ALL=1 + HEXSTRIKE_SANDBOX_WHITELIST (recon tools only).

Run: python -m pytest tests/test_sandbox_whitelist.py -q
"""
import importlib
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def _load(deny_all, whitelist):
    os.environ["HEXSTRIKE_SANDBOX_DENY_ALL"] = deny_all
    os.environ["HEXSTRIKE_SANDBOX_WHITELIST"] = whitelist
    import hexstrike_server

    return importlib.reload(hexstrike_server)


def test_deny_all_blocks_command_exploit_and_payload_endpoints():
    hs = _load("1", "nmap,gobuster")
    c = hs.app.test_client()
    r = c.post("/api/command", json={"command": "id"})
    assert r.status_code == 403
    assert r.get_json()["code"] == "E_TOOL_DISABLED"
    r = c.post("/api/tools/sqlmap", json={"url": "http://x"})
    assert r.status_code == 403
    r = c.post("/api/payloads/generate", json={})
    assert r.status_code == 403
    r = c.get("/api/cache/stats")
    assert r.status_code == 403


def test_deny_all_allows_health_and_whitelisted_tool_routes():
    hs = _load("1", "nmap,gobuster")
    c = hs.app.test_client()
    assert c.get("/health").status_code == 200
    # Whitelisted paths pass the guard; GET on POST-only routes yields 405 (not 403).
    r = c.get("/api/tools/nmap")
    assert r.status_code != 403
    r = c.get("/api/tools/gobuster")
    assert r.status_code != 403
    # Non-whitelisted tool route stays blocked even with a valid method name.
    r = c.get("/api/tools/dalfox")
    assert r.status_code == 403


def test_disabled_by_default_keeps_upstream_behavior():
    hs = _load("0", "")
    c = hs.app.test_client()
    r = c.get("/api/cache/stats")
    assert r.status_code != 403
