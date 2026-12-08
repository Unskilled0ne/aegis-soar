"""Response drivers: each one sends the documented API calls, reports what
actually happened, and refuses input that should never reach a firewall or an
identity provider."""
import json
import os
import shutil
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from engine.integrations.firewall import FirewallService
from engine.integrations.identity import IdentityService
from engine.integrations.ticketing import CaseManagementService, observable_type
from engine.orchestrator import SOAROrchestrator


class FakeAPI:
    """Records every request; answers from a {(method, path): (status, body)} table."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []
        api = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                path = self.path
                api.calls.append({
                    "method": self.command, "path": path, "headers": dict(self.headers),
                    "body": raw.decode() if raw else "",
                })
                status, body = api.routes.get((self.command, path.split("?")[0]), (404, {"error": "no route"}))
                payload = json.dumps(body).encode() if body is not None else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = do_DELETE = do_PATCH = do_PUT = _serve

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()


@pytest.fixture
def fake_api():
    servers = []

    def make(routes):
        s = FakeAPI(routes)
        servers.append(s)
        return s

    yield make
    for s in servers:
        s.close()


# Firewall

@pytest.mark.parametrize("bad", ["not-an-ip", "1.2.3.4; rm -rf /", "1.2.3.4 -j ACCEPT", "", "0.0.0.0", "224.0.0.1"])
def test_firewall_refuses_anything_but_a_plain_address(bad):
    res = FirewallService(driver="nftables").block_ip(bad, reason="test")
    assert res["status"] == "refused"


def test_firewall_never_blocks_protected_ranges():
    fw = FirewallService(driver="nftables", never_block=["10.0.0.0/8", "127.0.0.0/8"])
    assert fw.block_ip("10.1.2.3", reason="x")["status"] == "refused"
    assert fw.block_ip("127.0.0.1", reason="x")["status"] == "refused"
    assert fw.blocked_ips == []


def test_simulated_firewall_says_so():
    res = FirewallService(driver="mock_iptables").block_ip("203.0.113.9", reason="x")
    assert res["status"] == "simulated"


def test_nftables_driver_without_nft_fails_loudly():
    res = FirewallService(driver="nftables", nft_binary="nft-does-not-exist").block_ip("203.0.113.9", reason="x")
    assert res["status"] == "failed"


def test_nft_that_cannot_execute_is_a_failure_not_a_crash(tmp_path):
    fake = tmp_path / "nft"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o644)  # present on PATH lookups by full path, but not executable
    fw = FirewallService(driver="nftables", nft_binary=str(fake))
    fw._nft_ready = True
    res = fw.block_ip("203.0.113.9", reason="x")
    assert res["status"] == "failed" and "nft" in res["detail"]


def _can_run_nft():
    if shutil.which("nft") is None or os.geteuid() != 0:
        return False
    return os.system("nft list tables >/dev/null 2>&1") == 0


@pytest.mark.skipif(
    not _can_run_nft() and not os.environ.get("REQUIRE_NFT"),
    reason="needs root and nftables (CI runs this in a NET_ADMIN container with REQUIRE_NFT=1)",
)
def test_nftables_block_really_drops_traffic():
    """Listen on 127.0.0.2, block it, and check a connection from it no longer gets through."""
    target = "127.0.0.2"
    listener = socket.socket()
    listener.bind((target, 0))
    listener.listen()
    port = listener.getsockname()[1]

    def connects():
        s = socket.socket()
        s.settimeout(1.0)
        try:
            s.bind((target, 0))
            s.connect((target, port))
            return True
        except OSError:
            return False
        finally:
            s.close()

    fw = FirewallService(driver="nftables", never_block=["::1/128"])
    try:
        assert connects()
        res = fw.block_ip(target, reason="test", ttl_minutes=5)
        assert res["status"] == "applied", res
        assert target in os.popen("nft list set inet aegis blocklist4").read()
        assert not connects()
        assert fw.unblock_ip(target)["status"] == "applied"
        assert connects()
    finally:
        os.system("nft delete table inet aegis >/dev/null 2>&1")
        listener.close()


def test_adguard_sinkhole_adds_one_rule(fake_api):
    api = fake_api({
        ("GET", "/control/filtering/status"): (200, {"user_rules": ["||old.example^"]}),
        ("POST", "/control/filtering/set_rules"): (200, None),
    })
    fw = FirewallService(adguard_url=api.url, adguard_user="admin", adguard_pass="pw")
    res = fw.block_domain("Evil.Example.", reason="x")
    assert res["status"] == "applied"
    sent = json.loads(api.calls[-1]["body"])
    assert sent["rules"] == ["||old.example^", "||evil.example^"]
    assert fw.block_domain("evil.example^||", reason="x")["status"] == "refused"


# Identity

def test_okta_revokes_sessions_and_tokens_then_suspends(fake_api, monkeypatch):
    api = fake_api({
        ("GET", "/api/v1/users/alice@corp.example"): (200, {"id": "00u1abc"}),
        ("DELETE", "/api/v1/users/00u1abc/sessions"): (204, None),
        ("POST", "/api/v1/users/00u1abc/lifecycle/suspend"): (200, {}),
    })
    monkeypatch.setenv("OKTA_ORG_URL", api.url)
    monkeypatch.setenv("OKTA_API_TOKEN", "okta-token")
    idp = IdentityService(driver="okta")

    assert idp.revoke_user_sessions("alice@corp.example")["status"] == "applied"
    revoke = api.calls[1]
    assert revoke["method"] == "DELETE" and revoke["path"] == "/api/v1/users/00u1abc/sessions?oauthTokens=true"
    assert revoke["headers"]["Authorization"] == "SSWS okta-token"

    assert idp.disable_account("alice@corp.example", reason="x")["status"] == "applied"
    assert api.calls[-1]["path"] == "/api/v1/users/00u1abc/lifecycle/suspend"


def test_okta_unknown_user_is_a_failure_not_a_success(fake_api, monkeypatch):
    api = fake_api({})
    monkeypatch.setenv("OKTA_ORG_URL", api.url)
    monkeypatch.setenv("OKTA_API_TOKEN", "t")
    res = IdentityService(driver="okta").revoke_user_sessions("ghost@corp.example")
    assert res["status"] == "failed" and res["detail"] == "user not found"


def test_identity_rejects_path_tricks():
    assert IdentityService(driver="okta").revoke_user_sessions("../admin")["status"] == "refused"


def test_entra_gets_a_token_then_revokes_and_disables(fake_api, monkeypatch):
    api = fake_api({
        ("POST", "/tenant-1/oauth2/v2.0/token"): (200, {"access_token": "graph-token", "expires_in": 3600}),
        ("POST", "/users/bob@corp.example/revokeSignInSessions"): (200, {"value": True}),
        ("PATCH", "/users/bob@corp.example"): (204, None),
    })
    monkeypatch.setenv("ENTRA_TENANT_ID", "tenant-1")
    monkeypatch.setenv("ENTRA_CLIENT_ID", "client")
    monkeypatch.setenv("ENTRA_CLIENT_SECRET", "secret")
    idp = IdentityService(driver="entra", config={"graph_url": api.url, "entra_login_url": api.url})

    assert idp.revoke_user_sessions("bob@corp.example")["status"] == "applied"
    assert idp.disable_account("bob@corp.example", reason="x")["status"] == "applied"
    token_calls = [c for c in api.calls if c["path"].endswith("/token")]
    assert len(token_calls) == 1, "the token is reused"
    assert "grant_type=client_credentials" in token_calls[0]["body"]
    patch = api.calls[-1]
    assert patch["headers"]["Authorization"] == "Bearer graph-token"
    assert json.loads(patch["body"]) == {"accountEnabled": False}


# Cases

def test_thehive_case_with_typed_observables_comments_and_close(fake_api, monkeypatch):
    api = fake_api({
        ("POST", "/api/v1/case"): (201, {"_id": "~4128", "number": 7}),
        ("POST", "/api/v1/case/~4128/observable"): (201, [{"_id": "~1"}]),
        ("POST", "/api/v1/case/~4128/comment"): (201, {"_id": "~2"}),
        ("PATCH", "/api/v1/case/~4128"): (204, None),
    })
    monkeypatch.setenv("THEHIVE_URL", api.url)
    monkeypatch.setenv("THEHIVE_API_KEY", "hive-key")
    cases = CaseManagementService(platform="thehive")

    case = cases.create_case("Brute force", "HIGH", "desc", ["203.0.113.9", "https://evil.example/x", "evil.example"])
    assert case["sync"] == "synced" and case["remote_id"] == "~4128"
    created = json.loads(api.calls[0]["body"])
    assert created["severity"] == 3 and api.calls[0]["headers"]["Authorization"] == "Bearer hive-key"
    types = [json.loads(c["body"])["dataType"] for c in api.calls if c["path"].endswith("/observable")]
    assert types == ["ip", "url", "domain"]

    assert cases.add_audit_log(case["case_id"], "blocked") == "synced"
    cases.close_case(case["case_id"], "contained")
    assert json.loads(api.calls[-1]["body"]) == {"status": "TruePositive", "summary": "contained"}


def test_thehive_outage_keeps_a_local_case_and_says_it_failed(monkeypatch):
    monkeypatch.setenv("THEHIVE_URL", "http://127.0.0.1:9")
    case = CaseManagementService(platform="thehive").create_case("t", "LOW", "d", [])
    assert case["case_id"].startswith("CASE-")
    assert case["sync"].startswith("failed")


def test_observable_types():
    assert observable_type("2001:db8::1") == "ip"
    assert observable_type("d41d8cd98f00b204e9800998ecf8427e") == "hash"
    assert observable_type("phish@evil.example") == "mail"
    assert observable_type("not a thing") == "other"


# Playbooks report outcomes, not intentions

def test_bruteforce_without_an_ip_blocks_nothing():
    orch = SOAROrchestrator(config={})
    res = orch.run_playbook("bruteforce_containment", {"attempt_count": 50})
    assert res["status"] == "FAILED"
    assert orch.firewall.blocked_ips == []


def test_failed_block_is_not_reported_as_contained():
    orch = SOAROrchestrator(config={"integrations": {"firewall": {"driver": "nftables"}}})
    orch.firewall.nft_binary = "nft-does-not-exist"
    res = orch.run_playbook("bruteforce_containment", {"attacker_ip": "203.0.113.9", "attempt_count": 50})
    assert res["verdict"] == "CONTAINMENT_RECOMMENDED"
    assert any(a.startswith("FAILED to block IP 203.0.113.9") for a in res["actions_taken"])


# Wazuh active response

def test_wazuh_runs_firewall_drop_on_agents(fake_api, monkeypatch):
    api = fake_api({
        ("POST", "/security/user/authenticate"): (200, {"data": {"token": "jwt-1"}}),
        ("PUT", "/active-response"): (200, {"data": {"total_affected_items": 2, "failed_items": []}}),
    })
    monkeypatch.setenv("WAZUH_API_URL", api.url)
    monkeypatch.setenv("WAZUH_API_USER", "wazuh")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "pw")
    res = FirewallService(driver="wazuh", wazuh_agents="001,002").block_ip("203.0.113.9", reason="x")
    assert res["status"] == "applied" and "2 Wazuh agent" in res["detail"]
    put = api.calls[-1]
    assert put["path"] == "/active-response?agents_list=001%2C002"
    assert put["headers"]["Authorization"] == "Bearer jwt-1"
    assert json.loads(put["body"]) == {"command": "!firewall-drop", "arguments": [], "alert": {"data": {"srcip": "203.0.113.9"}}}


def test_wazuh_with_no_agent_affected_is_a_failure(fake_api, monkeypatch):
    api = fake_api({
        ("POST", "/security/user/authenticate"): (200, {"data": {"token": "t"}}),
        ("PUT", "/active-response"): (200, {"data": {"total_affected_items": 0, "failed_items": [{"id": "001"}]}}),
    })
    monkeypatch.setenv("WAZUH_API_URL", api.url)
    monkeypatch.setenv("WAZUH_API_USER", "u")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "p")
    res = FirewallService(driver="wazuh").block_ip("203.0.113.9", reason="x")
    assert res["status"] == "failed"
    assert api.calls[-1]["path"] == "/active-response", "all agents: no agents_list"


# Notifications

def test_discord_and_slack_get_inert_text(fake_api):
    from engine.integrations.notifier import NotificationService
    discord = fake_api({("POST", "/discord"): (204, None)})
    slack = fake_api({("POST", "/slack"): (200, None)})
    n = NotificationService(webhook_url=f"{slack.url}/slack", discord_webhook_url=f"{discord.url}/discord")
    res = n.dispatch_alert("Phish @everyone", "HIGH", "CASE-1", ["<!channel>", "@here"], ["Did block IP 1.2.3.4"])
    assert res["deliveries"] == {"slack": "delivered", "discord": "delivered"}

    d = json.loads(discord.calls[0]["body"])
    assert d["allowed_mentions"] == {"parse": []}
    assert d["embeds"][0]["color"] == 0xF59E0B
    s = json.loads(slack.calls[0]["body"])["text"]
    assert "<!channel>" not in s and "&lt;!channel&gt;" in s


def test_notifier_without_webhooks_says_nothing_was_sent():
    from engine.integrations.notifier import NotificationService
    res = NotificationService().dispatch_alert("t", "LOW", "C", [], [])
    assert res["status"] == "not_delivered"
