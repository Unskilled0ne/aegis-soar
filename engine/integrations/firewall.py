"""IP blocking and DNS sinkholing.

IP drivers:
  simulated  records what it would do; nothing outside the process changes
  nftables   adds the address to a timed nftables set that a drop rule matches,
             so a ban lifts itself when its TTL runs out
  wazuh      asks the Wazuh manager to run the firewall-drop active response
             on its agents (WAZUH_API_URL, WAZUH_API_USER, WAZUH_API_PASSWORD;
             WAZUH_CA_BUNDLE or WAZUH_VERIFY_TLS=false for a self-signed API)

Domain sinkholing goes to AdGuard Home when adguard_url is set.

Every result carries status "applied", "simulated", "refused" or "failed", so a
playbook can say what actually happened.
"""
import ipaddress
import logging
import os
import shutil
import subprocess
from typing import Any, Dict, Iterable, List, Optional

import requests

logger = logging.getLogger("soar.firewall")

DEFAULT_NEVER_BLOCK = ["127.0.0.0/8", "::1/128"]
NFT_TABLE = "aegis"

_NFT_RULESET = """
table inet {table} {{
    set blocklist4 {{ type ipv4_addr; flags timeout; }}
    set blocklist6 {{ type ipv6_addr; flags timeout; }}
    chain input {{
        type filter hook input priority -10; policy accept;
        ip saddr @blocklist4 drop
        ip6 saddr @blocklist6 drop
    }}
    chain forward {{
        type filter hook forward priority -10; policy accept;
        ip saddr @blocklist4 drop
        ip6 saddr @blocklist6 drop
    }}
}}
"""


class FirewallService:
    def __init__(
        self,
        driver: str = "simulated",
        adguard_url: Optional[str] = None,
        adguard_user: Optional[str] = None,
        adguard_pass: Optional[str] = None,
        never_block: Optional[Iterable[str]] = None,
        nft_binary: str = "nft",
        wazuh_agents: str = "all",
    ):
        # mock_iptables was the old name of the simulated driver.
        self.driver = "simulated" if driver in ("mock_iptables", "adguard_dns") else driver
        self.adguard_url = adguard_url or os.environ.get("ADGUARD_URL", "")
        self.adguard_user = adguard_user or os.environ.get("ADGUARD_USER", "admin")
        self.adguard_pass = adguard_pass or os.environ.get("ADGUARD_PASSWORD", "")
        self.never_block = [ipaddress.ip_network(n, strict=False) for n in (never_block or DEFAULT_NEVER_BLOCK)]
        self.nft_binary = nft_binary
        self.wazuh_url = os.environ.get("WAZUH_API_URL", "").rstrip("/")
        self.wazuh_user = os.environ.get("WAZUH_API_USER", "")
        self.wazuh_password = os.environ.get("WAZUH_API_PASSWORD", "")
        self.wazuh_agents = str(wazuh_agents)
        ca = os.environ.get("WAZUH_CA_BUNDLE")
        self.wazuh_verify = ca if ca else os.environ.get("WAZUH_VERIFY_TLS", "true").lower() != "false"
        self._nft_ready = False
        self.blocked_ips: List[Dict[str, Any]] = []
        self.blocked_domains: List[Dict[str, Any]] = []

    # IPs

    def block_ip(self, ip_address: str, reason: str, ttl_minutes: int = 1440) -> Dict[str, Any]:
        result = {"action": "BLOCK_IP", "ip": ip_address, "driver": self.driver, "ttl_minutes": ttl_minutes}

        try:
            addr = ipaddress.ip_address(str(ip_address).strip())
        except ValueError:
            return {**result, "status": "refused", "detail": "not an IP address"}
        if addr.is_unspecified or addr.is_multicast:
            return {**result, "status": "refused", "detail": "unspecified or multicast address"}
        protected = next((n for n in self.never_block if addr in n), None)
        if protected:
            return {**result, "status": "refused", "detail": f"{addr} is inside never_block {protected}"}
        ttl_minutes = max(1, int(ttl_minutes))

        if self.driver == "simulated":
            outcome = {**result, "status": "simulated", "detail": f"would drop {addr} for {ttl_minutes}m"}
        elif self.driver == "nftables":
            try:
                outcome = self._nft_block(addr, ttl_minutes, result)
            except (OSError, subprocess.SubprocessError) as e:
                # e.g. EPERM executing nft without NET_ADMIN, or a timeout
                outcome = {**result, "status": "failed", "detail": f"nft: {e}"}
        elif self.driver == "wazuh":
            outcome = self._wazuh_block(addr, result)
        else:
            outcome = {**result, "status": "failed", "detail": f"unknown firewall driver {self.driver!r}"}

        if outcome["status"] in ("applied", "simulated"):
            self.blocked_ips.append({"ip": str(addr), "reason": reason, "ttl_minutes": ttl_minutes, "status": outcome["status"]})
        log = logger.info if outcome["status"] != "failed" else logger.error
        log("[Firewall] %s %s: %s", outcome["status"], addr, outcome.get("detail", ""))
        return outcome

    def _nft(self, args: List[str], stdin: Optional[str] = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [self.nft_binary, *args], input=stdin, capture_output=True, text=True, timeout=10, check=False
        )

    def _nft_block(self, addr, ttl_minutes: int, result: Dict[str, Any]) -> Dict[str, Any]:
        if shutil.which(self.nft_binary) is None:
            return {**result, "status": "failed", "detail": f"{self.nft_binary} not found"}
        if not self._nft_ready:
            existing = self._nft(["list", "table", "inet", NFT_TABLE])
            if existing.returncode != 0:
                created = self._nft(["-f", "-"], stdin=_NFT_RULESET.format(table=NFT_TABLE))
                if created.returncode != 0:
                    return {**result, "status": "failed", "detail": created.stderr.strip() or "could not create table"}
            self._nft_ready = True

        setname = "blocklist4" if addr.version == 4 else "blocklist6"
        element = f"{{ {addr} timeout {ttl_minutes}m }}"
        proc = self._nft(["add", "element", "inet", NFT_TABLE, setname, element])
        if proc.returncode != 0:
            return {**result, "status": "failed", "detail": proc.stderr.strip()}
        return {**result, "status": "applied", "detail": f"inet {NFT_TABLE} {setname} += {addr} ({ttl_minutes}m)"}

    def _wazuh_block(self, addr, result: Dict[str, Any]) -> Dict[str, Any]:
        """PUT /active-response with the stock firewall-drop script. How long
        the block lasts is set by the agents' active-response timeout."""
        if not (self.wazuh_url and self.wazuh_user and self.wazuh_password):
            return {**result, "status": "failed", "detail": "WAZUH_API_URL, WAZUH_API_USER and WAZUH_API_PASSWORD are required"}
        try:
            auth = requests.post(
                f"{self.wazuh_url}/security/user/authenticate",
                auth=(self.wazuh_user, self.wazuh_password), verify=self.wazuh_verify, timeout=10,
            )
            if auth.status_code != 200:
                return {**result, "status": "failed", "detail": f"Wazuh auth HTTP {auth.status_code}"}
            token = auth.json()["data"]["token"]
            resp = requests.put(
                f"{self.wazuh_url}/active-response",
                # Omitting agents_list targets every agent.
                params={} if self.wazuh_agents in ("", "all") else {"agents_list": self.wazuh_agents},
                json={"command": "!firewall-drop", "arguments": [], "alert": {"data": {"srcip": str(addr)}}},
                headers={"Authorization": f"Bearer {token}"}, verify=self.wazuh_verify, timeout=10,
            )
        except (requests.RequestException, KeyError, ValueError) as e:
            return {**result, "status": "failed", "detail": f"Wazuh: {type(e).__name__}"}
        if resp.status_code != 200:
            return {**result, "status": "failed", "detail": f"Wazuh active-response HTTP {resp.status_code}"}
        data = resp.json().get("data", {})
        affected = data.get("total_affected_items", 0)
        failed = data.get("failed_items") or []
        if not affected:
            return {**result, "status": "failed", "detail": f"no agent ran firewall-drop ({len(failed)} failed)"}
        return {**result, "status": "applied", "detail": f"firewall-drop on {affected} Wazuh agent(s)"
                + (f", {len(failed)} failed" if failed else "")}

    def unblock_ip(self, ip_address: str) -> Dict[str, Any]:
        result = {"action": "UNBLOCK_IP", "ip": ip_address, "driver": self.driver}
        try:
            addr = ipaddress.ip_address(str(ip_address).strip())
        except ValueError:
            return {**result, "status": "refused", "detail": "not an IP address"}
        self.blocked_ips = [b for b in self.blocked_ips if b["ip"] != str(addr)]
        if self.driver != "nftables":
            return {**result, "status": "simulated"}
        setname = "blocklist4" if addr.version == 4 else "blocklist6"
        try:
            proc = self._nft(["delete", "element", "inet", NFT_TABLE, setname, f"{{ {addr} }}"])
        except (OSError, subprocess.SubprocessError) as e:
            return {**result, "status": "failed", "detail": f"nft: {e}"}
        if proc.returncode != 0:
            return {**result, "status": "failed", "detail": proc.stderr.strip()}
        return {**result, "status": "applied"}

    # Domains

    def block_domain(self, domain: str, reason: str) -> Dict[str, Any]:
        result = {"action": "DOMAIN_SINKHOLED", "domain": domain, "driver": "adguard" if self.adguard_url else "simulated"}
        name = str(domain).strip().strip(".").lower()
        if not name or any(c in name for c in "|^/\\ \t\r\n$@") or "." not in name:
            return {**result, "status": "refused", "detail": "not a plain domain name"}

        if not self.adguard_url:
            self.blocked_domains.append({"domain": name, "reason": reason, "status": "simulated"})
            return {**result, "status": "simulated", "adguard": "unconfigured"}

        rule = f"||{name}^"
        base = self.adguard_url.rstrip("/")
        auth = (self.adguard_user, self.adguard_pass) if self.adguard_user else None
        try:
            resp = requests.get(f"{base}/control/filtering/status", auth=auth, timeout=3.0)
            if resp.status_code != 200:
                return {**result, "status": "failed", "adguard": f"error_{resp.status_code}"}
            current_rules = resp.json().get("user_rules") or []
            if rule in current_rules:
                outcome = {**result, "status": "applied", "adguard": "already_present"}
            else:
                set_resp = requests.post(
                    f"{base}/control/filtering/set_rules", json={"rules": current_rules + [rule]}, auth=auth, timeout=3.0
                )
                if set_resp.status_code != 200:
                    return {**result, "status": "failed", "adguard": f"error_{set_resp.status_code}"}
                outcome = {**result, "status": "applied", "adguard": "rule_added"}
        except requests.RequestException as e:
            logger.warning("[Firewall] AdGuard sinkhole sync error for %s: %s", name, e)
            return {**result, "status": "failed", "adguard": f"error_{type(e).__name__}"}

        self.blocked_domains.append({"domain": name, "reason": reason, "status": "applied"})
        return outcome
