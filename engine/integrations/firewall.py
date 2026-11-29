import logging
import os
from typing import Dict, Any, List, Optional
import requests

logger = logging.getLogger("soar.firewall")

class FirewallService:
    def __init__(
        self,
        driver: str = "mock_iptables",
        adguard_url: Optional[str] = None,
        adguard_user: Optional[str] = None,
        adguard_pass: Optional[str] = None
    ):
        self.driver = driver
        self.adguard_url = adguard_url or os.environ.get("ADGUARD_URL", "")
        self.adguard_user = adguard_user or os.environ.get("ADGUARD_USER", "admin")
        self.adguard_pass = adguard_pass or os.environ.get("ADGUARD_PASSWORD", "")
        self.blocked_ips: List[Dict[str, Any]] = []
        self.blocked_domains: List[Dict[str, Any]] = []

    def block_ip(self, ip_address: str, reason: str, ttl_minutes: int = 1440) -> Dict[str, Any]:
        """
        Injects an ingress DROP rule on perimeter firewalls.
        """
        rule = {
            "ip": ip_address,
            "rule": f"iptables -I INPUT -s {ip_address} -j DROP",
            "reason": reason,
            "ttl_minutes": ttl_minutes,
            "applied_at": "ACTIVE"
        }
        self.blocked_ips.append(rule)
        logger.info(f"[Firewall] Blocked IP {ip_address}. Rule: {rule['rule']}")
        return {
            "status": "success",
            "action": "FIREWALL_RULE_APPLIED",
            "ip": ip_address,
            "driver": self.driver,
            "rule": rule["rule"]
        }

    def block_domain(self, domain: str, reason: str) -> Dict[str, Any]:
        """
        Adds malicious domain to DNS sinkhole / web proxy blocklist.
        If AdGuard Home integration is configured, synchronizes the sinkhole rule via REST API.
        """
        entry = {"domain": domain, "reason": reason}
        self.blocked_domains.append(entry)
        logger.info(f"[DNS/WAF] Sinkholed domain: {domain}")

        rule = f"||{domain}^"
        adguard_result = "unconfigured"

        if self.adguard_url:
            try:
                status_url = f"{self.adguard_url.rstrip('/')}/control/filtering/status"
                auth = (self.adguard_user, self.adguard_pass) if self.adguard_user else None
                resp = requests.get(status_url, auth=auth, timeout=3.0)
                if resp.status_code == 200:
                    current_rules = resp.json().get("user_rules") or []
                    if rule not in current_rules:
                        current_rules.append(rule)
                        set_url = f"{self.adguard_url.rstrip('/')}/control/filtering/set_rules"
                        set_resp = requests.post(set_url, json={"rules": current_rules}, auth=auth, timeout=3.0)
                        adguard_result = "rule_added" if set_resp.status_code == 200 else f"error_{set_resp.status_code}"
                    else:
                        adguard_result = "already_present"
            except Exception as e:
                logger.warning(f"[Firewall] AdGuard sinkhole sync error for {domain}: {e}")
                adguard_result = f"error_{str(e)[:30]}"

        return {
            "status": "success",
            "action": "DOMAIN_SINKHOLED",
            "domain": domain,
            "driver": self.driver,
            "adguard": adguard_result
        }
