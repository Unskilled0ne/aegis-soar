"""Incident notifications to Slack and/or Discord incoming webhooks.

Alert text includes attacker-controlled strings (IOCs, email subjects, log
lines), so Slack control characters are escaped and Discord mentions are
disabled: an IOC like "@everyone" or "<!channel>" must not ping anyone.
"""
import logging
from typing import Any, Dict, List, Optional

import requests

logger = logging.getLogger("soar.notifier")

COLORS = {"CRITICAL": 0xDC2626, "HIGH": 0xF59E0B, "MEDIUM": 0x3B82F6, "LOW": 0x10B981}


def _slack_escape(text: str) -> str:
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _clip(text: str, limit: int) -> str:
    text = str(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


class NotificationService:
    def __init__(self, webhook_url: str = "", discord_webhook_url: str = "", case_url_template: str = "",
                 timeout: float = 5.0):
        self.webhook_url = webhook_url
        self.discord_webhook_url = discord_webhook_url
        self.case_url_template = case_url_template  # e.g. https://thehive.example/cases/{remote_id}/details
        self.timeout = timeout
        self.sent_notifications: List[Dict[str, Any]] = []

    def dispatch_alert(self, title: str, severity: str, case_id: str, iocs: List[str], actions_taken: List[str],
                       case_link: Optional[str] = None) -> Dict[str, Any]:
        severity = str(severity).upper()
        deliveries = {}
        if self.webhook_url:
            deliveries["slack"] = self._post(self.webhook_url, self._slack_payload(title, severity, case_id, iocs, actions_taken, case_link))
        if self.discord_webhook_url:
            deliveries["discord"] = self._post(self.discord_webhook_url, self._discord_payload(title, severity, case_id, iocs, actions_taken, case_link))
        if not deliveries:
            deliveries["local"] = "not sent: no webhook configured"

        record = {"title": title, "severity": severity, "case_id": case_id, "deliveries": deliveries}
        self.sent_notifications.append(record)
        logger.info("[Notify] %s %s: %s", severity, case_id, deliveries)
        delivered = any(v == "delivered" for v in deliveries.values())
        return {"status": "dispatched" if delivered else "not_delivered", "deliveries": deliveries}

    def _post(self, url: str, payload: Dict[str, Any]) -> str:
        try:
            resp = requests.post(url, json=payload, timeout=self.timeout)
        except requests.RequestException as e:
            logger.warning("[Notify] webhook delivery failed: %s", type(e).__name__)
            return f"failed: {type(e).__name__}"
        return "delivered" if resp.status_code in (200, 204) else f"failed: HTTP {resp.status_code}"

    def _slack_payload(self, title, severity, case_id, iocs, actions, case_link) -> Dict[str, Any]:
        lines = [
            f"*{_slack_escape(title)}*",
            f"Severity: {severity}    Case: {_slack_escape(case_id)}",
            "IOCs: " + (", ".join(f"`{_slack_escape(i)}`" for i in iocs) if iocs else "none"),
            "Actions:\n" + ("\n".join(f"• {_slack_escape(a)}" for a in actions) if actions else "none"),
        ]
        if case_link:
            lines.append(f"<{case_link}|Open case>")
        return {"text": _clip("\n".join(lines), 3900)}

    def _discord_payload(self, title, severity, case_id, iocs, actions, case_link) -> Dict[str, Any]:
        embed = {
            "title": _clip(title, 256),
            "color": COLORS.get(severity, 0x6B7280),
            "fields": [
                {"name": "Severity", "value": severity, "inline": True},
                {"name": "Case", "value": _clip(case_id or "-", 1024), "inline": True},
                {"name": "IOCs", "value": _clip("\n".join(f"`{i}`" for i in iocs) or "none", 1024), "inline": False},
                {"name": "Actions", "value": _clip("\n".join(f"• {a}" for a in actions) or "none", 1024), "inline": False},
            ],
        }
        if case_link:
            embed["url"] = case_link
        return {"username": "aegis-soar", "embeds": [embed], "allowed_mentions": {"parse": []}}
