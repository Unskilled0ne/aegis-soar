"""Incident cases.

Drivers:
  memory   cases live in this process (lost on restart)
  thehive  TheHive 5 API (THEHIVE_URL, THEHIVE_API_KEY): the case, one
           observable per IOC, the audit log as comments

A local copy of every case is kept either way, so the dashboard and playbooks
work the same; with thehive it records the remote id and whether the sync
succeeded.
"""
import ipaddress
import logging
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import requests

logger = logging.getLogger("soar.ticketing")

SEVERITY = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
HASH_RE = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$")


def observable_type(value: str) -> str:
    v = value.strip()
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if v.lower().startswith(("http://", "https://")):
        return "url"
    if HASH_RE.match(v):
        return "hash"
    if "@" in v and DOMAIN_RE.match(v.rsplit("@", 1)[-1]):
        return "mail"
    if DOMAIN_RE.match(v):
        return "domain"
    return "other"


class CaseManagementService:
    def __init__(self, platform: str = "memory", timeout: float = 5.0):
        self.driver = "thehive" if platform.lower() == "thehive" and os.environ.get("THEHIVE_URL") else "memory"
        if platform.lower() == "thehive" and self.driver == "memory":
            logger.warning("[Cases] thehive selected but THEHIVE_URL is unset; keeping cases in memory")
        self.platform = "TheHive" if self.driver == "thehive" else "local"
        self.url = os.environ.get("THEHIVE_URL", "").rstrip("/")
        self.headers = {"Authorization": f"Bearer {os.environ.get('THEHIVE_API_KEY', '')}"}
        org = os.environ.get("THEHIVE_ORGANISATION")
        if org:
            self.headers["X-Organisation"] = org
        self.timeout = timeout
        self.cases: Dict[str, Dict[str, Any]] = {}

    def create_case(self, title: str, severity: str, description: str, iocs: List[str]) -> Dict[str, Any]:
        iocs = [i for i in dict.fromkeys(i.strip() for i in iocs if i and i.strip())]
        case = {
            "case_id": f"CASE-{uuid.uuid4().hex[:8].upper()}",
            "title": title,
            "severity": severity,
            "status": "OPEN",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "description": description,
            "iocs": iocs,
            "task_log": ["Case opened automatically by SOAR playbook."],
            "driver": self.driver,
            "sync": "local",
        }
        if self.driver == "thehive":
            self._push_case(case)
        self.cases[case["case_id"]] = case
        logger.info("[Cases] %s %s (%s): %s", case["case_id"], case["sync"], severity, title)
        return case

    def _push_case(self, case: Dict[str, Any]) -> None:
        try:
            resp = requests.post(
                f"{self.url}/api/v1/case",
                json={
                    "title": case["title"],
                    "description": case["description"],
                    "severity": SEVERITY.get(str(case["severity"]).upper(), 2),
                    "tags": ["aegis-soar"],
                },
                headers=self.headers,
                timeout=self.timeout,
            )
            if resp.status_code not in (200, 201):
                case["sync"] = f"failed: HTTP {resp.status_code}"
                return
            body = resp.json()
            case["remote_id"] = body["_id"]
            case["remote_number"] = body.get("number")
            case["sync"] = "synced"
        except requests.RequestException as e:
            case["sync"] = f"failed: {type(e).__name__}"
            return

        failed = []
        for ioc in case["iocs"]:
            try:
                r = requests.post(
                    f"{self.url}/api/v1/case/{case['remote_id']}/observable",
                    json={"dataType": observable_type(ioc), "data": ioc, "ioc": True, "message": "from aegis-soar"},
                    headers=self.headers,
                    timeout=self.timeout,
                )
                if r.status_code not in (200, 201):
                    failed.append(ioc)
            except requests.RequestException:
                failed.append(ioc)
        if failed:
            case["sync"] = f"synced, {len(failed)} observable(s) failed"

    def case_link(self, case_id: Optional[str]) -> Optional[str]:
        case = self.cases.get(case_id or "")
        if self.driver == "thehive" and case and case.get("remote_id"):
            return f"{self.url}/cases/{case['remote_id']}/details"
        return None

    def add_audit_log(self, case_id: str, message: str) -> Optional[str]:
        case = self.cases.get(case_id)
        if not case:
            return None
        case["task_log"].append(message)
        if self.driver == "thehive" and case.get("remote_id"):
            try:
                r = requests.post(
                    f"{self.url}/api/v1/case/{case['remote_id']}/comment",
                    json={"message": message}, headers=self.headers, timeout=self.timeout,
                )
                return "synced" if r.status_code in (200, 201) else f"failed: HTTP {r.status_code}"
            except requests.RequestException as e:
                return f"failed: {type(e).__name__}"
        return "local"

    def close_case(self, case_id: str, resolution: str, true_positive: bool = True) -> Dict[str, Any]:
        case = self.cases.get(case_id)
        if not case:
            return {}
        case["status"] = "RESOLVED"
        case["resolution"] = resolution
        case["closed_at"] = datetime.now(timezone.utc).isoformat()
        if self.driver == "thehive" and case.get("remote_id"):
            try:
                r = requests.patch(
                    f"{self.url}/api/v1/case/{case['remote_id']}",
                    json={"status": "TruePositive" if true_positive else "FalsePositive", "summary": resolution},
                    headers=self.headers, timeout=self.timeout,
                )
                case["sync"] = "synced" if r.status_code in (200, 204) else f"close failed: HTTP {r.status_code}"
            except requests.RequestException as e:
                case["sync"] = f"close failed: {type(e).__name__}"
        return case
