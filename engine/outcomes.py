"""Turn a driver result into the line a playbook records, so the audit trail
says what happened rather than what was intended."""
from typing import Any, Dict

VERB = {
    "BLOCK_IP": lambda r: f"block IP {r.get('ip')}",
    "DOMAIN_SINKHOLED": lambda r: f"sinkhole domain {r.get('domain')}",
    "SESSION_REVOCATION": lambda r: f"revoke sessions for {r.get('target_user')}",
    "ACCOUNT_DISABLED": lambda r: f"disable account {r.get('target_user')}",
}


def describe(result: Dict[str, Any]) -> str:
    what = VERB.get(result.get("action"), lambda r: str(r.get("action", "action")).lower())(result)
    status = result.get("status")
    driver = result.get("driver", "")
    detail = result.get("detail")
    if status == "applied":
        return f"Did {what} ({driver})"
    if status == "simulated":
        return f"Simulated: would {what} (no {driver if driver != 'simulated' else 'live'} driver configured)"
    if status == "refused":
        return f"Refused to {what}: {detail}"
    return f"FAILED to {what} ({driver}): {detail or 'unknown error'}"


def step_status(result: Dict[str, Any]) -> str:
    return {"applied": "COMPLETED", "simulated": "SIMULATED", "refused": "SKIPPED"}.get(result.get("status"), "FAILED")
