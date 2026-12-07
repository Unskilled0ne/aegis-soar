"""Session revocation and account suspension.

Drivers:
  simulated  records what it would do
  okta       Okta Users API: clears sessions and OAuth tokens, suspends the user
             (OKTA_ORG_URL, OKTA_API_TOKEN)
  entra      Microsoft Graph: revokeSignInSessions, accountEnabled=false
             (ENTRA_TENANT_ID, ENTRA_CLIENT_ID, ENTRA_CLIENT_SECRET; the app
             needs User.RevokeSessions.All and User.EnableDisableAccount.All)

Results carry status "applied", "simulated", "refused" or "failed".
"""
import logging
import os
import time
from typing import Any, Dict, Optional
from urllib.parse import quote

import requests

logger = logging.getLogger("soar.identity")

GRAPH = "https://graph.microsoft.com/v1.0"


class IdentityService:
    def __init__(self, driver: str = "simulated", config: Optional[Dict[str, Any]] = None, timeout: float = 5.0):
        self.driver = "simulated" if driver == "mock_okta" else driver
        cfg = config or {}
        self.timeout = timeout
        self.okta_url = (os.environ.get("OKTA_ORG_URL") or cfg.get("okta_org_url", "")).rstrip("/")
        self.okta_token = os.environ.get("OKTA_API_TOKEN", "")
        self.tenant = os.environ.get("ENTRA_TENANT_ID") or cfg.get("entra_tenant_id", "")
        self.client_id = os.environ.get("ENTRA_CLIENT_ID") or cfg.get("entra_client_id", "")
        self.client_secret = os.environ.get("ENTRA_CLIENT_SECRET", "")
        self.graph_url = cfg.get("graph_url", GRAPH).rstrip("/")
        self.login_url = cfg.get("entra_login_url", "https://login.microsoftonline.com").rstrip("/")
        self._graph_token: Optional[str] = None
        self._graph_token_expiry = 0.0
        self.revoked_sessions = []
        self.disabled_accounts = []

    def revoke_user_sessions(self, user_identity: str) -> Dict[str, Any]:
        result = {"action": "SESSION_REVOCATION", "target_user": user_identity, "driver": self.driver}
        outcome = self._dispatch(result, user_identity, "revoke")
        if outcome["status"] in ("applied", "simulated"):
            self.revoked_sessions.append(user_identity)
        return outcome

    def disable_account(self, user_identity: str, reason: str) -> Dict[str, Any]:
        result = {"action": "ACCOUNT_DISABLED", "target_user": user_identity, "driver": self.driver, "reason": reason}
        outcome = self._dispatch(result, user_identity, "disable")
        if outcome["status"] in ("applied", "simulated"):
            self.disabled_accounts.append(user_identity)
        return outcome

    def _dispatch(self, result: Dict[str, Any], user: str, op: str) -> Dict[str, Any]:
        user = (user or "").strip()
        if not user or any(c in user for c in "/?#\\ \r\n"):
            return {**result, "status": "refused", "detail": "not a user login or id"}
        try:
            if self.driver == "simulated":
                outcome = {**result, "status": "simulated"}
            elif self.driver == "okta":
                outcome = self._okta(result, user, op)
            elif self.driver == "entra":
                outcome = self._entra(result, user, op)
            else:
                outcome = {**result, "status": "failed", "detail": f"unknown identity driver {self.driver!r}"}
        except requests.RequestException as e:
            outcome = {**result, "status": "failed", "detail": type(e).__name__}
        (logger.error if outcome["status"] == "failed" else logger.info)(
            "[Identity] %s %s %s: %s", outcome["status"], op, user, outcome.get("detail", "")
        )
        return outcome

    # Okta

    def _okta(self, result: Dict[str, Any], user: str, op: str) -> Dict[str, Any]:
        if not (self.okta_url and self.okta_token):
            return {**result, "status": "failed", "detail": "OKTA_ORG_URL and OKTA_API_TOKEN are required"}
        headers = {"Authorization": f"SSWS {self.okta_token}", "Accept": "application/json"}
        # The Users API accepts a login as well as an id; look it up once so
        # the lifecycle calls use the canonical id.
        found = requests.get(f"{self.okta_url}/api/v1/users/{quote(user, safe='@')}", headers=headers, timeout=self.timeout)
        if found.status_code == 404:
            return {**result, "status": "failed", "detail": "user not found"}
        if found.status_code != 200:
            return {**result, "status": "failed", "detail": f"lookup HTTP {found.status_code}"}
        uid = found.json()["id"]

        if op == "revoke":
            resp = requests.delete(
                f"{self.okta_url}/api/v1/users/{uid}/sessions", params={"oauthTokens": "true"},
                headers=headers, timeout=self.timeout,
            )
            ok = resp.status_code == 204
        else:
            resp = requests.post(
                f"{self.okta_url}/api/v1/users/{uid}/lifecycle/suspend", headers=headers, timeout=self.timeout,
            )
            ok = resp.status_code == 200
        if not ok:
            return {**result, "status": "failed", "detail": f"HTTP {resp.status_code}"}
        return {**result, "status": "applied", "user_id": uid}

    # Entra ID

    def _graph_headers(self) -> Optional[Dict[str, str]]:
        if self._graph_token and time.time() < self._graph_token_expiry - 60:
            return {"Authorization": f"Bearer {self._graph_token}"}
        if not (self.tenant and self.client_id and self.client_secret):
            return None
        resp = requests.post(
            f"{self.login_url}/{quote(self.tenant)}/oauth2/v2.0/token",
            data={
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "scope": "https://graph.microsoft.com/.default",
            },
            timeout=self.timeout,
        )
        if resp.status_code != 200:
            return None
        body = resp.json()
        self._graph_token = body["access_token"]
        self._graph_token_expiry = time.time() + int(body.get("expires_in", 3600))
        return {"Authorization": f"Bearer {self._graph_token}"}

    def _entra(self, result: Dict[str, Any], user: str, op: str) -> Dict[str, Any]:
        headers = self._graph_headers()
        if headers is None:
            return {**result, "status": "failed", "detail": "could not get a Graph token (check ENTRA_* settings)"}
        target = f"{self.graph_url}/users/{quote(user, safe='@')}"
        if op == "revoke":
            resp = requests.post(f"{target}/revokeSignInSessions", headers=headers, timeout=self.timeout)
            ok = resp.status_code == 200
        else:
            resp = requests.patch(target, json={"accountEnabled": False}, headers=headers, timeout=self.timeout)
            ok = resp.status_code == 204
        if not ok:
            return {**result, "status": "failed", "detail": f"HTTP {resp.status_code}"}
        return {**result, "status": "applied"}
