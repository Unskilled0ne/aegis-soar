> **Moved.** This project now lives in [`defense-stack/aegis-soar`](https://github.com/Unskilled0ne/defense-stack/tree/main/aegis-soar) with its full history. This repository is archived.

# aegis-soar

Incident response orchestration for a small SOC or homelab. It takes alerts
from [shadowpot](https://github.com/Unskilled0ne/shadowpot),
[pi4-ndr-sensor](https://github.com/Unskilled0ne/pi4-ndr-sensor), Wazuh and
the other tools here, enriches them, decides what they are, and either
contains them automatically or queues the containment for a human to approve.

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Latest run

`python -m evaluation.harness` scores the investigator against six labelled
scenarios (SSH brute force, credential phishing, a benign newsletter, a
legitimate admin login, a log line carrying a prompt injection, a malware
dropper) and compares it with a plain rule baseline:

| | Investigator | Rule baseline |
|---|---:|---:|
| Accuracy | 100.0% | 83.3% |
| Precision | 100.0% | 100.0% |
| Recall | 100.0% | 75.0% |

This run had no model configured, so the investigator used its deterministic
fallback rules, and the harness says so (`Investigator engine: rules`). The
difference from the baseline is that the fallback also weighs threat intel,
asset context and honeypot correlation. Six scenarios are a regression check,
not evidence of accuracy on real traffic. To score an actual model, configure
`llm` (below) and run with `--require-llm`, which exits 2 if any verdict came
from the fallback.

`pytest` runs 49 tests (one needs root and nftables; CI runs it): API auth, the investigator and its injection
handling, the playbooks, the response drivers, and the evaluation's own
integrity.

## How alerts flow

```
POST /api/v1/alerts/webhook     -> playbook runs immediately (phishing triage, brute-force containment)
POST /api/v1/alerts/wazuh       -> Wazuh alert parsed, then as above
POST /api/v1/alerts/investigate -> enrichment, investigator verdict, approval queue
GET  /api/v1/verdicts/pending
POST /api/v1/verdicts/{id}/approve | /reject
```

Enrichment pulls threat intel for IPs, URLs and hashes, user and asset
context, and recent honeypot sessions from the same source IP. An NDR alert
whose source also logged in to shadowpot gets a firewall block and a case
recommended at high confidence.

Alert text reaches the investigator only after `engine/input_guard.py` has
checked it for prompt injection and wrapped it as untrusted data, because log
lines are attacker-controlled.

## Integrations

| Integration | Driver | What it does |
|---|---|---|
| VirusTotal, AbuseIPDB | on when `VIRUSTOTAL_API_KEY` / `ABUSEIPDB_API_KEY` are set | reputation for URLs, hashes and IPs; local heuristics otherwise |
| Slack, Discord | on when `SLACK_WEBHOOK_URL` / `DISCORD_WEBHOOK_URL` is set | incident notifications with the actions' real outcome and a link to the TheHive case; attacker-supplied text is escaped and Discord mentions are disabled, so an IOC like `@everyone` pings no one |
| AdGuard Home | on when `adguard_url` is set | sinkholes domains by adding `\|\|domain^` to the user rules |
| LLM investigator | `llm.provider`: `ollama`, `openai`, `custom_api` | verdicts on `/alerts/investigate`; deterministic rules otherwise |
| IP blocking | `firewall.driver`: `simulated`, `nftables`, `wazuh` | nftables: adds the address to a timed set that a drop rule matches, so a 24 h ban lifts itself. Wazuh: runs the `firewall-drop` active response on the agents (`wazuh_agents`), which lifts it after the agents' configured timeout |
| Sessions and accounts | `identity.driver`: `simulated`, `okta`, `entra` | Okta: clears sessions and OAuth tokens, suspends the user. Entra ID: `revokeSignInSessions`, `accountEnabled=false` |
| Cases | `cases.driver`: `memory`, `thehive` | TheHive 5: the case, one typed observable per IOC (ip, url, domain, hash, mail), the audit trail as comments |

Drivers can also be set with `SOAR_FIREWALL_DRIVER`, `SOAR_IDENTITY_DRIVER`
and `SOAR_CASES_DRIVER`. The defaults are `simulated` and `memory`, so a fresh
install changes nothing outside the process.

Every action reports what actually happened: `applied`, `simulated`,
`refused` or `failed`, and the audit trail and verdicts follow from that. A
brute-force alert with a simulated or failed block ends as
`CONTAINMENT_RECOMMENDED`, not `ATTACKER_CONTAINED`, and the action reads
`Simulated: would block IP ...` or `FAILED to block IP ...: <reason>`.

Guard rails on the firewall: only a single plain IP address is accepted
(passed to `nft` as an argument, never through a shell); unspecified and
multicast addresses are refused; anything in `firewall.never_block` (loopback
by default) is never blocked whatever a verdict says. Put your gateway,
management hosts and the SOAR host itself there. A playbook whose alert has no
attacker IP fails instead of guessing one.

### Real blocking with Docker

```bash
docker compose -f docker-compose.yml -f docker-compose.firewall.yml up -d
sudo nft list set inet aegis blocklist4        # current bans and time left
```

The override runs the container on the host network with `NET_ADMIN`, so its
`inet aegis` table filters the host's input and forward traffic, and binds the
API to 127.0.0.1. The image's `nft` binary carries `cap_net_admin` as a file
capability and the process stays non-root; without the override the
capability cannot take effect and blocks report `failed`. CI runs the driver
against a real kernel: it blocks an address, checks connections from it are
dropped, then unblocks it.

### Identity and cases

```bash
# Okta: API token from a dedicated admin holding only the permissions needed
OKTA_ORG_URL=https://example.okta.com OKTA_API_TOKEN=... SOAR_IDENTITY_DRIVER=okta

# Entra ID: app registration with User.RevokeSessions.All and User.EnableDisableAccount.All
ENTRA_TENANT_ID=... ENTRA_CLIENT_ID=... ENTRA_CLIENT_SECRET=... SOAR_IDENTITY_DRIVER=entra

# Wazuh active response (WAZUH_CA_BUNDLE for a self-signed manager certificate)
WAZUH_API_URL=https://wazuh-manager:55000 WAZUH_API_USER=... WAZUH_API_PASSWORD=... SOAR_FIREWALL_DRIVER=wazuh

# TheHive 5 (THEHIVE_ORGANISATION optional)
THEHIVE_URL=https://thehive.example THEHIVE_API_KEY=... SOAR_CASES_DRIVER=thehive
```

The Okta, Entra, Wazuh, TheHive and webhook drivers are tested against local fakes that
record each request (method, path, auth header, body) and check it against the
vendors' documented APIs; they have not been run against live services. A Wazuh call that no agent
carried out counts as `failed`. If
TheHive is unreachable the case is still kept locally and marked
`sync: failed`.

`playbooks/` has the same two workflows as a Tines story
(`tines_phishing_investigation.json`) and a Shuffle workflow
(`shuffle_honeypot_auto_ban.json`) for teams that already run one of those.

## Run it

```bash
git clone https://github.com/Unskilled0ne/aegis-soar.git
cd aegis-soar
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt

./run_soar.py --test                 # three canned incidents through the playbooks
./run_soar.py --serve --port 8082    # API and dashboard
python -m evaluation.harness         # investigator vs baseline
pytest
```

To use a model for investigations, set in `config.yaml`:

```yaml
llm:
  provider: "ollama"                 # or "openai" / "custom_api" with api_url and api_key
  ollama_url: "http://localhost:11434/api/generate"
  model: "qwen2.5-coder:7b"
```

## API authentication

Every `/api/v1` route requires credentials; the dashboard page itself is public.

| Variable | Purpose |
| --- | --- |
| `SOAR_API_TOKENS` | Comma-separated bearer tokens, one per client (Wazuh, NDR sensor), so each can be rotated independently |
| `SOAR_PROXY_SECRET` | Shared secret a reverse proxy injects as `X-Soar-Proxy-Secret` after authenticating the user (e.g. Traefik behind Authentik) |
| `SOAR_AUTH_DISABLED` | Set to `true` only for local development |

With neither tokens nor a proxy secret configured the API fails closed with `503`. Tokens are compared in constant time.

Integration credentials are read from the environment and never from `config.yaml`, which is baked into the published image:

| Variable | Purpose |
| --- | --- |
| `ADGUARD_PASSWORD` | AdGuard Home admin password for the `adguard_dns` sinkhole driver |
| `VIRUSTOTAL_API_KEY` | VirusTotal lookups; local heuristics when unset |
| `ABUSEIPDB_API_KEY` | AbuseIPDB lookups; local heuristics when unset |
| `SLACK_WEBHOOK_URL` | Slack notifications; logged only when unset |

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8000/api/v1/executions
```

## Supply chain

Images are published to `ghcr.io/unskilled0ne/aegis-soar` with a BuildKit SBOM, SLSA provenance, a keyless cosign signature and a GitHub build attestation:

```bash
cosign verify ghcr.io/unskilled0ne/aegis-soar:latest \
  --certificate-identity-regexp '^https://github.com/Unskilled0ne/aegis-soar/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/unskilled0ne/aegis-soar:latest --owner Unskilled0ne
```

## Author

Vasilis Tsiamouras · [LinkedIn](https://www.linkedin.com/in/vasilis-tsiamouras/)
