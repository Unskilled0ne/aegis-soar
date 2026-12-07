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

`pytest` runs 28 tests: API auth, the investigator and its injection
handling, the playbooks, and the evaluation's own integrity.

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

| Integration | Status |
|---|---|
| VirusTotal, AbuseIPDB | real API calls when `VIRUSTOTAL_API_KEY` / `ABUSEIPDB_API_KEY` are set; local heuristics otherwise |
| Slack | real webhook when `SLACK_WEBHOOK_URL` is set; logged otherwise |
| AdGuard Home DNS sinkhole | real: adds `\|\|domain^` to the user rules over the AdGuard API |
| LLM investigator | Ollama or any OpenAI-compatible API (`llm.provider`); deterministic rules otherwise |
| Firewall IP block | simulated: records the `iptables` rule it would apply |
| Okta / AD session revocation | simulated (`mock_okta`) |
| TheHive cases | simulated: cases are kept in memory |

The simulated drivers return the same result shape as a real one would, so
playbooks and the dashboard behave as in production, but nothing outside the
process changes. Treat a "contained" verdict from them as a recommendation.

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
