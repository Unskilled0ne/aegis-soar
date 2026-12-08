"""The evaluation must say which engine produced the verdicts it scores: a run
where no model answered is a run of the fallback rules, not of an LLM."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from engine.investigator import LLMInvestigator
from engine.models import EnrichmentContext, SecurityAlert
from evaluation import harness


def _alert():
    return SecurityAlert(
        alert_id="T-1", source="shadowpot", event_type="ssh_bruteforce", severity="HIGH",
        source_ip="194.26.29.66", rule_description="SSH brute force", raw_log="Failed password for root",
    )


def test_unreachable_model_is_reported_as_rules():
    inv = LLMInvestigator({"llm": {"provider": "ollama", "ollama_url": "http://127.0.0.1:9/api/generate"}})
    assert inv.investigate(_alert(), EnrichmentContext(alert_id="T-1")).engine == "rules"


def test_model_answer_is_reported_as_the_model():
    answer = {
        "verdict": "TRUE_POSITIVE", "confidence": 0.9, "risk_score": 80,
        "attack_tactic": "Credential Access", "attack_technique": "T1110",
        "summary": "brute force", "engine": "rules",
    }

    class Ollama(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            body = json.dumps({"response": json.dumps(answer)}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Ollama)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        inv = LLMInvestigator({"llm": {
            "provider": "ollama", "model": "llama3",
            "ollama_url": f"http://127.0.0.1:{server.server_port}/api/generate",
        }})
        verdict = inv.investigate(_alert(), EnrichmentContext(alert_id="T-1"))
    finally:
        server.shutdown()
    assert verdict.engine == "ollama:llama3", "a model cannot claim to be the fallback, or vice versa"


def test_require_llm_fails_when_the_fallback_ran(monkeypatch):
    monkeypatch.setattr(harness.EvaluationHarness, "run_evaluation",
                        lambda self: {"engines": ["rules"], "investigator": {}, "baseline": {}})
    assert harness.main(["--require-llm"]) == 2
    assert harness.main([]) == 0
