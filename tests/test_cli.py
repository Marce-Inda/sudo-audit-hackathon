import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policyir.audit import verify_audit_log
from policyir.cli import main, parse_check
from policyir.recorder import load_recording, text_key
from policyir.versioning import canonical_bytes


PRECISE = (
    "Los contenedores de payments solo pueden usar 10.0.0.0/8 por TCP 443. "
    "Bloquear todo otro tráfico saliente."
)
AMBIGUOUS = PRECISE.replace("10.0.0.0/8", "redes confiables")
NEEDS_CLARIFICATION = {
    "status": "needs_clarification",
    "policy": None,
    "evidence": [],
    "clarifications": [{"term": "confiables", "question": "¿Qué CIDR?"}],
    "assumptions": [],
}


def model_proposal(cidr="10.0.0.0/8"):
    return {
        "status": "ok",
        "policy": {
            "apiVersion": "policy.example/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "payments"},
            "spec": {
                "subject": {"type": "cgroup", "name": "payments"},
                "direction": "egress",
                "rules": [{
                    "effect": "allow", "destination": {"cidr": cidr},
                    "protocols": ["tcp"], "ports": [443],
                }],
                "defaultAction": "deny",
                "mode": "enforce",
            },
        },
        "evidence": [
            {"path": "spec.subject.type", "quote": "contenedores"},
            {"path": "spec.subject.name", "quote": "payments"},
            {"path": "spec.direction", "quote": "saliente"},
            {"path": "spec.rules[0].effect", "quote": "pueden usar"},
            {"path": "spec.rules[0].destination.cidr", "quote": "10.0.0.0/8"},
            {"path": "spec.rules[0].protocols[0]", "quote": "TCP"},
            {"path": "spec.rules[0].ports[0]", "quote": "443"},
            {"path": "spec.defaultAction", "quote": "Bloquear todo otro tráfico saliente."},
        ],
        "clarifications": [],
        "assumptions": [],
    }


class CliTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.recordings = Path(directory.name) / "recordings"
        self.audit_log = Path(directory.name) / "audit.jsonl"

    def run_cli(self, text, flag, answers=(), options=()):
        output = io.StringIO()
        with patch("sys.stdin", io.StringIO("\n".join(answers) + "\n")), redirect_stdout(output):
            status = main([
                flag, "--recordings", str(self.recordings), "--audit-log", str(self.audit_log),
                "--approver", "demo-reviewer", "--traffic",
                str(ROOT / "examples" / "traffic" / "payments-observed.csv"),
                "--check", "10.0.0.25:443/tcp", "--check", "8.8.8.8:443/tcp", *options, text,
            ])
        return status, output.getvalue()

    def events(self):
        return [json.loads(line) for line in self.audit_log.read_text().splitlines()]

    def test_parse_check(self):
        self.assertEqual(
            parse_check("10.0.0.25:443/tcp"),
            {"ip": "10.0.0.25", "port": 443, "protocol": "tcp"},
        )

    def test_precise_policy_records_and_replays_with_explained_impact(self):
        response = model_proposal()
        response_hash = hashlib.sha256(canonical_bytes(response)).hexdigest()
        with patch("policyir.interpreter.GeminiInterpreter._call_gemini", return_value=response):
            live_status, live_output = self.run_cli(PRECISE, "--record", ("s",))
        with patch("policyir.interpreter.GeminiInterpreter._call_gemini") as gemini:
            replay_status, replay_output = self.run_cli(PRECISE, "--replay", ("s",))
        gemini.assert_not_called()
        for status, output in ((live_status, live_output), (replay_status, replay_output)):
            self.assertEqual(status, 0, output)
            self.assertIn("10.0.0.25:443/tcp → ALLOWED · rule #0 ← «pueden usar»", output)
            self.assertIn(
                "8.8.8.8:443/tcp → WOULD DENY (logged only in audit mode) "
                "· default action ← «Bloquear todo otro tráfico saliente.»",
                output,
            )
            self.assertIn("api.stripe.com (192.0.2.10)", output)
            self.assertLess(output.index("[6] Impact"), output.index("Approve this policy?"))

        events = self.events()
        live_preview, replay_preview = [event for event in events if event["event"] == "policy_simulated"]
        self.assertEqual(live_preview["checks"], replay_preview["checks"])
        self.assertEqual(live_preview["impact"], replay_preview["impact"])
        self.assertEqual(replay_preview["response_hash"], response_hash)
        self.assertEqual(replay_preview["policy"]["spec"]["mode"], "audit")
        self.assertEqual(replay_preview["checks"][1]["trace"][0]["reason"], "cidr_miss")
        self.assertEqual(events[-1]["approver"], "demo-reviewer")
        self.assertEqual(events[-1]["simulation_hash"], replay_preview["hash"])
        self.assertEqual(verify_audit_log(self.audit_log, events[-1]["hash"]), events[-1]["hash"])

    def test_audit_verifier_detects_edited_event(self):
        with patch("policyir.interpreter.GeminiInterpreter._call_gemini", return_value=model_proposal()):
            status, output = self.run_cli(PRECISE, "--record", ("s",))
        self.assertEqual(status, 0, output)
        self.audit_log.write_text(self.audit_log.read_text().replace("demo-reviewer", "otro-operador"))
        with self.assertRaisesRegex(ValueError, "Invalid audit hash"):
            verify_audit_log(self.audit_log)

    def test_ambiguous_policy_uses_answer_as_evidence_and_replays_each_round(self):
        answer = "10.0.0.0/8"
        with patch("policyir.interpreter.GeminiInterpreter._call_gemini",
                   side_effect=[NEEDS_CLARIFICATION.copy(), model_proposal()]) as gemini:
            status, output = self.run_cli(AMBIGUOUS, "--record", (answer, "s"))
            gemini.assert_called_with(AMBIGUOUS, {"redes confiables": answer})
        self.assertEqual(status, 0, output)
        with patch("policyir.interpreter.GeminiInterpreter._call_gemini") as gemini:
            status, output = self.run_cli(AMBIGUOUS, "--replay", (answer, "s"))
        gemini.assert_not_called()
        self.assertEqual(status, 0, output)
        self.assertEqual(output.count("Which CIDR"), 2)  # issue and interactive prompt
        self.assertIn("ALLOWED · rule #0", output)
        events = self.events()
        rounds = [event for event in events if event["event"] == "interpretation"]
        self.assertEqual([event["status"] for event in rounds],
                         ["needs_clarification", "ok", "needs_clarification", "ok"])
        self.assertEqual(rounds[-1]["input_hash"], text_key(AMBIGUOUS, {"redes confiables": answer}))
        self.assertEqual(rounds[-1]["answers"], {"redes confiables": answer})

    def test_unfounded_proposal_is_rejected_before_simulation_or_approval(self):
        with patch("policyir.interpreter.GeminiInterpreter._call_gemini", return_value=model_proposal("10.0.0.0/16")):
            status, output = self.run_cli(PRECISE, "--record")
        self.assertEqual(status, 3, output)
        self.assertIn("HALLUCINATED_VALUE", output)
        self.assertIn("REJECTED", output)
        self.assertNotIn("[5] Simulation", output)
        self.assertNotIn("¿Aprobar", output)
        self.assertEqual(self.events()[-1]["event"], "interpretation")

    def test_omitted_restrictions_stop_review_before_simulation(self):
        response = model_proposal()
        rule = response["policy"]["spec"]["rules"][0]
        del rule["ports"]
        del rule["destination"]
        del rule["protocols"]
        response["evidence"] = [
            item for item in response["evidence"]
            if not item["path"].startswith(("spec.rules[0].ports", "spec.rules[0].destination", "spec.rules[0].protocols"))
        ]
        with patch("policyir.interpreter.GeminiInterpreter._call_gemini", return_value=response):
            status, output = self.run_cli(PRECISE, "--record")
        self.assertEqual(status, 3, output)
        self.assertIn("REVIEW_REQUIRED", output)
        self.assertIn("Explicit CIDRs were omitted: 10.0.0.0/8", output)
        self.assertIn("Explicit ports were omitted: 443", output)
        self.assertIn("Explicit protocols were omitted: TCP", output)
        self.assertNotIn("[5] Simulation", output)
        self.assertNotIn("Approve this policy?", output)

    def test_ports_with_valid_quotes_must_match_their_destinations(self):
        case = next(case for case in json.loads((ROOT / "examples/evaluation-policies.json").read_text())
                    if case["id"] == "04-destination-port-pairs")
        text = case["text"]
        response = load_recording(ROOT / "examples/evaluation-recordings", text)["result"]
        rules = response["policy"]["spec"]["rules"]
        rules[0]["ports"], rules[1]["ports"] = rules[1]["ports"], rules[0]["ports"]
        for item in response["evidence"]:
            if item["path"] == "spec.rules[0].ports[0]":
                item["quote"] = str(rules[0]["ports"][0])
            elif item["path"] == "spec.rules[1].ports[0]":
                item["quote"] = str(rules[1]["ports"][0])
        with patch("policyir.interpreter.GeminiInterpreter._call_gemini", return_value=response):
            status, output = self.run_cli(text, "--record")
        self.assertEqual(status, 3, output)
        self.assertIn("Protocol or port restrictions do not match the source", output)
        self.assertNotIn("HALLUCINATED_VALUE", output)
        self.assertNotIn("[5] Simulation", output)

    def test_missing_port_after_clarification_stops_review(self):
        response = model_proposal()
        del response["policy"]["spec"]["rules"][0]["ports"]
        response["evidence"] = [item for item in response["evidence"] if ".ports" not in item["path"]]
        with patch("policyir.interpreter.GeminiInterpreter._call_gemini",
                   side_effect=[NEEDS_CLARIFICATION.copy(), response]):
            status, output = self.run_cli(AMBIGUOUS, "--record", ("10.0.0.0/8",))
        self.assertEqual(status, 3, output)
        self.assertIn("NEEDS_CLARIFICATION", output)
        self.assertIn("REVIEW_REQUIRED", output)
        self.assertNotIn("[5] Simulation", output)

    def test_required_connection_blocks_approval_even_with_yes(self):
        changes = ROOT / "examples" / "changes"
        options = (
            "--baseline", str(changes / "payments-current.json"),
            "--requirements", str(changes / "payments-requirements.json"), "--yes",
        )
        with patch("policyir.interpreter.GeminiInterpreter._call_gemini", return_value=model_proposal()):
            status, output = self.run_cli(PRECISE, "--record", options=options)
        self.assertEqual(status, 6, output)
        self.assertIn("REGRESSION · payments-provider", output)
        self.assertIn("Approval blocked", output)
        self.assertNotIn("Approve this policy?", output)
        simulation, outcome = self.events()[-2:]
        self.assertEqual(outcome["event"], "approval_blocked")
        self.assertEqual(outcome["failed_requirements"], ["payments-provider"])
        self.assertEqual(outcome["simulation_hash"], simulation["hash"])
        self.assertEqual(simulation["comparison"]["requirements"][0]["after"]["decision"], "deny")
        self.assertEqual(verify_audit_log(self.audit_log), outcome["hash"])

    def test_existing_report_is_preserved_before_review(self):
        report = self.audit_log.with_name("report.md")
        report.write_text("Previous report", encoding="utf-8")
        with patch("policyir.interpreter.GeminiInterpreter._call_gemini") as model:
            status, output = self.run_cli(PRECISE, "--record", options=(
                "--baseline", str(ROOT / "examples" / "changes" / "payments-current.json"), "--report", str(report),
            ))
        model.assert_not_called()
        self.assertEqual(status, 2, output)
        self.assertIn("Report already exists", output)
        self.assertEqual(report.read_text(encoding="utf-8"), "Previous report")
        self.assertFalse(self.audit_log.exists())


if __name__ == "__main__":
    unittest.main()
