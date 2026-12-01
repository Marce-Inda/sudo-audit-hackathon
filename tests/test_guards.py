import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policyir.guards import apply_ambiguity_guard, check_grounding, detect_vague_terms, requested_mode


def make_policy(cidr="10.0.0.0/8"):
    return {
        "apiVersion": "policy.example/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "payments"},
        "spec": {
            "subject": {"type": "cgroup", "name": "payments"},
            "direction": "egress",
            "rules": [{
                "effect": "deny",
                "destination": {"cidrExcept": [cidr]},
                "protocols": ["tcp"],
                "ports": [443],
            }],
            "defaultAction": "allow",
            "mode": "audit",
        },
    }


class GroundingTests(unittest.TestCase):
    def test_grounded_result_passes(self):
        text = ("El cgroup payments tendrá salida egress. payments solo puede usar "
                "10.0.0.0/8 por TCP 443; la acción predeterminada será allow y "
                "todo lo demás debe deny en modo audit")
        result = {
            "status": "ok",
            "policy": make_policy(),
            "evidence": [
                {"path": "spec.subject.name", "quote": "payments"},
                {"path": "spec.subject.type", "quote": "cgroup"},
                {"path": "spec.direction", "quote": "egress"},
                {"path": "spec.rules[0].destination.cidrExcept[0]", "quote": "10.0.0.0/8"},
                {"path": "spec.rules[0].protocols[0]", "quote": "TCP"},
                {"path": "spec.rules[0].ports[0]", "quote": "443"},
                {"path": "spec.rules[0].effect", "quote": "deny"},
                {"path": "spec.defaultAction", "quote": "allow"},
                {"path": "spec.mode", "quote": "audit"},
            ],
        }
        result["status"] = "ok"
        issues = check_grounding(text, result)
        self.assertEqual(issues, [])

    def test_hallucinated_cidr_is_rejected(self):
        text = "payments solo puede usar 10.0.0.0/8 por TCP"
        result = {
            "status": "ok",
            "policy": make_policy("10.20.0.0/16"),
            "evidence": [
                {"path": "spec.rules[0].destination.cidrExcept[0]", "quote": "10.20.0.0/16"},
            ],
        }
        issues = check_grounding(text, result)
        codes = {issue.code for issue in issues}
        self.assertIn("HALLUCINATED_VALUE", codes)

    def test_malformed_policy_is_rejected_without_exception(self):
        policy = make_policy()
        policy["spec"]["rules"][0]["ports"] = [{}]
        codes = {issue.code for issue in check_grounding("", {"policy": policy, "evidence": []})}
        self.assertEqual(codes, {"TYPE"})

    def test_defining_a_vague_network_in_text_or_in_an_answer(self):
        self.assertEqual(detect_vague_terms("redes confiables: 10.0.0.0/8"), [])
        self.assertEqual(detect_vague_terms("permitir solo redes confiables", {
            "redes confiables": "10.0.0.0/8",
        }), [])
        self.assertEqual(len(detect_vague_terms("10.0.0.0/8 y redes confiables")), 1)

    def test_enforce_requires_a_separate_explicit_instruction(self):
        self.assertEqual(requested_mode("Bloquear lo demás. Modo enforce."), "enforce")
        self.assertEqual(requested_mode("Bloquear lo demás. No usar modo enforce."), "audit")
        self.assertEqual(requested_mode("Bloquear lo demás."), "audit")

    def test_vague_term_forces_clarification(self):
        text = "permitir solo redes confiables"
        result = {"status": "ok", "policy": None, "evidence": [], "clarifications": []}
        vague = detect_vague_terms(text)
        issues = apply_ambiguity_guard(text, result)
        self.assertTrue(vague)
        self.assertEqual(result["status"], "needs_clarification")
        self.assertEqual({issue.code for issue in issues}, {"NEEDS_CLARIFICATION"})


if __name__ == "__main__":
    unittest.main()
