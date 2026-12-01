import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policyir.impact import load_traffic, simulate_impact


class ImpactTests(unittest.TestCase):
    def setUp(self):
        self.policy = {
            "apiVersion": "policy.example/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "payments"},
            "spec": {
                "subject": {"type": "cgroup", "name": "payments"},
                "direction": "egress",
                "rules": [{
                    "effect": "deny",
                    "destination": {"cidrExcept": ["10.0.0.0/8"]},
                    "protocols": ["tcp"],
                    "ports": [443, 5432],
                }],
                "defaultAction": "allow",
                "mode": "audit",
            },
        }

    def test_observed_traffic_loads(self):
        traffic = load_traffic(ROOT / "examples" / "traffic" / "payments-observed.csv")
        self.assertEqual(len(traffic), 12)
        self.assertTrue(all(item["subject"] == "payments" for item in traffic))

    def test_audit_denial_is_registered_not_blocked(self):
        traffic = [{
            "subject": "payments",
            "ip": "8.8.8.8",
            "port": 443,
            "protocol": "tcp",
        }]
        impact = simulate_impact(self.policy, traffic)
        self.assertEqual(impact["counts"]["registered"], 1)
        self.assertEqual(impact["counts"]["blocked"], 0)
        self.assertEqual(impact["connections"][0]["impact"], "registered")

    def test_enforce_denial_is_blocked(self):
        self.policy["spec"]["mode"] = "enforce"
        traffic = [{
            "subject": "payments",
            "ip": "8.8.8.8",
            "port": 443,
            "protocol": "tcp",
        }]
        impact = simulate_impact(self.policy, traffic)
        self.assertEqual(impact["counts"]["blocked"], 1)

    def test_subject_filter_excludes_other_cgroups(self):
        traffic = [{
            "subject": "metrics",
            "ip": "8.8.8.8",
            "port": 443,
            "protocol": "tcp",
        }]
        impact = simulate_impact(self.policy, traffic)
        self.assertEqual(
            impact["counts"],
            {"allowed": 0, "blocked": 0, "registered": 0, "unresolved": 0},
        )


if __name__ == "__main__":
    unittest.main()
