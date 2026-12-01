import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from policyir import decisions
from policyir.versioning import policy_version


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def make_policy(rules, default="deny", mode="enforce", direction="egress"):
    return {
        "apiVersion": "policy.example/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "test-policy", "revision": "1"},
        "spec": {
            "subject": {"type": "cgroup", "name": "unit-test.service"},
            "direction": direction,
            "rules": rules,
            "defaultAction": default,
            "mode": mode,
        },
    }


CANONICAL_RULES = [
    {
        "effect": "deny",
        "destination": {"cidrExcept": "10.0.0.0/8"},
        "protocols": ["tcp"],
        "ports": [443],
    }
]


def request(protocol="tcp", port=443, ip="8.8.8.8"):
    return {"protocol": protocol, "port": port, "ip": ip}


class DecisionEngineTests(unittest.TestCase):
    def test_rule_match_deny_outside_cidr_except(self):
        policy = make_policy(CANONICAL_RULES, default="allow")
        result = decisions.decide(policy, request(ip="8.8.8.8"))
        self.assertEqual(result["decision"], "deny")
        self.assertEqual(result["reason"], {"rule_index": 0, "rule_effect": "deny"})

    def test_cidr_except_match_falls_to_default(self):
        policy = make_policy(CANONICAL_RULES, default="allow")
        result = decisions.decide(policy, request(ip="10.0.0.25"))
        self.assertEqual(result["decision"], "allow")
        self.assertEqual(result["reason"], {"default_action": "allow"})

    def test_no_rule_match_uses_default(self):
        policy = make_policy(CANONICAL_RULES, default="allow")
        result = decisions.decide(policy, request(protocol="udp", port=53))
        self.assertEqual(result["decision"], "allow")
        self.assertEqual(result["reason"], {"default_action": "allow"})

    def test_missing_request_field_raises(self):
        policy = make_policy(CANONICAL_RULES, default="allow")
        for missing in ("protocol", "port", "ip"):
            with self.assertRaises(ValueError):
                req = request()
                del req[missing]
                decisions.decide(policy, req)

    def test_invalid_protocol_raises(self):
        policy = make_policy(CANONICAL_RULES, default="allow")
        with self.assertRaises(ValueError):
            decisions.decide(policy, request(protocol="icmp"))

    def test_invalid_port_range_raises(self):
        policy = make_policy(CANONICAL_RULES, default="allow")
        for port in (0, 70000, "443", 44.5, True):
            with self.assertRaises(ValueError):
                decisions.decide(policy, request(port=port))

    def test_invalid_ip_type_raises(self):
        policy = make_policy(CANONICAL_RULES, default="allow")
        with self.assertRaises(ValueError):
            decisions.decide(policy, request(ip=123))

    def test_priority_rule_beats_no_priority_rule(self):
        rules = [
            {
                "effect": "allow",
                "destination": {"cidr": "8.8.8.8/32"},
                "protocols": ["tcp"],
                "ports": [443],
            },
            {
                "effect": "deny",
                "priority": 5,
                "destination": {"cidr": "8.8.8.8/32"},
                "protocols": ["tcp"],
                "ports": [443],
            },
        ]
        policy = make_policy(rules, default="deny")
        result = decisions.decide(policy, request(ip="8.8.8.8"))
        self.assertEqual(result["decision"], "deny")
        self.assertEqual(result["reason"], {"rule_index": 1, "rule_effect": "deny"})

    def test_determinism_two_calls_equal(self):
        policy = make_policy(CANONICAL_RULES, default="allow")
        first = decisions.decide(policy, request())
        second = decisions.decide(policy, request())
        self.assertEqual(first, second)

    def test_result_contains_mode_and_determinism(self):
        policy = make_policy(CANONICAL_RULES, default="allow", mode="audit")
        result = decisions.decide(policy, request())
        self.assertEqual(result["determinism"], "static")
        self.assertEqual(result["mode"], "audit")
        self.assertEqual(result["policy"]["name"], "test-policy")


class VersioningTests(unittest.TestCase):
    def test_version_format_and_stability(self):
        policy = make_policy(CANONICAL_RULES, default="allow")
        version = policy_version(policy)
        self.assertTrue(version.startswith("v1:"))
        digest = version[3:]
        self.assertEqual(len(digest), 12)
        self.assertEqual(version, policy_version(policy))

    def test_version_changes_with_policy_content(self):
        other = make_policy(CANONICAL_RULES, default="deny")
        self.assertNotEqual(
            policy_version(make_policy(CANONICAL_RULES, default="allow")),
            policy_version(other),
        )


if __name__ == "__main__":
    unittest.main()
