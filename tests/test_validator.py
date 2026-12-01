import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from policyir import api
from policyir import parser
from policyir import conflicts

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICY_DIR = os.path.join(ROOT, "examples", "policies")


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


def load_example(name):
    prefix = name.split("-", 1)[0] + "-"
    candidates = [fn for fn in os.listdir(POLICY_DIR) if fn.startswith(prefix) and fn.endswith(".json")]
    if len(candidates) != 1:
        raise FileNotFoundError(prefix)
    with open(os.path.join(POLICY_DIR, candidates[0]), "r", encoding="utf-8") as f:
        return json.load(f)


def issue_codes(issues):
    return sorted(issue.code for issue in issues)


class TestParserProtocols(unittest.TestCase):
    def test_bad_protocol_element(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidr": "0.0.0.0/0"}, "protocols": ["icmp"]},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["UNSUPPORTED_PROTOCOL"])
        self.assertEqual(issues[0].path, "spec.rules[0].protocols[0]")

    def test_duplicate_protocols(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidr": "0.0.0.0/0"}, "protocols": ["tcp", "tcp"]},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["TYPE"])

    def test_protocols_not_list(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidr": "0.0.0.0/0"}, "protocols": "tcp"},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["TYPE"])

    def test_protocols_empty(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidr": "0.0.0.0/0"}, "protocols": []},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["TYPE"])


class TestParserPorts(unittest.TestCase):
    def test_port_out_of_range(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidr": "0.0.0.0/0"}, "ports": [70000]},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["INVALID_PORT"])
        self.assertEqual(issues[0].path, "spec.rules[0].ports[0]")

    def test_port_not_int(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidr": "0.0.0.0/0"}, "ports": ["443"]},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["TYPE"])
        self.assertEqual(issues[0].path, "spec.rules[0].ports[0]")

    def test_port_bool_rejected(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidr": "0.0.0.0/0"}, "ports": [True]},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["TYPE"])

    def test_ports_not_list(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidr": "0.0.0.0/0"}, "ports": 443},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["TYPE"])
        self.assertEqual(issues[0].path, "spec.rules[0].ports")

    def test_ports_empty(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidr": "0.0.0.0/0"}, "ports": []},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["TYPE"])


class TestParserDestination(unittest.TestCase):
    def test_both_cidr_and_cidr_except(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidr": "0.0.0.0/0", "cidrExcept": "10.0.0.0/8"}},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["TYPE"])

    def test_neither_cidr_nor_cidr_except(self):
        policy = make_policy([
            {"effect": "deny", "destination": {}},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["TYPE"])

    def test_bad_cidr(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidr": "999.999.0.0/16"}},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["INVALID_CIDR"])
        self.assertEqual(issues[0].path, "spec.rules[0].destination.cidr")

    def test_bad_cidr_except(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidrExcept": "not-a-cidr"}},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["INVALID_CIDR"])
        self.assertEqual(issues[0].path, "spec.rules[0].destination.cidrExcept")


class TestParserRuleFields(unittest.TestCase):
    def test_bad_effect(self):
        policy = make_policy([
            {"effect": "drop", "destination": {"cidr": "0.0.0.0/0"}},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["UNSUPPORTED_EFFECT"])

    def test_bad_priority(self):
        policy = make_policy([
            {"effect": "deny", "priority": 0, "destination": {"cidr": "0.0.0.0/0"}},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["TYPE"])

    def test_priority_bool_rejected(self):
        policy = make_policy([
            {"effect": "deny", "priority": True, "destination": {"cidr": "0.0.0.0/0"}},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["TYPE"])

    def test_unknown_rule_field(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidr": "0.0.0.0/0"}, "weird": 1},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["UNKNOWN_FIELD"])

    def test_missing_effect(self):
        policy = make_policy([
            {"destination": {"cidr": "0.0.0.0/0"}},
        ])
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["MISSING_FIELD"])
        self.assertEqual(issues[0].path, "spec.rules[0]")


class TestParserTopLevel(unittest.TestCase):
    def test_missing_subject(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidr": "0.0.0.0/0"}},
        ])
        del policy["spec"]["subject"]
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["MISSING_SUBJECT"])
        self.assertEqual(issues[0].path, "spec.subject")

    def test_bad_subject_type(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidr": "0.0.0.0/0"}},
        ])
        policy["spec"]["subject"]["type"] = "pid"
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["UNSUPPORTED_SUBJECT"])

    def test_bad_direction(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidr": "0.0.0.0/0"}},
        ])
        policy["spec"]["direction"] = "both"
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["TYPE"])

    def test_bad_mode(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidr": "0.0.0.0/0"}},
        ])
        policy["spec"]["mode"] = "simulate"
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["TYPE"])

    def test_bad_default_action(self):
        policy = make_policy([
            {"effect": "deny", "destination": {"cidr": "0.0.0.0/0"}},
        ])
        policy["spec"]["defaultAction"] = "reject"
        issues = parser.validate(policy)
        self.assertEqual(issue_codes(issues), ["TYPE"])


class TestInvalidExamples(unittest.TestCase):
    def test_11_unknown_field(self):
        policy = load_example("11-invalid-unknown-field.json")
        with self.assertRaises(api.PolicyRejected) as ctx:
            api.load_and_validate(os.path.join(POLICY_DIR, "11-invalid-unknown-field.json"))
        self.assertEqual(issue_codes(ctx.exception.issues), ["UNKNOWN_FIELD"])
        self.assertEqual(ctx.exception.issues[0].path, "spec.extra")

    def test_12_invalid_cidr(self):
        with self.assertRaises(api.PolicyRejected) as ctx:
            api.load_and_validate(os.path.join(POLICY_DIR, "12-invalid-bad-cidr.json"))
        self.assertEqual(issue_codes(ctx.exception.issues), ["INVALID_CIDR"])
        self.assertEqual(ctx.exception.issues[0].path, "spec.rules[0].destination.cidr")

    def test_13_invalid_port(self):
        with self.assertRaises(api.PolicyRejected) as ctx:
            api.load_and_validate(os.path.join(POLICY_DIR, "13-invalid-bad-port.json"))
        self.assertEqual(issue_codes(ctx.exception.issues), ["INVALID_PORT"])
        self.assertEqual(ctx.exception.issues[0].path, "spec.rules[0].ports[0]")

    def test_14_missing_subject(self):
        with self.assertRaises(api.PolicyRejected) as ctx:
            api.load_and_validate(os.path.join(POLICY_DIR, "14-invalid-missing-subject.json"))
        self.assertEqual(issue_codes(ctx.exception.issues), ["MISSING_SUBJECT"])
        self.assertEqual(ctx.exception.issues[0].path, "spec.subject")

    def test_15_unsupported_effect(self):
        with self.assertRaises(api.PolicyRejected) as ctx:
            api.load_and_validate(os.path.join(POLICY_DIR, "15-invalid-bad-effect.json"))
        self.assertEqual(issue_codes(ctx.exception.issues), ["UNSUPPORTED_EFFECT"])

    def test_policy_rejected_carries_issues(self):
        policy = load_example("13-invalid-bad-port.json")
        issues = api.validate_policy(policy)
        self.assertEqual(issue_codes(issues), ["INVALID_PORT"])


class TestConflictExamples(unittest.TestCase):
    def _load(self, name):
        policy = load_example(name)
        issues = parser.validate(policy)
        self.assertEqual(issues, [])
        return policy

    def test_16_allow_deny_no_priority(self):
        policy = self._load("16-conflict-allow-deny-nopriority.json")
        issues = conflicts.check_conflicts(policy["spec"]["rules"], [])
        self.assertEqual(issue_codes(issues), ["AMBIGUOUS_CONFLICT"])
        self.assertEqual(issues[0].path, "spec.rules")

    def test_17_cidr_except_no_priority(self):
        policy = self._load("17-conflict-cidrexcept-nopriority.json")
        issues = conflicts.check_conflicts(policy["spec"]["rules"], [])
        self.assertEqual(issue_codes(issues), ["AMBIGUOUS_CONFLICT"])
        self.assertEqual(issues[0].path, "spec.rules")

    def test_18_three_rules_mixed(self):
        policy = self._load("18-conflict-three-rules-mixed.json")
        issues = conflicts.check_conflicts(policy["spec"]["rules"], [])
        self.assertEqual(issue_codes(issues), ["AMBIGUOUS_CONFLICT"])
        self.assertEqual(issues[0].path, "spec.rules")

    def test_19_one_missing_priority(self):
        policy = self._load("19-conflict-one-missing-priority.json")
        issues = conflicts.check_conflicts(policy["spec"]["rules"], [])
        self.assertEqual(issue_codes(issues), ["AMBIGUOUS_CONFLICT"])
        self.assertEqual(issues[0].path, "spec.rules")

    def test_20_equal_priority_tie(self):
        policy = self._load("20-conflict-equal-priority.json")
        issues = conflicts.check_conflicts(policy["spec"]["rules"], [])
        self.assertEqual(issue_codes(issues), ["AMBIGUOUS_CONFLICT"])
        self.assertEqual(issues[0].path, "spec.rules")

    def test_api_validate_policy_flags_conflict(self):
        policy = self._load("20-conflict-equal-priority.json")
        issues = api.validate_policy(policy)
        self.assertEqual(issue_codes(issues), ["AMBIGUOUS_CONFLICT"])

    def test_api_decide_rejects_conflict(self):
        policy = self._load("16-conflict-allow-deny-nopriority.json")
        request = {"protocol": "tcp", "port": 443, "ip": "8.8.8.8"}
        with self.assertRaises(api.PolicyRejected):
            api.decide(policy, request)

    def test_no_conflict_on_distinct_rules(self):
        rules = [
            {"effect": "allow", "destination": {"cidr": "8.8.8.0/24"}},
            {"effect": "deny", "destination": {"cidr": "1.1.1.0/24"}},
        ]
        issues = conflicts.check_conflicts(rules, [])
        self.assertEqual(issues, [])

    def test_no_conflict_same_effect(self):
        rules = [
            {"effect": "deny", "destination": {"cidr": "0.0.0.0/0"}},
            {"effect": "deny", "destination": {"cidr": "10.0.0.0/8"}},
        ]
        issues = conflicts.check_conflicts(rules, [])
        self.assertEqual(issues, [])

    def test_priority_wins(self):
        rules = [
            {"effect": "allow", "priority": 1, "destination": {"cidr": "0.0.0.0/0"}},
            {"effect": "deny", "priority": 2, "destination": {"cidr": "0.0.0.0/0"}},
        ]
        issues = conflicts.check_conflicts(rules, [])
        self.assertEqual(issues, [])


if __name__ == "__main__":
    unittest.main()
