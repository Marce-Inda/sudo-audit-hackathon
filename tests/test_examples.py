import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from policyir import api, conflicts, parser


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICY_DIR = os.path.join(ROOT, "examples", "policies")

VALID_IDS = ["%02d" % n for n in range(1, 11)]
INVALID_IDS = ["%02d" % n for n in range(11, 16)]
CONFLICT_IDS = ["%02d" % n for n in range(16, 21)]


def load_example(name):
    prefix = name + "-"
    candidates = [fn for fn in os.listdir(POLICY_DIR) if fn.startswith(prefix) and fn.endswith(".json")]
    if len(candidates) != 1:
        raise FileNotFoundError(prefix)
    path = os.path.join(POLICY_DIR, candidates[0])
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def example_path(name):
    prefix = name + "-"
    candidates = [fn for fn in os.listdir(POLICY_DIR) if fn.startswith(prefix) and fn.endswith(".json")]
    if len(candidates) != 1:
        raise FileNotFoundError(prefix)
    return os.path.join(POLICY_DIR, candidates[0])


def issue_codes(issues):
    return sorted(issue.code for issue in issues)


GENERIC_REQUEST = {"protocol": "tcp", "port": 443, "ip": "8.8.8.8"}


class ValidExampleTests(unittest.TestCase):
    def test_valid_examples_load_and_validate(self):
        for name in VALID_IDS:
            with self.subTest(example=name):
                policy = load_example(name)
                self.assertEqual(api.load_and_validate(example_path(name)), policy)
                self.assertEqual(api.validate_policy(policy), [])

    def test_valid_examples_decide_consistently(self):
        for name in VALID_IDS:
            with self.subTest(example=name):
                policy = load_example(name)
                result = api.decide(policy, GENERIC_REQUEST)
                self.assertIn(result["decision"], ("allow", "deny"))
                self.assertEqual(api.decide(policy, GENERIC_REQUEST), result)


class InvalidExampleTests(unittest.TestCase):
    def test_invalid_examples_rejected(self):
        for name in INVALID_IDS:
            with self.subTest(example=name):
                policy = load_example(name)
                with self.assertRaises(api.PolicyRejected) as ctx:
                    api.load_and_validate(example_path(name))
                self.assertIn("UNKNOWN_FIELD", issue_codes(ctx.exception.issues)) if name == "11" else None
                self.assertEqual(ctx.exception.issues, api.validate_policy(policy))


class ConflictExampleTests(unittest.TestCase):
    def test_conflict_examples_parser_clean(self):
        for name in CONFLICT_IDS:
            with self.subTest(example=name):
                policy = load_example(name)
                self.assertEqual(parser.validate(policy), [])

    def test_conflict_examples_report_ambiguous_conflict(self):
        for name in CONFLICT_IDS:
            with self.subTest(example=name):
                policy = load_example(name)
                issues = api.validate_policy(policy)
                self.assertEqual(issue_codes(issues), ["AMBIGUOUS_CONFLICT"])
                self.assertEqual(issues[0].path, "spec.rules")

    def test_conflict_examples_decide_raises(self):
        for name in CONFLICT_IDS:
            with self.subTest(example=name):
                policy = load_example(name)
                with self.assertRaises(api.PolicyRejected):
                    api.decide(policy, GENERIC_REQUEST)


if __name__ == "__main__":
    unittest.main()
