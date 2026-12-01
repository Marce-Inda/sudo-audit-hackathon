import json

from . import decisions
from .conflicts import check_conflicts
from .parser import validate


class PolicyRejected(Exception):
    def __init__(self, issues):
        self.issues = issues
        super().__init__(f"policy rejected with {len(issues)} issue(s)")


def validate_policy(policy):
    issues = validate(policy)
    if not issues:
        check_conflicts(policy["spec"]["rules"], issues)
    return issues


def decide(policy, request):
    issues = validate_policy(policy)
    if issues:
        raise PolicyRejected(issues)
    return decisions.decide(policy, request)


def load_policy_file(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def load_and_validate(path):
    policy = load_policy_file(path)
    issues = validate_policy(policy)
    if issues:
        raise PolicyRejected(issues)
    return policy
