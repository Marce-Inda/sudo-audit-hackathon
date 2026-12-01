import hashlib
import json


def canonical_bytes(policy):
    return json.dumps(policy, sort_keys=True, separators=(",", ":")).encode("utf-8")


def policy_version(policy):
    digest = hashlib.sha256(canonical_bytes(policy)).hexdigest()
    return "v1:" + digest[:12]
