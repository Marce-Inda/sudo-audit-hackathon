from __future__ import annotations

import json
from pathlib import Path

from .decisions import decide
from .impact import simulate_impact
from .net import parse_ip
from .versioning import policy_version


def load_requirements(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as handle:
        requirements = json.load(handle)
    if not isinstance(requirements, list) or not requirements:
        raise ValueError("The requirements file must contain a non-empty JSON array.")

    fields = {"id", "description", "subject", "direction", "destination", "port", "protocol", "expected"}
    identifiers = set()
    normalized = []
    for number, item in enumerate(requirements, start=1):
        label = f"Requirement {number}"
        if not isinstance(item, dict) or item.keys() != fields:
            raise ValueError(f"{label} needs exactly these fields: {', '.join(sorted(fields))}.")
        if any(not isinstance(item[key], str) or not item[key].strip() for key in fields - {"port"}):
            raise ValueError(f"{label} has a missing or invalid text field.")
        value = {key: val.strip() if isinstance(val, str) else val for key, val in item.items()}
        if value["id"] in identifiers:
            raise ValueError(f"Duplicate requirement ID: {value['id']}.")
        if value["direction"] not in ("egress", "ingress") or value["protocol"] not in ("tcp", "udp"):
            raise ValueError(f"{label} requires egress or ingress and tcp or udp.")
        if value["expected"] not in ("allow", "deny"):
            raise ValueError(f"{label} expects allow or deny.")
        if type(value["port"]) is not int or not 1 <= value["port"] <= 65535:
            raise ValueError(f"{label} requires a port from 1 to 65535.")
        try:
            value["destination"] = str(parse_ip(value["destination"]))
        except ValueError as exc:
            raise ValueError(f"{label} requires a valid IP destination.") from exc
        identifiers.add(value["id"])
        normalized.append(value)
    return normalized


def compare_policies(
    baseline: dict, proposed: dict, traffic: list[dict], requirements: list[dict],
) -> tuple[dict, dict]:
    before = simulate_impact(baseline, traffic)
    after = simulate_impact(proposed, traffic)
    old_spec = baseline["spec"]
    new_spec = proposed["spec"]
    if (old_spec["subject"], old_spec["direction"]) != (new_spec["subject"], new_spec["direction"]):
        raise ValueError("Baseline and proposed policy must cover the same workload and direction.")

    counts = {"newly_denied": 0, "newly_allowed": 0, "mode_changed": 0, "unchanged": 0, "unresolved": 0}
    changes = []
    for previous, current in zip(before["connections"], after["connections"]):
        old_action, new_action = previous["decision"], current["decision"]
        if "unresolved" in (old_action, new_action):
            change = "unresolved"
        elif old_action != new_action:
            change = "newly_allowed" if new_action == "allow" else "newly_denied"
        else:
            change = "mode_changed" if previous["impact"] != current["impact"] else "unchanged"
        counts[change] += 1
        if change != "unchanged":
            changes.append({"change": change, "before": previous, "after": current})

    results = []
    for item in requirements:
        if (item["subject"], item["direction"]) != (new_spec["subject"]["name"], new_spec["direction"]):
            raise ValueError(f"Requirement {item['id']} is outside the proposed workload and direction.")
        connection = {"ip": item["destination"], "port": item["port"], "protocol": item["protocol"]}
        previous = decide(baseline, connection)
        current = decide(proposed, connection)
        # Requirements assert the policy action independently of audit or enforce mode.
        expected = item["expected"]
        if current["decision"] == expected:
            status = "passed" if previous["decision"] == expected else "now_satisfied"
        else:
            status = "regression" if previous["decision"] == expected else "existing_violation"
        results.append({
            "requirement": item,
            "status": status,
            "before": {field: previous[field] for field in ("decision", "reason", "trace")},
            "after": {field: current[field] for field in ("decision", "reason", "trace")},
        })

    return after, {
        "baseline": baseline,
        "baseline_version": policy_version(baseline),
        "baseline_mode": old_spec["mode"],
        "proposed_mode": new_spec["mode"],
        "counts": counts,
        "changes": changes,
        "requirements": results,
        "failed_requirements": [
            item["requirement"]["id"] for item in results
            if item["status"] in ("regression", "existing_violation")
        ],
    }
