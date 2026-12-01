from __future__ import annotations


def explain_policy(policy: dict) -> list[str]:
    spec = policy["spec"]
    subject = spec["subject"]
    lines = [
        f"Workload {subject['type']}/{subject['name']} · traffic direction: {spec['direction']}.",
        f"Default action: {spec['defaultAction']}.",
        f"Simulation mode: {spec['mode']}.",
    ]
    for index, rule in enumerate(spec["rules"]):
        destination = rule.get("destination", {})
        destination_text = "any destination"
        if "cidr" in destination:
            destination_text = f"CIDR {destination['cidr']}"
        elif "cidrExcept" in destination:
            excluded = destination["cidrExcept"]
            networks = excluded if isinstance(excluded, list) else [excluded]
            destination_text = "any destination except " + ", ".join(networks)
        protocols = ", ".join(rule["protocols"]) if "protocols" in rule else "any protocol"
        ports = ", ".join(str(port) for port in rule["ports"]) if "ports" in rule else "any port"
        priority = f", priority {rule['priority']}" if "priority" in rule else ""
        lines.append(
            f"Rule #{index} · {rule['effect']} {destination_text} over {protocols}, ports {ports}{priority}."
        )
    return lines


def explain_decision(decision: dict, evidence: list[dict], *, mode: str | None = None) -> str:
    if decision["decision"] == "unresolved":
        return "NOT EVALUATED · " + decision["reason"]["error"]

    reason = decision["reason"]
    if "rule_index" in reason:
        index = reason["rule_index"]
        label = f"rule #{index}"
        path = f"spec.rules[{index}].effect"
    else:
        label = "default action"
        path = "spec.defaultAction"
    if decision["decision"] == "allow":
        outcome = "ALLOWED"
    elif (mode or decision.get("mode")) == "audit":
        outcome = "WOULD DENY (logged only in audit mode)"
    else:
        outcome = "WOULD BLOCK (enforce simulation)"
    quotes = list(dict.fromkeys(item["quote"] for item in evidence if item["path"] == path))
    suffix = " ← " + " · ".join(f"«{quote}»" for quote in quotes) if quotes else ""
    return f"{outcome} · {label}{suffix}"


def destination_evidence(decision: dict, evidence: list[dict]) -> list[str]:
    index = decision["reason"].get("rule_index")
    if index is None:
        return []
    scope = f"spec.rules[{index}].destination."
    return list(dict.fromkeys(item["quote"] for item in evidence if item["path"].startswith(scope)))
