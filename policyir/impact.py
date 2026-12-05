from __future__ import annotations

import csv
from pathlib import Path

from .api import PolicyRejected, validate_policy
from .decisions import decide


def load_traffic(path: str | Path) -> list[dict]:
    traffic = []
    with Path(path).open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        required = {"subject", "destination", "port", "protocol"}
        if not required.issubset(reader.fieldnames or ()):
            raise ValueError("The CSV requires the subject, destination, port, and protocol columns")
        for row in reader:
            try:
                connection = {
                    "subject": row["subject"].strip(),
                    "ip": row["destination"].strip(),
                    "port": int(row["port"]),
                    "protocol": row["protocol"].strip().lower(),
                }
            except (AttributeError, ValueError, TypeError) as exc:
                raise ValueError(f"Invalid CSV row {reader.line_num}") from exc
            if row.get("direction"):
                connection["direction"] = row["direction"].strip().lower()
                if connection["direction"] not in ("egress", "ingress"):
                    raise ValueError(f"Invalid traffic direction in CSV row {reader.line_num}")
            if row.get("hostname"):
                connection["hostname"] = row["hostname"].strip()
            traffic.append(connection)
    return traffic


def simulate_impact(policy: dict, traffic: list[dict]) -> dict:
    issues = validate_policy(policy)
    if issues:
        raise PolicyRejected(issues)
    results = []
    counts = {"allowed": 0, "blocked": 0, "registered": 0, "unresolved": 0}
    spec = policy["spec"]
    for connection in traffic:
        if (connection["subject"] != spec["subject"]["name"]
                or connection.get("direction", "egress") != spec["direction"]):
            continue
        result = {
            "subject": connection["subject"],
            "destination": connection["ip"],
            "port": connection["port"],
            "protocol": connection["protocol"],
        }
        if connection.get("hostname"):
            result["hostname"] = connection["hostname"]
        try:
            decision = decide(policy, connection)
        except ValueError as exc:
            result.update(decision="unresolved", impact="unresolved", reason={"error": str(exc)})
        else:
            outcome = decision["decision"]
            if outcome == "allow":
                category = "allowed"
            elif spec["mode"] == "audit":
                category = "registered"
            else:
                category = "blocked"
            result.update(decision=outcome, impact=category, reason=decision["reason"], trace=decision["trace"])
        counts[result["impact"]] += 1
        results.append(result)
    return {"counts": counts, "connections": results}
