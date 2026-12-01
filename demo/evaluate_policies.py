from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from policyir.api import decide
from policyir.cli import parse_check
from policyir.interpreter import GeminiInterpreter


CASES = Path(__file__).resolve().parents[1] / "examples" / "evaluation-policies.json"


def evaluate_case(case: dict, interpreter: GeminiInterpreter) -> tuple[str, list[str]]:
    try:
        result, issues = interpreter.interpret(case["text"])
    except (RuntimeError, ValueError, OSError) as exc:
        return "not evaluated", [str(exc)]

    if issues:
        if all(issue.code == "NEEDS_CLARIFICATION" for issue in issues):
            expected_term = case.get("clarification")
            terms = {item["term"].casefold() for item in result["clarifications"]}
            if expected_term in terms:
                return "expected clarification", []
            return "unexpected clarification", [issue.message for issue in issues]
        return "rejected", [f"{issue.code} · {issue.path}" for issue in issues]

    if "clarification" in case:
        return "missing clarification", [f"Expected a clarification for «{case['clarification']}»"]

    policy = result["policy"]
    spec = policy["spec"]
    errors = []
    for field, expected in {
        "subject": {"type": "cgroup", "name": case["subject"]},
        "direction": case.get("direction", "egress"),
        "mode": case.get("mode", "audit"),
    }.items():
        if spec[field] != expected:
            errors.append(f"{field}: expected {expected}, got {spec[field]}")

    for endpoint, expected in case["checks"].items():
        actual = decide(policy, parse_check(endpoint))["decision"]
        if actual != expected:
            note = " (unexpected allow)" if actual == "allow" else ""
            errors.append(f"{endpoint}: expected {expected}, got {actual}{note}")
    return ("incorrect decision", errors) if errors else ("correct decision", [])


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate Sudo Audit on sample policies")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--record", type=Path, metavar="DIRECTORY", help="Query Gemini and record responses")
    source.add_argument("--replay", type=Path, metavar="DIRECTORY", help="Evaluate recorded responses")
    args = parser.parse_args()
    interpreter = GeminiInterpreter(record_directory=args.record, replay_directory=args.replay)
    cases = json.loads(CASES.read_text(encoding="utf-8"))
    counts = Counter()
    print("Source: live Gemini" if args.record else "Source: recorded responses")
    for case in cases:
        status, notes = evaluate_case(case, interpreter)
        counts[status] += 1
        metadata = interpreter.metadata
        source_hint = f" · {metadata['source']} · {metadata['model']}" if "source" in metadata else ""
        print(f"{case['id']}: {status}{source_hint}")
        for note in notes:
            print(f"  {note}")
        if args.record and status == "not evaluated":
            # Leave the remaining cases distinguishable from attempted interpretations.
            pending = len(cases) - sum(counts.values())
            if pending:
                counts["not attempted"] = pending
            break

    print(f"\nTotal: {len(cases)} policies")
    for status, count in counts.items():
        print(f"  {status}: {count}")
    correct = counts["correct decision"] + counts["expected clarification"]
    return 0 if correct == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
