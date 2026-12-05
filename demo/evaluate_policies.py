from __future__ import annotations

import argparse
import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from policyir.api import decide
from policyir.cli import parse_check
from policyir.interpreter import GeminiInterpreter
from policyir.recorder import text_key


CASES = Path(__file__).resolve().parents[1] / "examples" / "evaluation-policies.json"


@dataclass
class Evaluation:
    status: str
    notes: list[str] = field(default_factory=list)
    checks: list[dict] = field(default_factory=list)


def evaluate_case(case: dict, interpreter: GeminiInterpreter) -> Evaluation:
    try:
        result, issues = interpreter.interpret(case["text"])
    except (RuntimeError, ValueError, OSError) as exc:
        return Evaluation("not evaluated", [str(exc)])

    if issues:
        if all(issue.code == "NEEDS_CLARIFICATION" for issue in issues):
            expected_term = case.get("clarification")
            terms = {item["term"].casefold() for item in result["clarifications"]}
            if expected_term in terms:
                return Evaluation("expected clarification")
            return Evaluation("unexpected clarification", [issue.message for issue in issues])
        return Evaluation("rejected", [f"{issue.code} · {issue.path}" for issue in issues])

    if "clarification" in case:
        return Evaluation("missing clarification", [f"Expected a clarification for «{case['clarification']}»"])

    policy = result["policy"]
    spec = policy["spec"]
    errors = []
    checks = []
    for field, expected in {
        "subject": {"type": "cgroup", "name": case["subject"]},
        "direction": case.get("direction", "egress"),
        "mode": case.get("mode", "audit"),
    }.items():
        if spec[field] != expected:
            errors.append(f"{field}: expected {expected}, got {spec[field]}")

    for endpoint, expected in case["checks"].items():
        actual = decide(policy, parse_check(endpoint))["decision"]
        checks.append({"endpoint": endpoint, "expected": expected, "actual": actual})
        if actual != expected:
            note = " (unexpected allow)" if actual == "allow" else ""
            errors.append(f"{endpoint}: expected {expected}, got {actual}{note}")
    return Evaluation("incorrect decision" if errors else "correct decision", errors, checks)


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate Sudo Audit on sample policies")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--record", type=Path, metavar="DIRECTORY", help="Query Gemini and record responses")
    source.add_argument("--replay", type=Path, metavar="DIRECTORY", help="Evaluate recorded responses")
    parser.add_argument("--cases", type=Path, default=CASES, help="JSON file containing the evaluation cases")
    parser.add_argument("--model", help="Override the Gemini model used to record responses")
    parser.add_argument("--resume", action="store_true", help="Reuse existing recordings and record only missing responses")
    parser.add_argument("--results", type=Path, help="Write case results and metrics to a new JSON file")
    args = parser.parse_args()
    if args.resume and not args.record:
        parser.error("--resume requires --record.")
    if args.results and args.results.exists():
        parser.error(f"Results file already exists: {args.results}")
    interpreter = GeminiInterpreter(model=args.model, record_directory=args.record, replay_directory=args.replay)
    saved = GeminiInterpreter(replay_directory=args.record) if args.resume else None
    cases = json.loads(args.cases.read_text(encoding="utf-8"))
    if not cases or len({case["id"] for case in cases}) != len(cases):
        parser.error("Provide at least one case and use a unique ID for each case.")
    counts = Counter()
    outcomes = []
    print("Source: recorded responses and live Gemini" if saved else
          "Source: live Gemini" if args.record else "Source: recorded responses")
    recording_unavailable = False
    for case in cases:
        reuse = saved and (args.record / f"{text_key(case['text'])[:16]}.json").is_file()
        current = saved if reuse else interpreter
        if recording_unavailable and not reuse:
            counts["not attempted"] += 1
            outcomes.append({"id": case["id"], "status": "not attempted", "checks": []})
            continue
        evaluation = evaluate_case(case, current)
        counts[evaluation.status] += 1
        metadata = current.metadata.copy()
        source_hint = f" · {metadata['source']} · {metadata['model']}" if "source" in metadata else ""
        print(f"{case['id']}: {evaluation.status}{source_hint}")
        for note in evaluation.notes:
            print(f"  {note}")
        outcomes.append({
            "id": case["id"], "status": evaluation.status, "notes": evaluation.notes,
            "checks": evaluation.checks, "metadata": metadata,
        })
        if args.record and not reuse and evaluation.status == "not evaluated":
            recording_unavailable = True

    print(f"\nTotal: {len(cases)} policies")
    for status, count in counts.items():
        print(f"  {status}: {count}")
    checks = [check for outcome in outcomes for check in outcome["checks"]]
    planned_checks = sum(len(case.get("checks", {})) for case in cases)
    metrics = {
        "policies": len(cases),
        "expected_clarifications": sum("clarification" in case for case in cases),
        "checks_planned": planned_checks,
        "checks_evaluated": len(checks),
        "expected_denials_evaluated": sum(check["expected"] == "deny" for check in checks),
        "expected_allows_evaluated": sum(check["expected"] == "allow" for check in checks),
        "unexpected_allows": sum(check["expected"] == "deny" and check["actual"] == "allow" for check in checks),
        "unexpected_denials": sum(check["expected"] == "allow" and check["actual"] == "deny" for check in checks),
    }
    print(f"  connection checks evaluated: {len(checks)}/{planned_checks}")
    print(f"  unexpected allows: {metrics['unexpected_allows']}/{metrics['expected_denials_evaluated']} evaluated denials")
    print(f"  unexpected denials: {metrics['unexpected_denials']}/{metrics['expected_allows_evaluated']} evaluated allows")
    if args.results:
        with args.results.open("x", encoding="utf-8") as handle:
            json.dump({"metrics": metrics, "outcomes": counts, "cases": outcomes}, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
    correct = counts["correct decision"] + counts["expected clarification"]
    return 0 if correct == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
