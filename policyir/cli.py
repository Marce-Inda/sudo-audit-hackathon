from __future__ import annotations

import argparse
from getpass import getuser
from pathlib import Path
from uuid import uuid4

from .api import PolicyRejected, decide, load_and_validate
from .audit import append_event
from .explain import destination_evidence, explain_decision, explain_policy
from .impact import load_traffic, simulate_impact
from .interpreter import GeminiInterpreter
from .recorder import text_key
from .report import render_markdown, write_markdown
from .review import compare_policies, load_requirements
from .versioning import policy_version


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Sudo Audit: validate and simulate a network policy",
    )
    parser.add_argument("text", nargs="*", help="Policy text")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--replay", action="store_true", help="Replay recorded responses offline")
    source.add_argument("--record", action="store_true", help="Save Gemini responses")
    parser.add_argument("--recordings", type=Path, default=Path("examples/recordings"))
    parser.add_argument("--check", action="append", default=[], help="Connection check: IP:PORT/PROTOCOL")
    parser.add_argument("--traffic", type=Path, default=Path("examples/traffic/payments-observed.csv"))
    parser.add_argument("--baseline", type=Path, help="Compare with the current PolicyIR JSON")
    parser.add_argument("--requirements", type=Path, help="Check required allow or deny decisions (uses --baseline)")
    parser.add_argument("--report", type=Path, metavar="PATH", help="Write a new Markdown review report (uses --baseline)")
    parser.add_argument("--yes", action="store_true", help="Approve automatically for a demo")
    parser.add_argument("--approver", help="Reviewer name (defaults to the local user)")
    parser.add_argument("--audit-log", type=Path, default=Path("audit.jsonl"))
    return parser


def parse_check(value: str) -> dict:
    destination, protocol = value.rsplit("/", 1)
    ip, port = destination.rsplit(":", 1)
    if ip.startswith("[") and ip.endswith("]"):
        ip = ip[1:-1]
    return {"ip": ip, "port": int(port), "protocol": protocol.lower()}


def _interpret(interpreter: GeminiInterpreter, text: str, audit) -> tuple[dict | None, int]:
    answers = {}
    for round_index in range(6):
        try:
            result, issues = interpreter.interpret(text, answers)
        except (RuntimeError, ValueError, OSError) as exc:
            print(f"\n[2] Interpretation unavailable · {exc}")
            audit("interpretation_unavailable", error=str(exc), answers=answers)
            return None, 1

        metadata = interpreter.metadata
        timing = f" · {metadata['latency_ms']} ms" if "latency_ms" in metadata else ""
        source = "recorded response" if interpreter.replay_directory is not None else "live response"
        print(f"\n[2] Interpretation · {metadata['model']} · {source}{timing} · {result['status']}")
        for item in result["evidence"]:
            print(f"    {item['path']} · «{item['quote']}»")
        print("\n[3] Validation")
        codes = {issue.code for issue in issues}
        for issue in issues:
            print(f"    {issue.code} · {issue.path} · {issue.message}")
        audit(
            "interpretation",
            answers=answers,
            input_hash=text_key(text, answers),
            status=result["status"],
            issues=[issue.to_dict() for issue in issues],
            evidence=result["evidence"],
            **metadata,
        )

        if not issues:
            print("    Schema, conflicts, evidence, and ambiguity checks passed")
            return result, 0
        if codes != {"NEEDS_CLARIFICATION"}:
            if "REVIEW_REQUIRED" in codes:
                print("    Review the policy wording and clarify its restrictions before retrying.")
            print("    REJECTED")
            return None, 3
        if round_index == 5 or not result["clarifications"]:
            audit("clarification_incomplete")
            return None, 3
        for item in result["clarifications"]:
            try:
                answer = input(f"    {item['question']} ").strip()
            except EOFError:
                answer = ""
            if not answer:
                audit("clarification_cancelled", term=item["term"])
                return None, 3
            answers[item["term"].casefold()] = answer
    return None, 3


def _print_comparison(comparison: dict, evidence: list[dict]) -> None:
    counts = comparison["counts"]
    before_mode = comparison["baseline_mode"]
    after_mode = comparison["proposed_mode"]
    print("\n[6a] Changes from baseline")
    print(f"    Simulation mode: {before_mode} → {after_mode}")
    print(
        f"    {counts['newly_denied']} newly denied · {counts['newly_allowed']} newly allowed"
        f" · {counts['mode_changed']} mode-only changes · {counts['unchanged']} unchanged"
        f" · {counts['unresolved']} not evaluated"
    )
    for change in comparison["changes"]:
        previous, current = change["before"], change["after"]
        name = f"{current['hostname']} ({current['destination']})" if "hostname" in current else current["destination"]
        outcome = explain_decision(current, evidence, mode=after_mode)
        print(
            f"    {name} · {current['port']}/{current['protocol']}"
            f" · {previous['impact']} → {current['impact']} · {outcome}"
        )
    if comparison["requirements"]:
        print("\n[6b] Required connectivity")
    for item in comparison["requirements"]:
        requirement = item["requirement"]
        print(f"    {item['status'].upper().replace('_', ' ')} · {requirement['id']} · {requirement['description']}")
        before, after = item["before"], item["after"]
        print(
            f"      {requirement['destination']} · {requirement['port']}/{requirement['protocol']}"
            f" · expected {requirement['expected']} · {before['decision']} → {after['decision']}"
        )
        print(f"      {explain_decision(after, evidence, mode=after_mode)}")
        quotes = destination_evidence(after, evidence)
        if quotes:
            print("      Destination evidence · " + " · ".join(f"«{quote}»" for quote in quotes))


def _preview(
    policy: dict, evidence: list[dict], args, baseline: dict | None, requirements: list[dict],
) -> tuple[list[dict], dict, dict | None]:
    checks = []
    print("\n[5] Simulation")
    for value in args.check:
        try:
            request = parse_check(value)
            decision = decide(policy, request)
        except ValueError as exc:
            raise ValueError(f"Invalid connection “{value}”. Use IP:PORT/PROTOCOL ({exc})") from exc
        print(f"    {value} → {explain_decision(decision, evidence)}")
        checks.append({**decision, "request": request})

    print("\n[6] Impact on sample traffic")
    traffic = load_traffic(args.traffic)
    comparison = None
    if baseline is None:
        impact = simulate_impact(policy, traffic)
    else:
        impact, comparison = compare_policies(baseline, policy, traffic, requirements)
    counts = impact["counts"]
    total = sum(counts.values())
    print(f"    {counts['allowed']} of {total} connections allowed")
    print(f"    {counts['blocked']} would be blocked · {counts['registered']} would be logged in audit mode")
    if counts["unresolved"]:
        print(f"    {counts['unresolved']} connections not evaluated")
    if not total:
        print("    The CSV has no connections for this workload and direction.")
    if comparison is not None:
        _print_comparison(comparison, evidence)
        return checks, impact, comparison
    for connection in sorted(impact["connections"], key=lambda item: "hostname" not in item):
        if connection["impact"] == "allowed":
            continue
        destination = connection["destination"]
        if connection.get("hostname"):
            destination = f"{connection['hostname']} ({destination})"
        explanation = explain_decision(connection, evidence, mode=policy["spec"]["mode"])
        print(f"    {destination} · {connection['port']}/{connection['protocol']} → {explanation}")
    return checks, impact, comparison


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.requirements and not args.baseline:
        print("--requirements requires --baseline.")
        return 2
    if args.report:
        if not args.baseline:
            print("--report requires --baseline.")
            return 2
        if args.report.exists() or args.report.is_symlink():
            print(f"Report already exists · {args.report}")
            return 2
        if args.report.resolve() == args.audit_log.resolve():
            print("--report and --audit-log require different paths.")
            return 2
    text = " ".join(args.text).strip()
    if not text:
        print("No policy text was provided.")
        return 2

    run_id = uuid4().hex

    def audit(event, **fields):
        return append_event(args.audit_log, {
            "event": event, "run_id": run_id, "source_text_hash": text_key(text), **fields,
        })

    try:
        return _run(args, text, audit)
    except (OSError, ValueError) as exc:
        print(f"Could not complete the review · {exc}")
        return 1


def _run(args, text: str, audit) -> int:
    print("\n[1] Original policy")
    print(text)
    audit("policy_submitted", source_text=text, replay=args.replay)
    try:
        baseline = load_and_validate(args.baseline) if args.baseline else None
        requirements = load_requirements(args.requirements) if args.requirements else []
    except (ValueError, OSError, PolicyRejected) as exc:
        print(f"    Invalid review input · {exc}")
        audit("simulation_failed", error=str(exc))
        return 2
    interpreter = GeminiInterpreter(
        replay_directory=args.recordings if args.replay else None,
        record_directory=args.recordings if args.record else None,
    )
    result, status = _interpret(interpreter, text, audit)
    if result is None:
        return status

    policy = result["policy"]
    print("\n[4] Proposed policy")
    for line in explain_policy(policy):
        print(f"    {line}")

    try:
        checks, impact, comparison = _preview(policy, result["evidence"], args, baseline, requirements)
    except (ValueError, OSError, PolicyRejected) as exc:
        print(f"    Simulation incomplete · {exc}")
        audit("simulation_failed", error=str(exc))
        return 2
    preview = audit(
        "policy_simulated",
        policy=policy,
        policy_version=policy_version(policy),
        response_hash=interpreter.metadata["response_hash"],
        model=interpreter.metadata["model"],
        checks=checks,
        impact=impact,
        **({"comparison": comparison} if comparison is not None else {}),
    )

    print("\n[7] Review decision")
    if comparison is not None and comparison["failed_requirements"]:
        print("    Approval blocked · required connectivity did not pass.")
        event = audit(
            "approval_blocked",
            failed_requirements=comparison["failed_requirements"],
            policy_version=preview["policy_version"],
            simulation_hash=preview["hash"],
        )
        status = 6
    else:
        approved = args.yes
        if not args.yes:
            try:
                approved = input("    Approve this policy? [y/N] ").strip().lower() in ("y", "yes", "s", "si", "sí")
            except EOFError:
                approved = False
        event = audit(
            "policy_approved" if approved else "approval_rejected",
            approver=args.approver or getuser(),
            approval_method="automatic" if args.yes else "interactive",
            policy_version=preview["policy_version"],
            simulation_hash=preview["hash"],
        )
        print("    Approved" if approved else "    Rejected")
        status = 0 if approved else 5
    _print_audit(args.audit_log, event)
    if args.report:
        try:
            write_markdown(args.report, render_markdown(preview, event, result["evidence"]))
        except OSError as exc:
            print(f"Could not write the Markdown report. The review decision is in the audit log. · {exc}")
            return 1
        print(f"    Markdown report · {args.report}")
    return status


def _print_audit(path: Path, event: dict) -> None:
    print("\n[8] Audit log")
    print(f"    File · {path}")
    print(f"    Final hash · {event['hash']}")


if __name__ == "__main__":
    raise SystemExit(main())
