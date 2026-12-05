"""Compare Sudo Audit predictions with real connections in an isolated Docker lab."""
from __future__ import annotations

import argparse
import csv
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from demo.replay_change import CORRECTED, ROOT
from demo.replay_payments import PRECISE
from policyir.api import load_and_validate
from policyir.impact import load_traffic
from policyir.interpreter import GeminiInterpreter
from policyir.review import compare_policies, load_requirements
from policyir.versioning import policy_version

from .agent import load_scenario
from .probe import DEFAULT_STEPS, ENDPOINTS, PORT, validate_steps

LAB = Path(__file__).resolve().parent
DESTINATIONS = ("internal-service", "payment-provider", "unrelated-service")
EXPECTED = {
    "baseline": {"internal": "allow", "provider": "allow", "unrelated": "allow"},
    "restricted": {"internal": "allow", "provider": "deny", "unrelated": "deny"},
    "corrected": {"internal": "allow", "provider": "allow", "unrelated": "deny"},
}
TRAFFIC_FIELDS = ("subject", "destination", "port", "protocol", "direction", "hostname")


def write_json(path: Path, value) -> None:
    with path.open("x", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, ensure_ascii=False)
        handle.write("\n")


def compose(command: list[str], *args: str, capture: bool = False) -> str:
    result = subprocess.run([*command, *args], check=True, capture_output=capture, text=True)
    return result.stdout if capture else ""


def collect(command: list[str], run_id: str, phase: str, steps: tuple[str, ...] = DEFAULT_STEPS) -> list[dict]:
    output = compose(command, "run", "--rm", "--no-deps", "-T", phase, run_id, phase, *steps, capture=True)
    rows = json.loads(output)
    if not isinstance(rows, list) or len(rows) != len(steps):
        raise ValueError(f"Invalid observations from the {phase} runner.")
    for index, (service, row) in enumerate(zip(steps, rows), start=1):
        if not isinstance(row, dict) or (row.get("run_id"), row.get("phase"), row.get("step"), row.get("service")) != (
            run_id, phase, index, service,
        ):
            raise ValueError(f"Unexpected observation in the {phase} runner.")
        if (row["destination"], row["port"], row["protocol"]) != (ENDPOINTS.get(service), PORT, "tcp"):
            raise ValueError(f"Observation does not match the lab destination for {service}.")
    return rows


def observed_action(row: dict) -> str:
    if row["outcome"] == "reached" and (row["peer"], row["peer_port"]) == (row["destination"], row["port"]):
        return "allow"
    if row["outcome"] == "unreachable" and row.get("signal") in {"ENETUNREACH", "EHOSTUNREACH"}:
        return "deny"
    return "error"


def write_traffic(path: Path, rows: list[dict]) -> None:
    with path.open("x", encoding="utf-8", newline="") as handle:
        output = csv.DictWriter(handle, fieldnames=TRAFFIC_FIELDS)
        output.writeheader()
        for row in rows:
            if observed_action(row) != "allow":
                raise ValueError(f"Baseline did not reach {row['service']}. Check the mock service before continuing.")
            output.writerow({
                "subject": row["subject"], "destination": row["peer"], "port": row["peer_port"],
                "protocol": row["protocol"], "direction": row["direction"], "hostname": row["service"],
            })


def predict(traffic_path: Path) -> dict:
    examples = ROOT / "examples"
    baseline = load_and_validate(examples / "changes/payments-current.json")
    traffic = load_traffic(traffic_path)
    requirements = load_requirements(LAB / "requirements.json")
    interpreter = GeminiInterpreter(replay_directory=examples / "recordings")
    predictions = {}
    for phase, text in (("restricted", PRECISE), ("corrected", CORRECTED)):
        response, issues = interpreter.interpret(text)
        if issues:
            raise ValueError(f"The {phase} recorded response failed validation: {issues}")
        policy = response["policy"]
        impact, comparison = compare_policies(baseline, policy, traffic, requirements)
        predictions[phase] = {
            "policy_version": policy_version(policy),
            "recorded_response_hash": interpreter.metadata["response_hash"],
            "model": interpreter.metadata["model"],
            "review": "blocked" if comparison["failed_requirements"] else "ready_for_review",
            "failed_requirements": comparison["failed_requirements"],
            "decisions": {row["hostname"]: row["decision"] for row in impact["connections"]},
        }
    return predictions


def compare_observations(observations: dict, predictions: dict) -> list[dict]:
    checks = []
    for phase, expected in EXPECTED.items():
        predicted = predictions[phase]["decisions"] if phase in predictions else {}
        for step, row in enumerate(observations[phase], start=1):
            service = row["service"]
            observed = observed_action(row)
            checks.append({
                "phase": phase, "step": step, "service": service, "expected": expected[service],
                "predicted": predicted.get(service), "observed": observed,
                "matched": observed == expected[service] == predicted.get(service, expected[service]),
            })
    return checks


def write_evidence(output: Path, destination: Path) -> None:
    files = ("result", "predictions", "baseline", "restricted", "corrected", "connectivity-control")
    bundle = {name: json.loads((output / f"{name}.json").read_text(encoding="utf-8")) for name in files}
    if bundle["result"]["passed"] is not True:
        raise ValueError("Publishable evidence requires a passing lab run.")
    if (output / "scenario.json").exists():
        bundle["scenario"] = load_scenario(output / "scenario.json")
    write_json(destination, bundle)


def run(output: Path, scenario: dict | None = None) -> bool:
    steps = validate_steps(scenario["plan"]["steps"]) if scenario else DEFAULT_STEPS
    run_id = uuid4().hex
    command = [
        "docker", "compose", "--env-file", "/dev/null", "-f", str(LAB / "compose.yaml"),
        "-p", f"sudo-audit-lab-{run_id[:12]}",
    ]
    output.mkdir(parents=True, exist_ok=False)
    if scenario:
        write_json(output / "scenario.json", scenario)
    cleanup_failed = False
    try:
        compose(command, "up", "-d", "--wait", "--wait-timeout", "40", *DESTINATIONS)
        baseline = collect(command, run_id, "baseline", steps)
        write_json(output / "baseline.json", baseline)
        traffic = output / "observed-traffic.csv"
        write_traffic(traffic, baseline)
        predictions = predict(traffic)
        write_json(output / "predictions.json", {
            "run_id": run_id, "predicted_at_utc": datetime.now(timezone.utc).isoformat(),
            "baseline": policy_version(load_and_validate(ROOT / "examples/changes/payments-current.json")),
            "proposals": predictions,
        })

        observations = {"baseline": baseline}
        for phase in ("restricted", "corrected"):
            observations[phase] = collect(command, run_id, phase, steps)
            write_json(output / f"{phase}.json", observations[phase])

        control = collect(command, f"{run_id}-health", "baseline")
        write_json(output / "connectivity-control.json", control)
        destinations_reachable = all(observed_action(row) == "allow" for row in control)
        checks = compare_observations(observations, predictions)
        review_ok = predictions["restricted"]["review"] == "blocked" and predictions["corrected"]["review"] == "ready_for_review"
        passed = destinations_reachable and review_ok and all(check["matched"] for check in checks)
        write_json(output / "result.json", {
            "run_id": run_id, "source": "live_docker_lab",
            "enforcement": "isolated Docker network attachments",
            "destinations_reachable_after_review": destinations_reachable,
            "checkout": {
                phase: "succeeded" if all(
                    observed_action(row) == "allow" for row in rows if row["service"] in {"internal", "provider"}
                ) else "failed"
                for phase, rows in observations.items()
            },
            "reviews": {phase: result["review"] for phase, result in predictions.items()},
            "checks": checks, "passed": passed,
        })
        for check in checks:
            name = check["phase"], check["service"]
            print(f"{name[0]:<11} #{check['step']} {name[1]:<10} expected={check['expected']:<5} observed={check['observed']:<5} "
                  f"predicted={check['predicted'] or '—'}")
        print(f"Report: {output / 'result.json'}")
    finally:
        try:
            compose(command, "--profile", "runner", "down", "--remove-orphans")
        except subprocess.CalledProcessError:
            cleanup_failed = True
    return passed and not cleanup_failed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="New directory for the run evidence")
    parser.add_argument("--evidence", type=Path, help="Export the evidence bundle from a successful run")
    parser.add_argument("--scenario", type=Path, help="Saved agent scenario to run identically in all phases")
    args = parser.parse_args()
    try:
        scenario = load_scenario(args.scenario) if args.scenario else None
        if run(args.output, scenario):
            if args.evidence:
                write_evidence(args.output, args.evidence)
            return 0
    except subprocess.CalledProcessError as exc:
        if exc.stderr:
            print(exc.stderr.rstrip())
        print(f"Lab command failed (exit {exc.returncode}).")
    except (OSError, ValueError) as exc:
        print(f"Lab run failed: {exc}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
