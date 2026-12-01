from __future__ import annotations

import argparse
from pathlib import Path

from demo.replay_payments import PRECISE
from policyir.cli import main as review_policy


ROOT = Path(__file__).resolve().parents[1]
CORRECTED = (
    "Los contenedores de payments solo pueden usar 10.0.0.0/8 por TCP 443 y 5432 "
    "y 192.0.2.10/32 por TCP 443. Bloquear todo otro tráfico saliente. Modo enforce."
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay the regression and corrected payments proposal")
    parser.add_argument("case", nargs="?", choices=("both", "regression", "corrected"), default="both")
    parser.add_argument("--audit-log", default="audit.jsonl", help="Write the review events to this JSONL file")
    parser.add_argument("--report-dir", type=Path, help="Write a Markdown report for each reviewed proposal")
    args = parser.parse_args()
    examples = ROOT / "examples"
    review_args = [
        "--replay",
        "--recordings", str(examples / "recordings"),
        "--traffic", str(examples / "traffic" / "payments-observed.csv"),
        "--baseline", str(examples / "changes" / "payments-current.json"),
        "--requirements", str(examples / "changes" / "payments-requirements.json"),
        "--approver", "demo-reviewer",
        "--audit-log", args.audit_log,
    ]
    if args.case in ("both", "regression"):
        print("\n=== 1. Restrict payments to the private network ===")
        print("Expected review result: the proposal breaks the required Stripe connection.")
        report = ["--report", str(args.report_dir / "payments-regression.md")] if args.report_dir else []
        status = review_policy([*review_args, *report, PRECISE])
        if args.case == "regression" or status != 6:
            return status if status else 1
    print("\n=== 2. Preserve the payments dependency with a narrow exception ===")
    print("Expected review result: the Stripe connection stays available and unrelated HTTPS is denied.")
    report = ["--report", str(args.report_dir / "payments-corrected.md")] if args.report_dir else []
    return review_policy([*review_args, *report, CORRECTED])


if __name__ == "__main__":
    raise SystemExit(main())
