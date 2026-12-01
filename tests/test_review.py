import io
import json
import unittest
from contextlib import redirect_stdout
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from demo.replay_change import main as replay_change
from policyir.api import load_and_validate
from policyir.audit import verify_audit_log
from policyir.impact import load_traffic
from policyir.report import render_markdown
from policyir.review import compare_policies, load_requirements


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class ChangeReviewTests(unittest.TestCase):
    def setUp(self):
        self.baseline = load_and_validate(EXAMPLES / "changes" / "payments-current.json")
        self.requirements = load_requirements(EXAMPLES / "changes" / "payments-requirements.json")
        self.traffic = load_traffic(EXAMPLES / "traffic" / "payments-observed.csv")
        self.proposal = deepcopy(self.baseline)
        self.proposal["spec"]["defaultAction"] = "deny"
        self.proposal["spec"]["rules"] = [{
            "effect": "allow",
            "destination": {"cidr": "10.0.0.0/8"},
            "protocols": ["tcp"],
            "ports": [443, 5432],
        }]

    def test_comparison_reports_both_directions_of_change(self):
        _, report = compare_policies(self.baseline, self.proposal, self.traffic, self.requirements)
        self.assertEqual(report["counts"]["newly_denied"], 6)
        self.assertEqual(report["counts"]["unchanged"], 6)
        self.assertEqual(report["failed_requirements"], ["payments-provider"])
        self.assertEqual([item["status"] for item in report["requirements"]], ["regression", "now_satisfied"])
        reverse = compare_policies(self.proposal, self.baseline, self.traffic, [])[1]
        self.assertEqual(reverse["counts"]["newly_allowed"], 6)

    def test_failed_requirements_are_checked_even_with_no_matching_traffic(self):
        _, report = compare_policies(self.proposal, self.proposal, [], self.requirements)
        self.assertEqual(report["counts"]["newly_denied"], 0)
        self.assertEqual(report["failed_requirements"], ["payments-provider"])
        self.assertEqual(report["requirements"][0]["status"], "existing_violation")

    def test_audit_mode_changes_impact_without_bypassing_requirements(self):
        audit_proposal = deepcopy(self.proposal)
        audit_proposal["spec"]["mode"] = "audit"
        _, report = compare_policies(self.proposal, audit_proposal, self.traffic, self.requirements)
        self.assertEqual(report["counts"]["mode_changed"], 6)
        self.assertEqual(report["failed_requirements"], ["payments-provider"])
        self.assertEqual(report["changes"][0]["after"]["impact"], "registered")

    def test_out_of_scope_policy_or_requirement_is_rejected(self):
        self.proposal["spec"]["direction"] = "ingress"
        with self.assertRaisesRegex(ValueError, "same workload and direction"):
            compare_policies(self.baseline, self.proposal, [], self.requirements)
        self.requirements[0]["subject"] = "other-workload"
        with self.assertRaisesRegex(ValueError, "outside the proposed workload"):
            compare_policies(self.baseline, self.baseline, [], self.requirements)

    def test_malformed_requirements_are_rejected(self):
        for update, message in (
            ({"port": True}, "port from"),
            ({"destination": "api.stripe.com"}, "valid IP destination"),
            ({"expected": "maybe"}, "expects allow or deny"),
        ):
            with self.subTest(update=update), TemporaryDirectory() as directory:
                path = Path(directory) / "requirements.json"
                path.write_text(json.dumps([{**self.requirements[0], **update}]), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, message):
                    load_requirements(path)

    def test_offline_demo_blocks_regression_then_accepts_correction(self):
        with TemporaryDirectory() as directory:
            audit_log = Path(directory) / "audit.jsonl"
            reports = Path(directory) / "reports"
            screen = io.StringIO()
            args = ["replay_change", "--audit-log", str(audit_log), "--report-dir", str(reports)]
            with patch("sys.argv", args), \
                 patch("sys.stdin", io.StringIO("y\n")), redirect_stdout(screen):
                status = replay_change()
            self.assertEqual(status, 0, screen.getvalue())
            self.assertEqual(screen.getvalue().count("Approve this policy?"), 1)
            self.assertIn("Destination evidence · «192.0.2.10/32»", screen.getvalue())
            events = [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines()]
            outcomes = [event for event in events if event["event"] in ("approval_blocked", "policy_approved")]
            self.assertEqual([event["event"] for event in outcomes], ["approval_blocked", "policy_approved"])
            simulations = {event["hash"]: event for event in events if event["event"] == "policy_simulated"}
            corrected = simulations[outcomes[-1]["simulation_hash"]]["comparison"]
            self.assertEqual(corrected["failed_requirements"], [])
            self.assertEqual(corrected["counts"]["newly_denied"], 5)
            self.assertEqual(verify_audit_log(audit_log), outcomes[-1]["hash"])
            blocked = (reports / "payments-regression.md").read_text(encoding="utf-8")
            approved = (reports / "payments-corrected.md").read_text(encoding="utf-8")
            self.assertIn("**Outcome: Blocked**", blocked)
            self.assertIn("| allow | deny | Regression |", blocked)
            self.assertIn("«Bloquear todo otro tráfico saliente»", blocked)
            self.assertIn("**Outcome: Approved**", approved)
            self.assertIn("| allow | allow | Passed |", approved)
            self.assertIn("«192.0.2.10/32»", approved)
            for contents, outcome in zip((blocked, approved), outcomes):
                self.assertIn(outcome["hash"], contents)
                self.assertIn(outcome["simulation_hash"], contents)

    def test_declined_review_still_writes_a_report(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            args = ["replay_change", "corrected", "--audit-log", str(root / "audit.jsonl"), "--report-dir", str(root)]
            with patch("sys.argv", args), patch("sys.stdin", io.StringIO("\n")), redirect_stdout(io.StringIO()):
                self.assertEqual(replay_change(), 5)
            self.assertIn("**Outcome: Declined**", (root / "payments-corrected.md").read_text(encoding="utf-8"))

    def test_report_escapes_text_inside_a_github_table(self):
        self.requirements[0]["description"] = "@team | <img>\n[link](http://example.test)"
        _, comparison = compare_policies(self.baseline, self.proposal, [], self.requirements)
        report = render_markdown(
            {"policy": self.proposal, "comparison": comparison, "policy_version": "proposal-version"},
            {"event": "approval_blocked", "hash": "decision-hash", "simulation_hash": "simulation-hash"},
            [{"path": "spec.defaultAction", "quote": "<b> | deny"}],
        )
        self.assertIn(r"&#64;team \| &lt;img&gt; \[link\]", report)
        self.assertIn(r"«&lt;b&gt; \| deny»", report)
