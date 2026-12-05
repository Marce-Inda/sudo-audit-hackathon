import tempfile
import unittest
from pathlib import Path

from demo.web_demo import AGENT_EVIDENCE, export_html, finish_review, load_lab_evidence, load_reviews, review_preview
from policyir.audit import verify_audit_log


class WebDemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reviews = load_reviews()

    def test_failed_requirement_prevents_approval(self):
        review = self.reviews["proposed"]
        preview = review_preview(review)
        self.assertEqual(preview["failed"], ["payments-provider"])
        self.assertEqual(preview["counts"]["newly_denied"], 6)
        self.assertIn("Block all other outbound traffic", preview["requirements"][0]["explanation"])
        with self.assertRaisesRegex(ValueError, "Required connectivity"):
            finish_review(review, approve=True)
        self.check_export(finish_review(review, approve=False), "Blocked")

    def test_corrected_review_requires_explicit_approval_to_export(self):
        review = self.reviews["corrected"]
        preview = review_preview(review)
        self.assertEqual(preview["failed"], [])
        self.assertEqual([item["after"]["decision"] for item in preview["requirements"]], ["allow", "deny"])
        with self.assertRaisesRegex(ValueError, "Record the review decision"):
            finish_review(review, approve=False)
        self.check_export(finish_review(review, approve=True), "Approved")

    def test_standalone_demo_uses_english_translations(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "demo.html"
            export_html(self.reviews, path)
            page = path.read_text(encoding="utf-8")
        self.assertIn("Block all other outbound traffic", page)
        self.assertIn("English translation of the Spanish source", page)
        self.assertIn("Approve in simulation", page)
        self.assertNotIn("Bloquear todo otro tráfico saliente", page)
        self.assertNotIn("solo pueden usar", page)

    def test_publishable_lab_evidence_exposes_actual_outcomes(self):
        evidence = load_lab_evidence()
        result = evidence["result"]
        self.assertTrue(result["passed"])
        self.assertEqual(result["checkout"], {
            "baseline": "succeeded", "restricted": "failed", "corrected": "succeeded",
        })
        provider = [check for check in result["checks"] if check["service"] == "provider"]
        self.assertEqual([check["observed"] for check in provider], ["allow", "deny", "allow"])
        self.assertTrue(all(check["matched"] for check in result["checks"]))

    def test_agent_evidence_reports_each_retry_separately(self):
        evidence = load_lab_evidence(AGENT_EVIDENCE)
        plan = evidence["scenario"]["plan"]["steps"]
        self.assertEqual(plan.count("provider"), 3)
        for phase, reached in (("baseline", 3), ("restricted", 0), ("corrected", 3)):
            attempts = [row for row in evidence[phase] if row["service"] == "provider"]
            self.assertEqual(len({row["step"] for row in attempts}), 3)
            self.assertEqual(sum(row["outcome"] == "reached" for row in attempts), reached)

    def check_export(self, export, outcome):
        self.assertIn(f"Outcome: {outcome}", export["report"])
        self.assertIn(export["hash"], export["report"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "audit.jsonl"
            path.write_text(export["audit"], encoding="utf-8")
            self.assertEqual(verify_audit_log(path, export["hash"]), export["hash"])
