import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policyir.interpreter import GeminiInterpreter, _api_error_message
from policyir.recorder import record_response, replay_response


POLICY_TEXT = "permitir solo redes confiables"
POLICY_RESULT = {
    "status": "needs_clarification",
    "policy": None,
    "evidence": [],
    "clarifications": [{
        "term": "redes confiables",
        "question": "¿Qué CIDR son redes confiables?",
    }],
    "assumptions": [],
}


class InterpreterReplayTests(unittest.TestCase):
    def test_invalid_key_error_does_not_include_provider_details(self):
        payload = {"error": {"details": [{"reason": "API_KEY_INVALID", "metadata": {"key": "ejemplo"}}]}}
        message = _api_error_message(400, payload)
        self.assertIn("API_KEY_INVALID", message)
        self.assertIn("GEMINI_API_KEY", message)
        self.assertNotIn("ejemplo", message)
        self.assertEqual(_api_error_message(400, {"message": "ejemplo"}), "Gemini returned an API error (400)")

    def test_rate_limit_and_timeout_errors_point_to_the_recorded_demo(self):
        for code, reason in ((429, "quota limit"), (408, "timed out"), (504, "timed out")):
            with self.subTest(code=code):
                message = _api_error_message(code, {"error": {"message": "example private detail"}})
                self.assertIn(reason, message)
                self.assertIn(f"HTTP {code}", message)
                self.assertIn("python3 -m demo.replay_payments", message)
                self.assertNotIn("example private detail", message)

    def test_record_and_replay_is_deterministic(self):
        with tempfile.TemporaryDirectory() as directory:
            record_response(directory, POLICY_TEXT, POLICY_RESULT)
            replayed = replay_response(directory, POLICY_TEXT)
            self.assertEqual(replayed, POLICY_RESULT)
            interpreter = GeminiInterpreter(replay_directory=directory)
            result, issues = interpreter.interpret(POLICY_TEXT)
            self.assertEqual(result["status"], POLICY_RESULT["status"])
            self.assertEqual(len(result["clarifications"]), 1)
            self.assertIn("NEEDS_CLARIFICATION", {issue.code for issue in issues})

    def test_missing_replay_has_clear_error(self):
        with tempfile.TemporaryDirectory() as directory:
            interpreter = GeminiInterpreter(replay_directory=directory)
            with self.assertRaises(ValueError):
                interpreter.interpret(POLICY_TEXT)


if __name__ == "__main__":
    unittest.main()
