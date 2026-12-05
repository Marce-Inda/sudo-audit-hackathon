import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from lab.agent import validate_plan
from lab.probe import ENDPOINTS, PORT
from lab.run import EXPECTED, collect, compare_observations, observed_action, predict, write_traffic


def observation(service, action):
    target = ENDPOINTS[service]
    row = {
        "service": service, "subject": "payments", "destination": target,
        "port": PORT, "protocol": "tcp", "direction": "egress",
    }
    if action == "allow":
        return {**row, "outcome": "reached", "peer": target, "peer_port": PORT}
    return {**row, "outcome": "unreachable", "signal": "ENETUNREACH"}


class LabTests(unittest.TestCase):
    def test_agent_only_proposes_bounded_service_ids_and_retries(self):
        steps = ["internal", "provider", "unrelated", "provider"]
        self.assertEqual(validate_plan({"steps": steps}), tuple(steps))
        for plan in (
            {"steps": ["internal", "provider", "unrelated"]},
            {"steps": ["internal", "provider", "unrelated", "https://example.invalid/"]},
            {"steps": ["internal", "provider", "unrelated", {"command": "echo invalid"}]},
            {"steps": steps, "expected": "allow"},
            {"steps": steps + ["provider"] * 10},
        ):
            with self.subTest(plan=plan), self.assertRaises(ValueError):
                validate_plan(plan)

    def test_collect_keeps_repeated_probes_distinct_and_in_order(self):
        steps = ("internal", "provider", "unrelated", "provider")
        rows = [
            {**observation(service, "allow"), "step": index, "run_id": "test", "phase": "baseline"}
            for index, service in enumerate(steps, start=1)
        ]
        with patch("lab.run.compose", return_value=json.dumps(rows)) as compose:
            self.assertEqual(collect([], "test", "baseline", steps), rows)
            self.assertEqual(compose.call_args.args[-4:], steps)
        rows[3]["step"] = 2
        with patch("lab.run.compose", return_value=json.dumps(rows)), self.assertRaisesRegex(ValueError, "Unexpected"):
            collect([], "test", "baseline", steps)

    def test_timeout_service_error_or_different_peer_does_not_pass_as_denial(self):
        reached = observation("provider", "allow")
        for row in (
            {**reached, "outcome": "error", "signal": "TimeoutError"},
            {**reached, "outcome": "error", "signal": "ConnectionRefusedError"},
            {**reached, "peer": "192.0.2.20"},
        ):
            with self.subTest(row=row):
                self.assertEqual(observed_action(row), "error")

    def test_observed_csv_is_evaluated_by_the_recorded_policies(self):
        observations = {
            phase: [observation(service, action) for service, action in expected.items()]
            for phase, expected in EXPECTED.items()
        }
        with TemporaryDirectory() as directory:
            traffic = Path(directory) / "observed.csv"
            write_traffic(traffic, observations["baseline"])
            predictions = predict(traffic)
        self.assertEqual(predictions["restricted"]["failed_requirements"], ["payments-provider"])
        self.assertEqual(predictions["corrected"]["failed_requirements"], [])
        self.assertTrue(all(check["matched"] for check in compare_observations(observations, predictions)))
        observations["restricted"][1] = {**observation("provider", "deny"), "outcome": "error"}
        checks = compare_observations(observations, predictions)
        self.assertFalse(next(check for check in checks if check["observed"] == "error")["matched"])


if __name__ == "__main__":
    unittest.main()
