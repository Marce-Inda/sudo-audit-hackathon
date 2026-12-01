from __future__ import annotations

import argparse

from policyir.cli import main as review_policy


PRECISE = (
    "Los contenedores de payments solo pueden usar 10.0.0.0/8 por TCP 443 y 5432. "
    "Bloquear todo otro tráfico saliente. Modo enforce."
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the Sudo Audit payments demo")
    parser.add_argument("case", choices=("precise", "ambiguous"), nargs="?", default="precise")
    parser.add_argument("--record", metavar="DIRECTORY", help="Run live and save Gemini responses to this directory")
    args = parser.parse_args()

    destination = "10.0.0.0/8"
    policy_text = PRECISE
    if args.case == "ambiguous":
        destination = "trusted networks"
        policy_text = PRECISE.replace("10.0.0.0/8", "redes confiables")

    print("English translation of the sample policy")
    print(f"Payments containers may connect only to {destination} over TCP on ports 443 and 5432.")
    print("Deny all other outbound traffic. Simulate in enforce mode.")

    source = ["--record", "--recordings", args.record] if args.record else ["--replay"]
    return review_policy([
        *source,
        "--approver", "demo-reviewer",
        "--check", "10.0.0.25:443/tcp",
        "--check", "192.0.2.10:443/tcp",
        policy_text,
    ])


if __name__ == "__main__":
    raise SystemExit(main())
