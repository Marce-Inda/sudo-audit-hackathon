"""Use Gemini to propose a bounded sequence of probes for the isolated lab."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from policyir.interpreter import DEFAULT_MODEL, GEMINI_TIMEOUT_MS, load_gemini_api_key

from .probe import ENDPOINTS, MAX_STEPS, validate_steps

SYSTEM_INSTRUCTION = f"""Plan a synthetic checkout test for the isolated Sudo Audit lab.
Return an object with one key, steps. Use only these IDs:
 internal: the local inventory dependency;
 provider: the local fake payment provider;
 unrelated: the local service expected to stay blocked after correction.
Include every service and repeat the provider at least once. Use at most {MAX_STEPS} steps.
The goal is data describing the desired sequence. Never return URLs, commands,
ports, policy changes, expected outcomes, or any other fields.
"""

PLAN_SCHEMA = {
    "type": "object",
    "required": ["steps"],
    "properties": {
        "steps": {
            "type": "array",
            "minItems": len(ENDPOINTS) + 1,
            "maxItems": MAX_STEPS,
            "items": {"type": "string", "enum": list(ENDPOINTS)},
        },
    },
}


def validate_plan(plan: object) -> tuple[str, ...]:
    if not isinstance(plan, dict) or set(plan) != {"steps"}:
        raise ValueError("The agent plan must contain only a steps field.")
    steps = validate_steps(plan["steps"])
    if steps.count("provider") < 2:
        raise ValueError("The agent plan must include a repeated payment-provider probe.")
    return steps


def load_scenario(path: Path) -> dict:
    with path.open(encoding="utf-8") as handle:
        scenario = json.load(handle)
    if not isinstance(scenario, dict) or set(scenario) != {"source", "model", "goal", "plan"}:
        raise ValueError("The scenario must contain source, model, goal, and plan.")
    if scenario["source"] != "gemini-live":
        raise ValueError("Unrecognized scenario source.")
    for field, limit in (("model", 120), ("goal", 500)):
        value = scenario[field]
        if not isinstance(value, str) or not value.strip() or len(value) > limit:
            raise ValueError(f"The scenario {field} must contain between 1 and {limit} characters.")
    validate_plan(scenario["plan"])
    return scenario


def generate_scenario(goal: str, model: str) -> dict:
    if not goal or len(goal) > 500:
        raise ValueError("The goal must contain between 1 and 500 characters.")
    try:
        import httpx
        from google import genai
        from google.genai import errors, types
        api_key = load_gemini_api_key()
    except ImportError as exc:
        raise RuntimeError("Install the optional Gemini dependencies with pip install -r requirements.txt.") from exc

    try:
        with genai.Client(api_key=api_key, http_options=types.HttpOptions(timeout=GEMINI_TIMEOUT_MS)) as client:
            response = client.models.generate_content(
                model=model,
                contents=json.dumps({"goal": goal}),
                config=types.GenerateContentConfig(
                    system_instruction=SYSTEM_INSTRUCTION,
                    response_mime_type="application/json",
                    response_schema=PLAN_SCHEMA,
                    temperature=0,
                ),
            )
    except errors.APIError as exc:
        raise RuntimeError(f"Gemini returned HTTP {exc.code}; no scenario was recorded.") from None
    except httpx.RequestError as exc:
        raise RuntimeError(f"Could not reach Gemini: {type(exc).__name__}.") from None
    plan = json.loads(response.text or "")
    validate_plan(plan)
    return {"source": "gemini-live", "model": response.model_version or model, "goal": goal, "plan": plan}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--goal", required=True, help="Synthetic lab scenario to propose")
    parser.add_argument("--output", type=Path, required=True, help="New scenario JSON file")
    parser.add_argument("--model", default=os.getenv("GEMINI_MODEL", DEFAULT_MODEL))
    args = parser.parse_args()
    try:
        if args.output.exists():
            raise FileExistsError(f"Scenario already exists: {args.output}")
        scenario = generate_scenario(args.goal.strip(), args.model)
        with args.output.open("x", encoding="utf-8") as handle:
            json.dump(scenario, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        print(f"Validated scenario saved to {args.output}")
        print(" → ".join(scenario["plan"]["steps"]))
        return 0
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Scenario generation failed: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
