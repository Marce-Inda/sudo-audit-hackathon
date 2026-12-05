"""Serve the recorded payments review without Gemini credentials."""
from __future__ import annotations

import argparse
import json
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from demo.replay_change import CORRECTED, ROOT
from demo.replay_payments import PRECISE
from policyir.api import load_and_validate
from policyir.audit import append_event
from policyir.explain import destination_evidence, explain_decision, explain_policy
from policyir.impact import load_traffic
from policyir.interpreter import GeminiInterpreter
from policyir.report import render_markdown
from policyir.review import compare_policies, load_requirements
from policyir.versioning import policy_version

ASSETS = {
    "/": ("index.html", "text/html"),
    "/style.css": ("style.css", "text/css"),
    "/app.js": ("app.js", "text/javascript"),
}
POLICY_TRANSLATIONS = {
    PRECISE: (
        "Payments containers may connect only to 10.0.0.0/8 over TCP ports 443 and 5432. "
        "Block all other outbound traffic. Simulate in enforce mode."
    ),
    CORRECTED: (
        "Payments containers may connect only to 10.0.0.0/8 over TCP ports 443 and 5432 "
        "and to 192.0.2.10/32 over TCP port 443. "
        "Block all other outbound traffic. Simulate in enforce mode."
    ),
}
EVIDENCE_TRANSLATIONS = {
    "contenedores": "containers",
    "saliente": "outbound",
    "solo pueden usar": "may connect only to",
    "Bloquear todo otro tráfico saliente": "Block all other outbound traffic",
    "Modo enforce": "Simulate in enforce mode",
    **{quote: quote for quote in ("payments", "10.0.0.0/8", "192.0.2.10/32", "TCP", "443", "5432")},
}
LAB_EVIDENCE = ROOT / "examples/lab-runs/payments.json"
AGENT_EVIDENCE = ROOT / "examples/lab-runs/agent-retries.json"


def load_lab_evidence(path: Path = LAB_EVIDENCE) -> dict | None:
    if not path.is_file():
        return None
    evidence = json.loads(path.read_text(encoding="utf-8"))
    if evidence["result"]["passed"] is not True:
        raise ValueError("The recorded Docker lab run did not pass.")
    return evidence


def translate_evidence(evidence: list[dict]) -> list[dict]:
    translated = []
    for item in evidence:
        quote = item["quote"]
        phrase = quote.rstrip(".")
        if phrase not in EVIDENCE_TRANSLATIONS:
            raise ValueError(f"Missing English translation for demo evidence at {item['path']}")
        translation = EVIDENCE_TRANSLATIONS[phrase] + ("." if quote.endswith(".") else "")
        translated.append({**item, "quote": translation})
    return translated


def load_reviews() -> dict:
    examples = ROOT / "examples"
    baseline = load_and_validate(examples / "changes/payments-current.json")
    requirements = load_requirements(examples / "changes/payments-requirements.json")
    traffic = load_traffic(examples / "traffic/payments-observed.csv")
    interpreter = GeminiInterpreter(replay_directory=examples / "recordings")
    reviews = {}
    for name, text in (("proposed", PRECISE), ("corrected", CORRECTED)):
        result, issues = interpreter.interpret(text)
        if issues:
            raise ValueError(f"Invalid demo recording for {name}: {issues}")
        policy = result["policy"]
        _, comparison = compare_policies(baseline, policy, traffic, requirements)
        reviews[name] = {
            "text": POLICY_TRANSLATIONS[text],
            "policy": policy,
            "policy_version": policy_version(policy),
            "comparison": comparison,
            "evidence": translate_evidence(result["evidence"]),
            "model": interpreter.metadata["model"],
            "response_hash": interpreter.metadata["response_hash"],
        }
    return reviews


def review_preview(review: dict) -> dict:
    comparison = review["comparison"]
    return {
        "text": review["text"],
        "rules": explain_policy(review["policy"]),
        "model": review["model"],
        "counts": comparison["counts"],
        "failed": comparison["failed_requirements"],
        "changes": comparison["changes"],
        "requirements": [
            {
                **item,
                "explanation": explain_decision(
                    item["after"], review["evidence"], mode=comparison["proposed_mode"],
                ),
                "destination_evidence": destination_evidence(item["after"], review["evidence"]),
            }
            for item in comparison["requirements"]
        ],
    }


def finish_review(review: dict, *, approve: bool) -> dict:
    failures = review["comparison"]["failed_requirements"]
    if approve and failures:
        raise ValueError("Required connectivity did not pass.")
    if not approve and not failures:
        raise ValueError("Record the review decision before exporting.")
    with TemporaryDirectory(prefix="sudo-audit-web-") as directory:
        path = Path(directory) / "audit.jsonl"
        preview = append_event(path, {
            "event": "policy_simulated",
            **{key: review[key] for key in ("policy", "policy_version", "comparison", "model", "response_hash")},
        })
        event = append_event(path, {
            "event": "policy_approved" if approve else "approval_blocked",
            "simulation_hash": preview["hash"],
            "policy_version": preview["policy_version"],
            **({"approver": "demo-reviewer", "approval_method": "interactive"} if approve
               else {"failed_requirements": failures}),
        })
        return {
            "report": render_markdown(
                preview, event, review["evidence"], evidence_language="English translation of the Spanish source",
            ),
            "audit": path.read_text(encoding="utf-8"),
            "hash": event["hash"],
        }


def export_html(reviews: dict, destination: Path) -> None:
    assets = ROOT / "demo/web"
    payload = {
        "reviews": {name: review_preview(review) for name, review in reviews.items()},
        "lab": load_lab_evidence(),
        "agent": load_lab_evidence(AGENT_EVIDENCE),
        "decisions": {
            name: finish_review(review, approve=not review["comparison"]["failed_requirements"])
            for name, review in reviews.items()
        },
    }
    data = json.dumps(payload, ensure_ascii=False).replace("<", "\\u003c")
    page = (assets / "index.html").read_text(encoding="utf-8")
    style = (assets / "style.css").read_text(encoding="utf-8")
    script = (assets / "app.js").read_text(encoding="utf-8")
    page = page.replace('<link rel="stylesheet" href="/style.css">', f"<style>\n{style}</style>")
    page = page.replace(
        '<script src="/app.js" defer></script>',
        f'<script type="application/json" id="replay-data">{data}</script>',
    ).replace("</body>", f"<script>\n{script}</script>\n</body>")
    with destination.open("x", encoding="utf-8") as handle:
        handle.write(page)


class DemoHandler(BaseHTTPRequestHandler):
    def __init__(self, *args, reviews, **kwargs):
        self.reviews = reviews
        super().__init__(*args, **kwargs)

    def send_content(self, data: bytes, mime: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", f"{mime}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, payload: dict) -> None:
        self.send_content(json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json")

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path in ASSETS:
            filename, mime = ASSETS[path]
            self.send_content((ROOT / "demo/web" / filename).read_bytes(), mime)
        elif path == "/api/reviews":
            self.send_json({
                "reviews": {name: review_preview(review) for name, review in self.reviews.items()},
                "lab": load_lab_evidence(),
                "agent": load_lab_evidence(AGENT_EVIDENCE),
            })
        elif path == "/api/reviews/proposed/decision":
            self.send_json(finish_review(self.reviews["proposed"], approve=False))
        else:
            self.send_error(404)

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        if path not in {f"/api/reviews/{name}/decision" for name in self.reviews}:
            self.send_error(404)
            return
        if self.headers.get("X-Sudo-Audit-Demo") != "approve" or self.headers.get("Content-Length") not in (None, "0"):
            self.send_error(400)
            return
        name = path.split("/")[3]
        try:
            self.send_json(finish_review(self.reviews[name], approve=True))
        except ValueError as exc:
            self.send_error(409, str(exc))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--export-html", type=Path, help="Write a self-contained browser replay to a new HTML file")
    args = parser.parse_args()
    reviews = load_reviews()
    if args.export_html:
        try:
            export_html(reviews, args.export_html)
        except OSError as exc:
            parser.exit(1, f"Could not export the demo: {exc}\n")
        print(f"Browser demo exported to {args.export_html}")
        return
    handler = partial(DemoHandler, reviews=reviews)
    with ThreadingHTTPServer((args.host, args.port), handler) as server:
        host, port = server.server_address
        print(f"Sudo Audit demo · http://{host}:{port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
