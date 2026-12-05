from __future__ import annotations

import os
import re
from html import escape
from pathlib import Path
from tempfile import NamedTemporaryFile

from .explain import destination_evidence, explain_decision


def _markdown(value: str) -> str:
    text = escape(" ".join(str(value).split()), quote=False).replace("@", "&#64;")
    return re.sub(r"([\\`*_[\]~|])", r"\\\1", text)


def _row(*cells: str) -> str:
    return "| " + " | ".join(_markdown(cell) for cell in cells) + " |"


def render_markdown(
    simulation: dict, decision: dict, evidence: list[dict], *, evidence_language: str | None = None,
) -> str:
    comparison = simulation["comparison"]
    spec = simulation["policy"]["spec"]
    subject = spec["subject"]
    counts = comparison["counts"]
    statuses = {"approval_blocked": "Blocked", "approval_rejected": "Declined", "policy_approved": "Approved"}
    outcome = statuses[decision["event"]]
    requirements = comparison["requirements"]
    failures = comparison["failed_requirements"]
    lines = [
        "# Sudo Audit policy review", "",
        f"**Outcome: {outcome}**", "",
    ]
    if evidence_language:
        lines.extend([f"Evidence quotes · {_markdown(evidence_language)}.", ""])
    if failures:
        identifiers = ", ".join(_markdown(name) for name in failures)
        lines.extend([f"**Blocking requirements** · {identifiers}", ""])
    lines.extend([
        f"Workload **{_markdown(subject['type'])}/{_markdown(subject['name'])}** · {_markdown(spec['direction'])}",
        "",
        f"Current policy version `{comparison['baseline_version']}` ({comparison['baseline_mode']}) "
        f"→ proposed version `{simulation['policy_version']}` ({comparison['proposed_mode']}).",
        "",
        "## Required connectivity", "",
    ])
    if requirements:
        lines.extend([
            f"**{len(failures)} of {len(requirements)} requirements failed.**", "",
            "| Requirement | Connection | Expected | Current | Proposed | Result | Proposed evidence |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ])
    else:
        lines.extend(["This review supplied no connectivity requirements.", ""])
    for item in requirements:
        requirement = item["requirement"]
        current, proposed = item["before"], item["after"]
        endpoint = f"{requirement['destination']} · {requirement['port']}/{requirement['protocol']}"
        why = explain_decision(proposed, evidence, mode=comparison["proposed_mode"])
        quotes = destination_evidence(proposed, evidence)
        if quotes:
            why += " · Destination evidence " + " · ".join(f"«{quote}»" for quote in quotes)
        lines.append(_row(
            f"{requirement['id']} · {requirement['description']}", endpoint, requirement["expected"],
            current["decision"], proposed["decision"], item["status"].replace("_", " ").capitalize(), why,
        ))

    lines.extend([
        "", "## Changes in sampled traffic", "",
        f"**{counts['newly_denied']} newly denied · {counts['newly_allowed']} newly allowed**"
        f" · {counts['mode_changed']} mode-only changes · {counts['unchanged']} unchanged"
        f" · {counts['unresolved']} not evaluated",
        "",
        "Counts describe the supplied traffic sample. In audit mode, a denial would be logged.",
        "",
    ])
    if comparison["changes"]:
        lines.extend([
            "<details>", "<summary>Connection changes and proposed decisions</summary>", "",
            "| Connection | Current impact | Proposed impact | Proposed evidence |",
            "| --- | --- | --- | --- |",
        ])
        for change in comparison["changes"]:
            current, proposed = change["before"], change["after"]
            endpoint = proposed["destination"]
            if proposed.get("hostname"):
                endpoint = f"{proposed['hostname']} ({endpoint})"
            lines.append(_row(
                f"{endpoint} · {proposed['port']}/{proposed['protocol']}", current["impact"], proposed["impact"],
                explain_decision(proposed, evidence, mode=comparison["proposed_mode"]),
            ))
        lines.extend(["", "</details>", ""])

    lines.extend([
        "## Audit references", "",
        f"- Simulation hash `{decision['simulation_hash']}`",
        f"- Decision hash `{decision['hash']}`",
    ])
    if "approval_method" in decision:
        lines.append(f"- Review method · {_markdown(decision['approval_method'])}")
    return "\n".join(lines) + "\n"


def write_markdown(path: Path, contents: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(contents)
            handle.close()
            os.link(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
