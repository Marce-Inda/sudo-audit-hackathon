from __future__ import annotations

import re

from .net import CidrError, parse_cidr
from .parser import Issue


VAGUE_NETWORK = re.compile(
    r"\b(?:(?:red(?:es)?|destinos?)\s+)?"
    r"(?:confiables?|intern[oa]s?|segur[oa]s?|autorizad[oa]s?)\b",
    re.IGNORECASE,
)
CIDR_TOKEN = re.compile(r"(?<![\w.:/])[0-9a-f:.]+/\d+(?![\w:/]|\.\w)", re.IGNORECASE)
PORT_TOKEN = re.compile(r"(?<![\w.:/-])\d+(?![\w:/-]|\.\d)")
PORT_LIST = r"\d{1,5}(?:(?:\s*,\s*|\s+[yo]\s+)\d{1,5})*(?![\w/:-]|\.\d)"
PORT_PREFIX = r"(?:\s+(?:por\s+(?:los?\s+)?)?puertos?)?"
EXPLICIT_PORTS = re.compile(
    rf"\b(?:(?P<protocol>tcp|udp){PORT_PREFIX}|puertos?)\s+(?P<ports>{PORT_LIST})",
    re.IGNORECASE,
)
PROTOCOL_SELECTOR = (
    rf"(?:por\s+)?(?P<protocol>tcp|udp)\b"
    rf"(?:{PORT_PREFIX}\s+(?P<ports>{PORT_LIST}))?"
)
DESTINATION_SELECTOR = re.compile(
    rf"(?P<cidr>{CIDR_TOKEN.pattern})\s+{PROTOCOL_SELECTOR}",
    re.IGNORECASE,
)
CONTINUED_PROTOCOL = re.compile(
    rf"\s*(?:,\s*(?:(?:y|o)\s+)?|(?:y|o)\s+){PROTOCOL_SELECTOR}",
    re.IGNORECASE,
)
SCOPED_PERMISSION = re.compile(r"\b(?:se\s+limita\s+a|permitid[oa]s?)\b", re.IGNORECASE)
CLAUSE_BOUNDARY = re.compile(r"[;!?\n]|\.(?=\s|$)")
DENIAL_CONTEXT = re.compile(
    r"\b(?:no|nunca|jamás|tampoco|sin|ni|ningun[oa]?|ningún|excepto|salvo|"
    r"bloque\w*|deneg\w*|rechaz\w*|prohib\w*)\b",
    re.IGNORECASE,
)
ENFORCE_REQUEST = re.compile(
    r"(?:^|[.;\n])\s*(?:modo\s*:?\s*enforce|usar\s+modo\s+enforce)"
    r"(?=\s*(?:[.;\n]|$))",
    re.IGNORECASE,
)
CATEGORIES = {
    "cgroup": ("cgroup", "contenedor", "contenedores"),
    "egress": ("egress", "salida", "saliente", "salientes"),
    "ingress": ("ingress", "entrada", "entrante", "entrantes"),
    "allow": ("allow", "permitir", "permite", "permita", "puede", "pueden", "autorizar"),
    "deny": ("deny", "bloquear", "bloquéese", "bloquea", "bloquearse", "denegar", "rechazar", "prohibir"),
    "tcp": ("tcp",),
    "udp": ("udp",),
}


def _cidrs(tokens):
    for token in tokens:
        try:
            yield parse_cidr(token)
        except CidrError:
            continue


def _has_cidr(text: str) -> bool:
    return next(_cidrs(CIDR_TOKEN.findall(text)), None) is not None


def detect_vague_terms(text: str, answers: dict[str, str] | None = None) -> list[dict]:
    answers = answers or {}
    found = {}
    for match in VAGUE_NETWORK.finditer(text):
        term = match.group().lower()
        # A definition must be attached to the term, or supplied as its answer.
        definition = re.match(
            r"\s*(?::|=|\(|son\b|es\b|definid[oa]s? como\b)\s*(.*?)(?:[;\n)]|$)",
            text[match.end():],
            re.IGNORECASE,
        )
        if _has_cidr(answers.get(term, "")) or (definition and _has_cidr(definition[1])):
            continue
        found.setdefault(term, {"term": term, "question": f"Which CIDR defines “{term}”?"})
    return list(found.values())


def requested_mode(text: str) -> str:
    return "enforce" if ENFORCE_REQUEST.search(text) else "audit"


def _operational_values(policy: dict):
    spec = policy["spec"]
    for field in ("name", "type"):
        yield f"spec.subject.{field}", spec["subject"][field]
    for field in ("direction", "defaultAction"):
        yield f"spec.{field}", spec[field]
    for index, rule in enumerate(spec["rules"]):
        base = f"spec.rules[{index}]"
        yield f"{base}.effect", rule["effect"]
        if "priority" in rule:
            yield f"{base}.priority", rule["priority"]
        for field in ("protocols", "ports"):
            for item_index, item in enumerate(rule.get(field, [])):
                yield f"{base}.{field}[{item_index}]", item
        for field, value in rule.get("destination", {}).items():
            if isinstance(value, list):
                for item_index, item in enumerate(value):
                    yield f"{base}.destination.{field}[{item_index}]", item
            else:
                yield f"{base}.destination.{field}", value


def _supports_value(path: str, value: str | int, quote: str) -> bool:
    if ".destination." in path:
        return value.lower() in (token.lower() for token in CIDR_TOKEN.findall(quote))
    if isinstance(value, int):
        return str(value) in PORT_TOKEN.findall(quote)
    if path == "spec.subject.name":
        return re.search(rf"(?<![\w.-]){re.escape(value)}(?![\w-]|\.\w)", quote) is not None
    # Recognize explicit Spanish actions, including common negated permissions.
    negative_permission = r"\b(?:no (?:puede[n]?|se permite|permitir)|sin (?:permitir|autorizar))\b"
    if value == "deny" and re.search(negative_permission, quote, re.IGNORECASE):
        return True
    if value == "allow":
        quote = re.sub(negative_permission, "", quote, flags=re.IGNORECASE)
    return any(
        re.search(rf"\b{re.escape(term)}\b", quote, re.IGNORECASE)
        for term in CATEGORIES[value]
    )


def _rule_cidrs(rule: dict) -> set:
    destination = rule.get("destination", {})
    networks = destination.get("cidr", destination.get("cidrExcept", []))
    return set(_cidrs([networks] if isinstance(networks, str) else networks))


def _supports_scoped_permission(quote: str, sources: tuple[str, ...], rule: dict) -> bool:
    cidr = rule.get("destination", {}).get("cidr")
    if cidr is None:
        return False
    for phrase in SCOPED_PERMISSION.finditer(quote):
        for source in sources:
            for occurrence in re.finditer(re.escape(quote), source):
                start = occurrence.start() + phrase.start()
                end = occurrence.start() + phrase.end()
                prefix = CLAUSE_BOUNDARY.split(source[:start])[-1]
                suffix = CLAUSE_BOUNDARY.split(source[end:], maxsplit=1)[0]
                if not DENIAL_CONTEXT.search(prefix) and any(
                    match.group().lower() == cidr.lower() and not DENIAL_CONTEXT.search(suffix[:match.start()])
                    for match in CIDR_TOKEN.finditer(suffix)
                ):
                    return True
    return False


def _check_restrictions(text: str, answers: dict[str, str], rules: list[dict]) -> list[Issue]:
    issues = []
    sources = (text, *answers.values())
    rule_networks = [_rule_cidrs(rule) for rule in rules]
    required_networks = {network for source in sources for network in _cidrs(CIDR_TOKEN.findall(source))}
    port_selectors = [match for source in sources for match in EXPLICIT_PORTS.finditer(source)]
    required_ports = {int(port) for match in port_selectors for port in PORT_TOKEN.findall(match["ports"])}
    required_protocols = {match["protocol"].lower() for match in port_selectors if match["protocol"]}
    missing_networks = required_networks.difference(*rule_networks)
    missing_ports = required_ports.difference(*(rule.get("ports", []) for rule in rules))
    missing_protocols = required_protocols.difference(*(rule.get("protocols", []) for rule in rules))
    if missing_networks:
        networks = ", ".join(sorted(map(str, missing_networks)))
        issues.append(Issue("REVIEW_REQUIRED", "spec.rules", f"Explicit CIDRs were omitted: {networks}"))
    if missing_ports:
        ports = ", ".join(map(str, sorted(missing_ports)))
        issues.append(Issue("REVIEW_REQUIRED", "spec.rules", f"Explicit ports were omitted: {ports}"))
    if missing_protocols:
        protocols = ", ".join(sorted(protocol.upper() for protocol in missing_protocols))
        issues.append(Issue("REVIEW_REQUIRED", "spec.rules", f"Explicit protocols were omitted: {protocols}"))

    # Resolve single-CIDR answers in place so the scope follows the phrase they define.
    resolved_answers = {
        term.casefold(): answer.strip() for term, answer in answers.items()
        if CIDR_TOKEN.fullmatch(answer.strip())
    }
    scoped_text = VAGUE_NETWORK.sub(
        lambda match: resolved_answers.get(match.group().casefold(), match.group()), text,
    )
    expected = {}
    for match in DESTINATION_SELECTOR.finditer(scoped_text):
        network = next(_cidrs([match["cidr"]]), None)
        if network is not None:
            protocols = expected.setdefault(network, {})
            selector = match
            while selector is not None:
                ports = protocols.setdefault(selector["protocol"].lower(), set())
                ports.update(map(int, PORT_TOKEN.findall(selector["ports"] or "")))
                selector = CONTINUED_PROTOCOL.match(scoped_text, selector.end())

    covered = {}
    for index, (rule, networks) in enumerate(zip(rules, rule_networks)):
        for network in networks & expected.keys():
            target = expected[network]
            rule_protocols = set(rule.get("protocols", []))
            rule_ports = set(rule.get("ports", []))
            if not rule_protocols or not rule_protocols <= target.keys() or any(
                target[protocol] and (not rule_ports or not rule_ports <= target[protocol])
                for protocol in rule_protocols
            ):
                issues.append(Issue(
                    "REVIEW_REQUIRED", f"spec.rules[{index}]",
                    f"Protocol or port restrictions do not match the source for {network}",
                ))
                continue
            for protocol in rule_protocols:
                covered.setdefault((network, protocol), set()).update(rule_ports)
    for network, protocols in expected.items():
        if network in missing_networks:
            continue
        for protocol, ports in protocols.items():
            actual = covered.get((network, protocol))
            if actual is None or not ports <= actual:
                issues.append(Issue(
                    "REVIEW_REQUIRED", "spec.rules",
                    f"Restrictions are not fully represented for {network} over {protocol.upper()}",
                ))
    return issues


def check_grounding(text: str, result: dict, answers: dict[str, str] | None = None) -> list[Issue]:
    from .api import validate_policy

    policy = result.get("policy")
    if not isinstance(policy, dict):
        return [Issue("MISSING_EVIDENCE", "policy", "policy is missing")]
    issues = validate_policy(policy)
    if issues:
        return issues

    answers = answers or {}
    sources = (text, *answers.values())
    evidence = result.get("evidence")
    if not isinstance(evidence, list):
        return [Issue("MISSING_EVIDENCE", "evidence", "evidence quotes are missing")]

    values = dict(_operational_values(policy))
    allow_rules = {
        f"spec.rules[{index}].effect": rule
        for index, rule in enumerate(policy["spec"]["rules"])
        if rule["effect"] == "allow"
    }
    grounded = set()
    for item in evidence:
        if not isinstance(item, dict):
            issues.append(Issue("MISSING_EVIDENCE", "evidence", "invalid quote"))
            continue
        path, quote = item.get("path"), item.get("quote")
        if not isinstance(path, str) or not isinstance(quote, str) or not quote.strip():
            issues.append(Issue("MISSING_EVIDENCE", "evidence", "each quote requires a path and text"))
        elif not any(quote in source for source in sources):
            issues.append(Issue("HALLUCINATED_VALUE", path, "quote does not appear in the policy text or answers"))
        elif path in values:
            if _supports_value(path, values[path], quote) or (
                path in allow_rules and _supports_scoped_permission(quote, sources, allow_rules[path])
            ):
                grounded.add(path)
            else:
                issues.append(Issue("HALLUCINATED_VALUE", path, "quote does not support the value"))
    for path in values.keys() - grounded:
        issues.append(Issue("MISSING_EVIDENCE", path, "this value requires an evidence quote"))
    if not issues:
        issues = _check_restrictions(text, answers, policy["spec"]["rules"])
    return sorted(issues, key=lambda issue: (issue.path, issue.code, issue.message))


def apply_ambiguity_guard(text: str, result: dict, answers: dict[str, str] | None = None) -> list[Issue]:
    detected = detect_vague_terms(text, answers)
    model_questions = result.get("clarifications", []) if result.get("status") == "needs_clarification" else []
    if detected or model_questions or result.get("status") == "needs_clarification":
        result["status"] = "needs_clarification"
        questions = {item["term"]: item for item in detected}
        known_terms = {re.sub(r"^(?:red(?:es)?|destinos?)\s+", "", term) for term in questions}
        for item in model_questions:
            term = item["term"].casefold()
            short_term = re.sub(r"^(?:red(?:es)?|destinos?)\s+", "", term)
            if short_term not in known_terms:
                questions.setdefault(term, item)
        result["clarifications"] = list(questions.values())
        return [
            Issue("NEEDS_CLARIFICATION", "policy", item["question"])
            for item in questions.values()
        ] or [Issue("NEEDS_CLARIFICATION", "policy", "interpretation requires more detail")]
    return []
