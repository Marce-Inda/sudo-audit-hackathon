from dataclasses import dataclass

from . import net


API_VERSION = "policy.example/v1"
KIND = "NetworkPolicy"
DIRECTIONS = ("ingress", "egress")
MODES = ("audit", "enforce")
EFFECTS = ("allow", "deny")
DEFAULT_ACTIONS = ("allow", "deny")
PROTOCOLS = ("tcp", "udp")
SUPPORTED_SUBJECT_TYPES = ("cgroup",)

TOP_FIELDS = ("apiVersion", "kind", "metadata", "spec")
TOP_REQUIRED = ("apiVersion", "kind", "metadata", "spec")
METADATA_FIELDS = ("name", "revision")
SPEC_FIELDS = ("subject", "direction", "rules", "defaultAction", "mode")
SPEC_REQUIRED = ("direction", "rules", "defaultAction", "mode")
SUBJECT_FIELDS = ("type", "name")
SUBJECT_REQUIRED = ("type", "name")
RULE_FIELDS = ("effect", "priority", "destination", "protocols", "ports")
RULE_REQUIRED = ("effect",)
DESTINATION_FIELDS = ("cidr", "cidrExcept")


@dataclass(frozen=True)
class Issue:
    code: str
    path: str
    message: str

    def to_dict(self):
        return {"code": self.code, "path": self.path, "message": self.message}


def _is_dict(value):
    return isinstance(value, dict)


def _is_list(value):
    return isinstance(value, list)


def _check_object(node, fields, required, path, issues):
    if not _is_dict(node):
        issues.append(Issue("TYPE", path, "must be an object"))
        return
    for key in node:
        if key not in fields:
            issues.append(Issue("UNKNOWN_FIELD", f"{path}.{key}", "unknown field"))
    for key in required:
        if key not in node:
            issues.append(Issue("MISSING_FIELD", f"{path}.{key}", "missing required field"))


def _check_string(value, path, issues):
    if not isinstance(value, str) or not value:
        issues.append(Issue("TYPE", path, "must be a non-empty string"))


def _check_enum(value, allowed, path, issues):
    if value not in allowed:
        issues.append(Issue("TYPE", path, f"must be one of {list(allowed)}"))


def _validate_subject(spec, issues):
    if "subject" not in spec or spec["subject"] is None:
        issues.append(Issue("MISSING_SUBJECT", "spec.subject", "missing required field: subject"))
        return
    subject = spec["subject"]
    path = "spec.subject"
    _check_object(subject, SUBJECT_FIELDS, SUBJECT_REQUIRED, path, issues)
    if not _is_dict(subject):
        return
    if "type" in subject:
        _check_string(subject["type"], f"{path}.type", issues)
        if isinstance(subject["type"], str) and subject["type"] not in SUPPORTED_SUBJECT_TYPES:
            issues.append(Issue("UNSUPPORTED_SUBJECT", f"{path}.type", f"unsupported subject type: {subject['type']}"))
    if "name" in subject:
        _check_string(subject["name"], f"{path}.name", issues)


def _validate_destination(rule, index, issues):
    if "destination" not in rule:
        return
    destination = rule["destination"]
    path = f"spec.rules[{index}].destination"
    _check_object(destination, DESTINATION_FIELDS, (), path, issues)
    if not _is_dict(destination):
        return
    has_cidr = "cidr" in destination
    has_except = "cidrExcept" in destination
    if has_cidr and has_except:
        issues.append(Issue("TYPE", path, "must declare exactly one of cidr or cidrExcept"))
        return
    if not has_cidr and not has_except:
        issues.append(Issue("TYPE", path, "must declare exactly one of cidr or cidrExcept"))
        return
    if has_cidr:
        value = destination["cidr"]
        if not isinstance(value, str):
            issues.append(Issue("INVALID_CIDR", f"{path}.cidr", "invalid CIDR"))
        else:
            try:
                net.parse_cidr(value)
            except net.CidrError:
                issues.append(Issue("INVALID_CIDR", f"{path}.cidr", "invalid CIDR"))
    if has_except:
        value = destination["cidrExcept"]
        if _is_list(value):
            if not value:
                issues.append(Issue("TYPE", f"{path}.cidrExcept", "must be a non-empty array of CIDR strings"))
            else:
                for item_index, item in enumerate(value):
                    if not isinstance(item, str):
                        issues.append(Issue("INVALID_CIDR", f"{path}.cidrExcept[{item_index}]", "invalid CIDR in cidrExcept"))
                        continue
                    try:
                        net.parse_cidr(item)
                    except net.CidrError:
                        issues.append(Issue("INVALID_CIDR", f"{path}.cidrExcept[{item_index}]", "invalid CIDR in cidrExcept"))
        elif isinstance(value, str):
            try:
                net.parse_cidr(value)
            except net.CidrError:
                issues.append(Issue("INVALID_CIDR", f"{path}.cidrExcept", "invalid CIDR in cidrExcept"))
        else:
            issues.append(Issue("TYPE", f"{path}.cidrExcept", "must be a non-empty array of CIDR strings"))


def _validate_rule(rule, index, issues):
    if not _is_dict(rule):
        issues.append(Issue("TYPE", f"spec.rules[{index}]", "must be an object"))
        return
    path = f"spec.rules[{index}]"
    for key in rule:
        if key not in RULE_FIELDS:
            issues.append(Issue("UNKNOWN_FIELD", f"{path}.{key}", "unknown field"))
    for key in RULE_REQUIRED:
        if key not in rule:
            issue_path = path if key == "effect" else f"{path}.{key}"
            issues.append(Issue("MISSING_FIELD", issue_path, "missing required field"))
    if "effect" in rule:
        if not isinstance(rule["effect"], str) or rule["effect"] not in EFFECTS:
            issues.append(Issue("UNSUPPORTED_EFFECT", f"{path}.effect", f"unsupported effect: {rule['effect']}"))
    if "priority" in rule:
        value = rule["priority"]
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            issues.append(Issue("TYPE", f"{path}.priority", "priority must be an integer >= 1"))
    if "protocols" in rule:
        protocols = rule["protocols"]
        if not _is_list(protocols) or not protocols:
            issues.append(Issue("TYPE", f"{path}.protocols", "must be a non-empty array"))
        else:
            seen = set()
            for position, item in enumerate(protocols):
                if not isinstance(item, str) or item not in PROTOCOLS:
                    issues.append(Issue("UNSUPPORTED_PROTOCOL", f"{path}.protocols[{position}]", f"unsupported protocol: {item}"))
                elif item in seen:
                    issues.append(Issue("TYPE", f"{path}.protocols[{position}]", "duplicate protocol"))
                else:
                    seen.add(item)
    if "ports" in rule:
        ports = rule["ports"]
        if not _is_list(ports) or not ports:
            issues.append(Issue("TYPE", f"{path}.ports", "must be a non-empty array"))
        else:
            seen = set()
            for position, item in enumerate(ports):
                if not isinstance(item, int) or isinstance(item, bool):
                    issues.append(Issue("TYPE", f"{path}.ports[{position}]", "port must be an integer"))
                elif not 1 <= item <= 65535:
                    issues.append(Issue("INVALID_PORT", f"{path}.ports[{position}]", "port out of range 1-65535"))
                elif item in seen:
                    issues.append(Issue("TYPE", f"{path}.ports[{position}]", "duplicate port"))
                else:
                    seen.add(item)
    _validate_destination(rule, index, issues)


def _validate_rules(spec, issues):
    rules = spec["rules"]
    path = "spec.rules"
    if not _is_list(rules):
        issues.append(Issue("TYPE", path, "must be an array"))
        return
    for index, rule in enumerate(rules):
        _validate_rule(rule, index, issues)


def validate(policy):
    issues = []
    _check_object(policy, TOP_FIELDS, TOP_REQUIRED, "", issues)
    if not _is_dict(policy):
        return issues
    if "apiVersion" in policy:
        _check_enum(policy["apiVersion"], (API_VERSION,), "apiVersion", issues)
    if "kind" in policy:
        _check_enum(policy["kind"], (KIND,), "kind", issues)
    if "metadata" in policy:
        metadata = policy["metadata"]
        _check_object(metadata, METADATA_FIELDS, ("name",), "metadata", issues)
        if _is_dict(metadata):
            if "name" in metadata:
                _check_string(metadata["name"], "metadata.name", issues)
            if "revision" in metadata:
                _check_string(metadata["revision"], "metadata.revision", issues)
    if "spec" in policy:
        spec = policy["spec"]
        _check_object(spec, SPEC_FIELDS, SPEC_REQUIRED, "spec", issues)
        if _is_dict(spec):
            if "direction" in spec:
                _check_enum(spec["direction"], DIRECTIONS, "spec.direction", issues)
            if "defaultAction" in spec:
                _check_enum(spec["defaultAction"], DEFAULT_ACTIONS, "spec.defaultAction", issues)
            if "mode" in spec:
                _check_enum(spec["mode"], MODES, "spec.mode", issues)
            _validate_subject(spec, issues)
            if "rules" in spec:
                _validate_rules(spec, issues)
    return issues
