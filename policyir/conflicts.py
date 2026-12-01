from .parser import Issue


def _rule_key(rule):
    destination = rule.get("destination") or {}
    cidr = destination.get("cidr")
    cidr_except = destination.get("cidrExcept")
    if isinstance(cidr_except, str):
        cidr_except = [cidr_except]
    key = (
        cidr,
        tuple(sorted(cidr_except)) if cidr_except is not None else None,
        tuple(sorted(rule.get("protocols") or ())),
        tuple(sorted(rule.get("ports") or ())),
    )
    return repr(key)


def _indexes_with_effect(group):
    result = {}
    for index, rule in group:
        result.setdefault(rule["effect"], []).append(index)
    return result


def _priority_of(rule):
    return rule.get("priority")


def _ambiguous(indexes, effects):
    parts = []
    for effect in effects:
        parts.append(f"{effect}: {indexes[effect]}")
    message = "rules with same destination conflict: " + "; ".join(parts)
    return Issue("AMBIGUOUS_CONFLICT", "spec.rules", message)


def _check_group(group, issues):
    if len(group) < 2:
        return
    effects = _indexes_with_effect(group)
    if len(effects) < 2:
        return
    priorities = [_priority_of(rule) for _, rule in group]
    if any(value is None for value in priorities):
        issues.append(_ambiguous(effects, sorted(effects)))
        return
    max_priority = max(priorities)
    top = [(index, rule) for index, rule in group if _priority_of(rule) == max_priority]
    top_effects = _indexes_with_effect(top)
    if len(top_effects) > 1:
        issues.append(_ambiguous(top_effects, sorted(top_effects)))


def check_conflicts(rules, issues):
    groups = {}
    for index, rule in enumerate(rules):
        groups.setdefault(_rule_key(rule), []).append((index, rule))
    for key in sorted(groups):
        _check_group(groups[key], issues)
    return issues
