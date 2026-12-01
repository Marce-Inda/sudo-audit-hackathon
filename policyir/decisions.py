import ipaddress

from .net import ip_in_network
from .versioning import policy_version


def _resolved_order(rules):
    order = []
    for index, rule in enumerate(rules):
        priority = rule.get("priority")
        if priority is None:
            order.append(((1, 0, index), index))
        else:
            order.append(((0, -priority, index), index))
    order.sort()
    return [index for _, index in order]


def _mismatch(rule, request):
    protocols = rule.get("protocols")
    if protocols is not None and request["protocol"] not in protocols:
        return "protocol_miss"
    ports = rule.get("ports")
    if ports is not None and request["port"] not in ports:
        return "port_miss"
    destination = rule.get("destination")
    if destination is None:
        return None
    cidr = destination.get("cidr")
    if cidr is not None and not ip_in_network(request["ip"], cidr):
        return "cidr_miss"
    cidr_except = destination.get("cidrExcept")
    if cidr_except is not None:
        excluded_networks = cidr_except if isinstance(cidr_except, list) else [cidr_except]
        for excluded in excluded_networks:
            if ip_in_network(request["ip"], excluded):
                return "cidr_excluded"
    return None


def _result(policy, request, decision, reason, trace):
    metadata = policy["metadata"]
    version = {"name": metadata["name"], "version": policy_version(policy)}
    if "revision" in metadata:
        version["revision"] = metadata["revision"]
    return {
        "decision": decision,
        "would_deny": decision == "deny",
        "trace": trace,
        "mode": policy["spec"]["mode"],
        "policy": version,
        "reason": reason,
        "request": request,
        "determinism": "static",
    }


def decide(policy, request):
    for field in ("protocol", "port", "ip"):
        if field not in request:
            raise ValueError(f"request missing {field}")
    protocol = request["protocol"]
    if protocol not in ("tcp", "udp"):
        raise ValueError(f"invalid protocol: {protocol!r}")
    port = request["port"]
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError(f"invalid port: {port!r}")
    if not isinstance(request["ip"], str):
        raise ValueError(f"invalid ip: {request['ip']!r}")
    try:
        ip_obj = ipaddress.ip_address(request["ip"])
    except (ValueError, TypeError):
        raise ValueError(f"invalid ip: {request['ip']!r}")
    request = {"protocol": protocol, "port": port, "ip": ip_obj}
    trace = []
    for index in _resolved_order(policy["spec"]["rules"]):
        rule = policy["spec"]["rules"][index]
        mismatch = _mismatch(rule, request)
        trace.append({"rule_index": index, "matched": mismatch is None, "reason": mismatch or "matched"})
        if mismatch is None:
            return _result(
                policy,
                request,
                rule["effect"],
                {"rule_index": index, "rule_effect": rule["effect"]},
                trace,
            )
    return _result(
        policy,
        request,
        policy["spec"]["defaultAction"],
        {"default_action": policy["spec"]["defaultAction"]},
        trace,
    )
