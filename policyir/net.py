import ipaddress


class CidrError(ValueError):
    pass


def parse_cidr(value):
    if not isinstance(value, str):
        raise CidrError("cidr must be a string")
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise CidrError(str(exc)) from exc


def parse_cidr_list(values):
    return [parse_cidr(value) for value in values]


def parse_ip(value):
    if not isinstance(value, str):
        raise CidrError("ip must be a string")
    try:
        return ipaddress.ip_address(value)
    except ValueError as exc:
        raise CidrError(str(exc)) from exc


def ip_in_network(ip, network):
    if isinstance(network, str):
        network = parse_cidr(network)
    if not hasattr(ip, "version"):
        ip = parse_ip(ip)
    if ip.version != network.version:
        return False
    return ip in network
