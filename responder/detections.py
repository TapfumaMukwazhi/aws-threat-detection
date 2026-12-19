"""Detection logic: decide whether a CloudTrail event is dangerous."""

RISKY_PORTS = {22: "SSH", 3389: "RDP"}
OPEN_TO_WORLD = {"0.0.0.0/0", "::/0"}


def _items(container, key):
    """CloudTrail wraps lists as {"items": [...]}; return the list (or [])."""
    return (container.get(key) or {}).get("items", [])


def find_open_admin_ports(detail):
    """Return one finding per SSH/RDP port opened to the whole internet."""
    findings = []
    params = detail.get("requestParameters") or {}

    for perm in _items(params, "ipPermissions"):
        protocol = str(perm.get("ipProtocol"))
        from_port = perm.get("fromPort")
        to_port = perm.get("toPort")
        cidrs = [r.get("cidrIp") for r in _items(perm, "ipRanges")]
        cidrs += [r.get("cidrIpv6") for r in _items(perm, "ipv6Ranges")]
        open_cidrs = sorted(OPEN_TO_WORLD.intersection(cidrs))
        if not open_cidrs:
            continue

        for port, service in RISKY_PORTS.items():
            all_traffic = protocol == "-1"
            in_range = from_port is not None and to_port is not None and from_port <= port <= to_port
            if all_traffic or (protocol == "tcp" and in_range):
                findings.append({
                    "port": port,
                    "service": service,
                    "cidrs": open_cidrs,
                    "protocol": protocol,
                    "from_port": from_port,
                    "to_port": to_port,
                })
    return findings
