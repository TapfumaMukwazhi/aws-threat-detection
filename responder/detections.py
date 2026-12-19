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

    permissions = list(_items(params, "ipPermissions"))

    # Legacy/simplified API form: the rule is sent as TOP-LEVEL fields instead of
    # inside ipPermissions (e.g. Go SDK: CidrIp/FromPort/ToPort/IpProtocol).
    # Found by Stratus Red Team - without this, the attack slipped past detection.
    if params.get("cidrIp") or params.get("cidrIpv6"):
        legacy = {
            "ipProtocol": params.get("ipProtocol"),
            "fromPort": params.get("fromPort"),
            "toPort": params.get("toPort"),
        }
        if params.get("cidrIp"):
            legacy["ipRanges"] = {"items": [{"cidrIp": params["cidrIp"]}]}
        if params.get("cidrIpv6"):
            legacy["ipv6Ranges"] = {"items": [{"cidrIpv6": params["cidrIpv6"]}]}
        permissions.append(legacy)

    for perm in permissions:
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
