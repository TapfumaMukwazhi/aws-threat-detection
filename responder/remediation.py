"""Remediation: undo dangerous changes automatically."""


def close_open_admin_ports(ec2, group_id, findings):
    """Revoke each world-open SSH/RDP rule that was just added. Returns a list of actions taken."""
    actions = []
    done = set()
    for f in findings:
        for cidr in f["cidrs"]:
            key = (f["protocol"], f["from_port"], f["to_port"], cidr)
            if key in done:
                continue  # one rule can cover both 22 and 3389 (e.g. a wide port range)
            done.add(key)

            permission = {"IpProtocol": f["protocol"]}
            if f["protocol"] != "-1":
                permission["FromPort"] = f["from_port"]
                permission["ToPort"] = f["to_port"]
            if ":" in cidr:
                permission["Ipv6Ranges"] = [{"CidrIpv6": cidr}]
            else:
                permission["IpRanges"] = [{"CidrIp": cidr}]

            try:
                ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=[permission])
                ports = "all ports" if f["protocol"] == "-1" else f"ports {f['from_port']}-{f['to_port']}"
                actions.append(f"REMEDIATED: revoked {f['protocol']} {ports} from {cidr} on {group_id}")
            except Exception as error:
                actions.append(f"REMEDIATION FAILED on {group_id}: {error}")
    return actions
