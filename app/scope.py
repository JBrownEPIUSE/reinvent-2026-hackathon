"""Scope an Inventory down to one VPC (demo mode).

Keeps: resources inside the VPC + account-wide guardrails (IAM, governance) that apply to it.
Drops: regional/global services that don't live in a VPC (S3, DynamoDB, CloudFront, API GW, Secrets).
"""
DROP = ("s3", "dynamodb", "cloudfront", "apis", "secrets")


def _in(items, vpc, key="vpc"):
    return [x for x in items if x.get(key) == vpc] if isinstance(items, list) else items


def to_vpc(inv, vpc):
    if not vpc:
        return inv
    out = {k: v for k, v in inv.items() if k not in DROP}
    out["scope"] = {"vpc": vpc}
    net = inv.get("network")
    if isinstance(net, dict) and "error" not in net:
        out["network"] = {
            "vpcs": [v for v in net.get("vpcs", []) if v["id"] == vpc],
            "subnets": _in(net.get("subnets", []), vpc),
            "nat_gateways": _in(net.get("nat_gateways", []), vpc),
            "igws": [i for i in net.get("igws", []) if vpc in i.get("vpcs", [])],
            "eips": net.get("eips", []),
        }
    out["security_groups"] = _in(inv.get("security_groups"), vpc)
    ec2 = inv.get("ec2")
    if isinstance(ec2, dict) and "error" not in ec2:
        out["ec2"] = {**ec2, "instances": _in(ec2.get("instances", []), vpc)}
    out["lambda"] = _in(inv.get("lambda"), vpc)
    out["load_balancers"] = _in(inv.get("load_balancers"), vpc)
    out["rds"] = _in(inv.get("rds"), vpc)
    cont = inv.get("containers")
    if isinstance(cont, dict) and "error" not in cont:
        out["containers"] = {"ecs_clusters": [], "eks_clusters": _in(cont.get("eks_clusters", []), vpc)}
    return out


def vpc_choices(inv):
    """[{id, name, cidr, default, resources}] for the UI picker, busiest first."""
    net = inv.get("network") if isinstance(inv.get("network"), dict) else {}
    ec2 = inv.get("ec2") if isinstance(inv.get("ec2"), dict) else {}
    out = []
    for v in net.get("vpcs", []):
        n = sum(1 for x in ec2.get("instances", []) if x.get("vpc") == v["id"])
        n += sum(1 for x in (inv.get("rds") or []) if isinstance(x, dict) and x.get("vpc") == v["id"])
        n += sum(1 for x in (inv.get("load_balancers") or []) if isinstance(x, dict) and x.get("vpc") == v["id"])
        n += sum(1 for x in (inv.get("lambda") or []) if isinstance(x, dict) and x.get("vpc") == v["id"])
        out.append({"id": v["id"], "name": v.get("name"), "cidr": v["cidr"], "default": v.get("default"), "resources": n})
    return sorted(out, key=lambda x: -x["resources"])
