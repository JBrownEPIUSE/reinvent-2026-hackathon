"""Drill-down: when a node or edge is clicked, collect deep detail, fingerprint it, and only ask Ergo
again if the fingerprint changed since the last analysis (Cache hit = no Bedrock call).
"""
import hashlib
import json
import os
import time

import boto3

VOLATILE = {"ResponseMetadata", "LastUpdateTime", "LastModified", "UpdatedAt", "RequestId"}


def strip(o):
    """Drop volatile keys so the fingerprint only moves on real configuration change."""
    if isinstance(o, dict):
        return {k: strip(v) for k, v in o.items() if k not in VOLATILE}
    if isinstance(o, list):
        return [strip(v) for v in o]
    return o


def fingerprint(detail):
    return hashlib.sha256(json.dumps(strip(detail), sort_keys=True, default=str).encode()).hexdigest()[:16]


def _safe(fn):
    try:
        return fn()
    except Exception as e:  # noqa: BLE001
        return {"error": f"{type(e).__name__}: {e}"[:300]}


def collect_node(s, nid, data=None):
    """Deep, resource-specific describe calls. `s` is a scanner.Scanner. Falls back to scan data."""
    ec2 = s.c("ec2")
    if nid.startswith("i-"):
        inst = ec2.describe_instances(InstanceIds=[nid])["Reservations"][0]["Instances"][0]
        return {"instance": {k: inst.get(k) for k in ("InstanceType", "State", "PrivateIpAddress", "PublicIpAddress", "SubnetId",
                                                         "VpcId", "IamInstanceProfile", "MetadataOptions", "Platform", "ImageId",
                                                         "BlockDeviceMappings", "Tags")},
                "security_groups": _safe(lambda: ec2.describe_security_groups(GroupIds=[g["GroupId"] for g in inst["SecurityGroups"]])["SecurityGroups"]),
                "route_table": _safe(lambda: ec2.describe_route_tables(Filters=[{"Name": "association.subnet-id", "Values": [inst["SubnetId"]]}])["RouteTables"])}
    if nid.startswith("sg-"):
        return {"security_group": ec2.describe_security_groups(GroupIds=[nid])["SecurityGroups"][0],
                "attached_enis": _safe(lambda: [{"id": n["NetworkInterfaceId"], "desc": n.get("Description"), "type": n.get("InterfaceType"),
                                                 "instance": (n.get("Attachment") or {}).get("InstanceId")}
                                                for n in ec2.describe_network_interfaces(Filters=[{"Name": "group-id", "Values": [nid]}])["NetworkInterfaces"][:25]])}
    if nid.startswith("vpc-"):
        f = [{"Name": "vpc-id", "Values": [nid]}]
        return {"route_tables": _safe(lambda: [{"id": r["RouteTableId"], "routes": r["Routes"], "subnets": [a.get("SubnetId") for a in r["Associations"]]}
                                               for r in ec2.describe_route_tables(Filters=f)["RouteTables"]]),
                "nacls": _safe(lambda: [{"id": n["NetworkAclId"], "entries": n["Entries"]} for n in ec2.describe_network_acls(Filters=f)["NetworkAcls"]]),
                "endpoints": _safe(lambda: [{"service": e["ServiceName"], "type": e["VpcEndpointType"]} for e in ec2.describe_vpc_endpoints(Filters=f)["VpcEndpoints"]]),
                "flow_logs": _safe(lambda: ec2.describe_flow_logs(Filters=[{"Name": "resource-id", "Values": [nid]}])["FlowLogs"])}
    if nid.startswith("nat-"):
        return {"nat": ec2.describe_nat_gateways(NatGatewayIds=[nid])["NatGateways"][0]}
    if nid.startswith("igw-"):
        return {"igw": ec2.describe_internet_gateways(InternetGatewayIds=[nid])["InternetGateways"][0]}
    if nid.startswith("lb:"):
        elb = s.c("elbv2")
        lb = elb.describe_load_balancers(Names=[nid[3:]])["LoadBalancers"][0]
        listeners = elb.describe_listeners(LoadBalancerArn=lb["LoadBalancerArn"])["Listeners"]
        return {"lb": {k: lb.get(k) for k in ("Scheme", "Type", "SecurityGroups", "AvailabilityZones", "IpAddressType")},
                "listeners": [{"port": li["Port"], "protocol": li["Protocol"], "ssl_policy": li.get("SslPolicy"),
                               "rules": _safe(lambda li=li: [{"conditions": r["Conditions"], "actions": r["Actions"]}
                                                             for r in elb.describe_rules(ListenerArn=li["ListenerArn"])["Rules"][:10]])}
                              for li in listeners],
                "targets": _safe(lambda: [{"tg": tg["TargetGroupName"], "port": tg.get("Port"), "protocol": tg.get("Protocol"),
                                           "health": [{"id": t["Target"]["Id"], "state": t["TargetHealth"]["State"]}
                                                      for t in elb.describe_target_health(TargetGroupArn=tg["TargetGroupArn"])["TargetHealthDescriptions"]]}
                                          for tg in elb.describe_target_groups(LoadBalancerArn=lb["LoadBalancerArn"])["TargetGroups"][:5]])}
    if nid.startswith("rds:"):
        d = s.c("rds").describe_db_instances(DBInstanceIdentifier=nid[4:])["DBInstances"][0]
        return {"db": {k: d.get(k) for k in ("Engine", "EngineVersion", "DBInstanceClass", "PubliclyAccessible", "StorageEncrypted", "MultiAZ",
                                             "BackupRetentionPeriod", "DeletionProtection", "IAMDatabaseAuthenticationEnabled", "AutoMinorVersionUpgrade",
                                             "Endpoint", "VpcSecurityGroups", "PerformanceInsightsEnabled")},
                "security_groups": _safe(lambda: ec2.describe_security_groups(GroupIds=[g["VpcSecurityGroupId"] for g in d["VpcSecurityGroups"]])["SecurityGroups"])}
    if nid.startswith("lambda:"):
        lam = s.c("lambda")
        cfg = lam.get_function_configuration(FunctionName=nid[7:])
        return {"config": {k: cfg.get(k) for k in ("Runtime", "Role", "MemorySize", "Timeout", "VpcConfig", "Architectures", "TracingConfig",
                                                   "DeadLetterConfig", "Layers")},
                "env_var_names": sorted((cfg.get("Environment") or {}).get("Variables", {}).keys()),  # names only, never values
                "resource_policy": _safe(lambda: json.loads(lam.get_policy(FunctionName=nid[7:])["Policy"])),
                "urls": _safe(lambda: lam.list_function_url_configs(FunctionName=nid[7:])["FunctionUrlConfigs"])}
    if nid.startswith("eks:"):
        c = s.c("eks").describe_cluster(name=nid[4:])["cluster"]
        return {"cluster": {k: c.get(k) for k in ("version", "resourcesVpcConfig", "logging", "encryptionConfig", "accessConfig")}}
    return {"scan_data": data}


NODE_ASK = """Deep-dive this ONE resource using the DETAIL below (fresh describe calls) and its known findings.
Markdown, under 350 words:
## What it is (role in this environment)
## Traffic in / out (what can reach it, what it reaches, per SGs/routes/targets)
## What's wrong (bullet per problem: **problem**, a one-line roast, the fix)
## Exact fix (AWS CLI and/or Terraform snippet)"""

EDGE_ASK = """Deep-dive this ONE traffic flow between two resources using DETAIL for both ends.
Markdown, under 350 words:
## Is this flow real? (evidence: SG rules, routes, LB targets, names; say 'unproven' if so)
## How it's allowed (exact SG rule / route / listener that permits it)
## Path security (public exposure, TLS, least privilege)
## Roast (2 lines, specific)
## Fix (concrete; CLI/Terraform if useful)"""


class Cache:
    """DynamoDB-backed when CACHE_TABLE is set, else in-memory (tests / local runs)."""

    def __init__(self, table=None):
        self.table = table if table is not None else os.environ.get("CACHE_TABLE")
        self.mem = {}
        self._t = boto3.resource("dynamodb").Table(self.table) if self.table else None

    def get(self, key):
        if self._t is None:
            return self.mem.get(key)
        return self._t.get_item(Key={"pk": key}).get("Item")

    def put(self, key, item):
        item = {**item, "pk": key, "ttl": int(time.time()) + 7 * 86400}
        if self._t is None:
            self.mem[key] = item
        else:
            self._t.put_item(Item=item)


def inspect_cached(key, collect, analyze, cache, force=False):
    """Core rule: collect (cheap) -> fingerprint -> reuse analysis unless config changed (expensive LLM call)."""
    detail = collect()
    fp = fingerprint(detail)
    prev = cache.get(key)
    if prev and prev.get("fingerprint") == fp and not force:
        return {"markdown": prev["markdown"], "cached": True, "changed": False, "fingerprint": fp, "analyzed_at": prev.get("analyzed_at")}
    md = analyze(detail)
    now = int(time.time())
    cache.put(key, {"fingerprint": fp, "markdown": md, "analyzed_at": now})
    return {"markdown": md, "cached": False, "changed": bool(prev), "previous_fingerprint": (prev or {}).get("fingerprint"),
            "fingerprint": fp, "analyzed_at": now}
