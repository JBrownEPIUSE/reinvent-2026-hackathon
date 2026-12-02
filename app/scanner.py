"""Inventory collector: read-only describe/list calls against one region + global services.

Every collector is isolated: a failure (AccessDenied, throttling, service not enabled)
is recorded as {"error": ...} and never aborts the scan.
"""
import concurrent.futures as cf
import datetime as dt
import os

import boto3
from botocore.config import Config

CFG = Config(retries={"max_attempts": 4, "mode": "adaptive"}, connect_timeout=5, read_timeout=30)
CAP = int(os.environ.get("SCAN_CAP", "60"))  # max items per resource type (bounds cost + prompt size)


def _err(e):
    return {"error": f"{type(e).__name__}: {e}"[:300]}


def _tags(tag_list):
    return {t.get("Key"): t.get("Value") for t in (tag_list or [])}


def _pages(client, op, key, **kw):
    out = []
    for page in client.get_paginator(op).paginate(**kw):
        out.extend(page.get(key, []))
        if len(out) >= CAP:
            break
    return out[:CAP]


class Scanner:
    def __init__(self, region=None, session=None):
        self.session = session or boto3.Session()
        self.region = region or self.session.region_name or "us-east-1"

    def c(self, svc, region=None):
        return self.session.client(svc, region_name=region or self.region, config=CFG)

    # ---------- network ----------
    def vpcs(self):
        ec2 = self.c("ec2")
        flow = {f["ResourceId"] for f in ec2.describe_flow_logs().get("FlowLogs", [])}
        vpcs = [{"id": v["VpcId"], "cidr": v["CidrBlock"], "default": v.get("IsDefault", False),
                 "name": _tags(v.get("Tags")).get("Name"), "flow_logs": v["VpcId"] in flow}
                for v in ec2.describe_vpcs()["Vpcs"]]
        subnets = [{"id": s["SubnetId"], "vpc": s["VpcId"], "az": s["AvailabilityZone"],
                    "public_ip_on_launch": s.get("MapPublicIpOnLaunch", False)}
                   for s in _pages(ec2, "describe_subnets", "Subnets")]
        nats = [{"id": n["NatGatewayId"], "vpc": n.get("VpcId"), "subnet": n.get("SubnetId"), "state": n["State"]}
                for n in _pages(ec2, "describe_nat_gateways", "NatGateways") if n["State"] != "deleted"]
        igws = [{"id": i["InternetGatewayId"], "vpcs": [a["VpcId"] for a in i.get("Attachments", [])]}
                for i in ec2.describe_internet_gateways()["InternetGateways"]]
        eips = [{"ip": a.get("PublicIp"), "attached": bool(a.get("AssociationId"))}
                for a in ec2.describe_addresses()["Addresses"]]
        return {"vpcs": vpcs, "subnets": subnets, "nat_gateways": nats, "igws": igws, "eips": eips}

    def security_groups(self):
        out = []
        for g in _pages(self.c("ec2"), "describe_security_groups", "SecurityGroups"):
            world = []
            for p in g.get("IpPermissions", []):
                cidrs = [r["CidrIp"] for r in p.get("IpRanges", [])] + [r["CidrIpv6"] for r in p.get("Ipv6Ranges", [])]
                if any(c in ("0.0.0.0/0", "::/0") for c in cidrs):
                    world.append({"proto": p.get("IpProtocol"), "from": p.get("FromPort"), "to": p.get("ToPort")})
            out.append({"id": g["GroupId"], "name": g["GroupName"], "vpc": g.get("VpcId"), "world_ingress": world})
        return out

    # ---------- compute ----------
    def ec2(self):
        ec2 = self.c("ec2")
        out = []
        for r in _pages(ec2, "describe_instances", "Reservations"):
            for i in r["Instances"]:
                if i["State"]["Name"] == "terminated":
                    continue
                out.append({"id": i["InstanceId"], "name": _tags(i.get("Tags")).get("Name"), "type": i["InstanceType"],
                            "state": i["State"]["Name"], "public_ip": i.get("PublicIpAddress"), "vpc": i.get("VpcId"),
                            "subnet": i.get("SubnetId"), "az": i.get("Placement", {}).get("AvailabilityZone"),
                            "sgs": [s["GroupId"] for s in i.get("SecurityGroups", [])],
                            "instance_profile": bool(i.get("IamInstanceProfile")),
                            "imds_tokens": i.get("MetadataOptions", {}).get("HttpTokens")})
        vols = _pages(ec2, "describe_volumes", "Volumes")
        ebs_default = ec2.get_ebs_encryption_by_default().get("EbsEncryptionByDefault")
        return {"instances": out, "ebs_encryption_by_default": ebs_default,
                "volumes_unencrypted": sum(1 for v in vols if not v.get("Encrypted")),
                "volumes_unattached": [v["VolumeId"] for v in vols if v["State"] == "available"]}

    def lambdas(self):
        lam = self.c("lambda")
        fns = _pages(lam, "list_functions", "Functions")

        def one(f):
            d = {"name": f["FunctionName"], "runtime": f.get("Runtime") or f.get("PackageType"),
                 "memory": f.get("MemorySize"), "timeout": f.get("Timeout"), "vpc": (f.get("VpcConfig") or {}).get("VpcId") or None}
            try:
                urls = lam.list_function_url_configs(FunctionName=f["FunctionName"]).get("FunctionUrlConfigs", [])
                d["url_auth"] = [u["AuthType"] for u in urls]
            except Exception as e:  # noqa: BLE001
                d["url_auth"] = _err(e)
            return d

        with cf.ThreadPoolExecutor(8) as ex:
            return list(ex.map(one, fns))

    def containers(self):
        out = {}
        ecs = self.c("ecs")
        out["ecs_clusters"] = [a.split("/")[-1] for a in _pages(ecs, "list_clusters", "clusterArns")]
        eks = self.c("eks")
        clusters = []
        for name in _pages(eks, "list_clusters", "clusters"):
            c = eks.describe_cluster(name=name)["cluster"]
            vc = c.get("resourcesVpcConfig", {})
            clusters.append({"name": name, "version": c.get("version"), "public_endpoint": vc.get("endpointPublicAccess"),
                             "public_cidrs": vc.get("publicAccessCidrs"), "vpc": vc.get("vpcId")})
        out["eks_clusters"] = clusters
        return out

    # ---------- edge ----------
    def load_balancers(self):
        elb = self.c("elbv2")
        lbs = _pages(elb, "describe_load_balancers", "LoadBalancers")

        def one(lb):
            d = {"name": lb["LoadBalancerName"], "type": lb["Type"], "scheme": lb["Scheme"], "vpc": lb.get("VpcId"),
                 "sgs": lb.get("SecurityGroups", [])}
            try:
                d["listeners"] = [{"port": li["Port"], "protocol": li["Protocol"],
                                   "default_action": (li.get("DefaultActions") or [{}])[0].get("Type")}
                                  for li in elb.describe_listeners(LoadBalancerArn=lb["LoadBalancerArn"])["Listeners"]]
                tgs = elb.describe_target_groups(LoadBalancerArn=lb["LoadBalancerArn"])["TargetGroups"]
                targets = []
                for tg in tgs[:5]:
                    th = elb.describe_target_health(TargetGroupArn=tg["TargetGroupArn"])["TargetHealthDescriptions"]
                    targets += [t["Target"]["Id"] for t in th]
                d["targets"] = targets[:20]
            except Exception as e:  # noqa: BLE001
                d["listeners_error"] = _err(e)
            return d

        with cf.ThreadPoolExecutor(6) as ex:
            return list(ex.map(one, lbs))

    def apis(self):
        out = {"rest": [], "http": []}
        try:
            out["rest"] = [{"id": a["id"], "name": a["name"], "endpoint": (a.get("endpointConfiguration") or {}).get("types")}
                           for a in _pages(self.c("apigateway"), "get_rest_apis", "items")]
        except Exception as e:  # noqa: BLE001
            out["rest"] = _err(e)
        try:
            out["http"] = [{"id": a["ApiId"], "name": a["Name"], "protocol": a.get("ProtocolType")}
                           for a in self.c("apigatewayv2").get_apis().get("Items", [])[:CAP]]
        except Exception as e:  # noqa: BLE001
            out["http"] = _err(e)
        return out

    def cloudfront(self):
        items = (self.c("cloudfront", "us-east-1").list_distributions().get("DistributionList", {}) or {}).get("Items", [])
        return [{"id": d["Id"], "domain": d["DomainName"], "waf": bool(d.get("WebACLId")),
                 "viewer_protocol": d["DefaultCacheBehavior"].get("ViewerProtocolPolicy"),
                 "origins": [o["DomainName"] for o in d["Origins"]["Items"]]} for d in items[:CAP]]

    # ---------- data ----------
    def s3(self):
        s3 = self.c("s3")
        buckets = s3.list_buckets().get("Buckets", [])[:CAP]

        def one(b):
            n = b["Name"]
            d = {"name": n}
            try:
                cfg = s3.get_public_access_block(Bucket=n)["PublicAccessBlockConfiguration"]
                d["public_access_block"] = all(cfg.values())
            except Exception as e:  # noqa: BLE001
                d["public_access_block"] = False if "NoSuchPublicAccessBlock" in str(e) else None
            try:
                d["policy_public"] = s3.get_bucket_policy_status(Bucket=n)["PolicyStatus"]["IsPublic"]
            except Exception:  # noqa: BLE001
                d["policy_public"] = False
            try:
                d["versioning"] = s3.get_bucket_versioning(Bucket=n).get("Status") == "Enabled"
            except Exception:  # noqa: BLE001
                d["versioning"] = None
            return d

        with cf.ThreadPoolExecutor(10) as ex:
            return list(ex.map(one, buckets))

    def rds(self):
        return [{"id": d["DBInstanceIdentifier"], "engine": f'{d["Engine"]} {d.get("EngineVersion")}',
                 "public": d.get("PubliclyAccessible"), "encrypted": d.get("StorageEncrypted"),
                 "multi_az": d.get("MultiAZ"), "backup_days": d.get("BackupRetentionPeriod"),
                 "deletion_protection": d.get("DeletionProtection"), "vpc": (d.get("DBSubnetGroup") or {}).get("VpcId")}
                for d in _pages(self.c("rds"), "describe_db_instances", "DBInstances")]

    def dynamodb(self):
        ddb = self.c("dynamodb")
        names = _pages(ddb, "list_tables", "TableNames")

        def one(n):
            try:
                pitr = ddb.describe_continuous_backups(TableName=n)["ContinuousBackupsDescription"]
                return {"name": n, "pitr": pitr.get("PointInTimeRecoveryDescription", {}).get("PointInTimeRecoveryStatus") == "ENABLED"}
            except Exception as e:  # noqa: BLE001
                return {"name": n, "pitr": None, **_err(e)}

        with cf.ThreadPoolExecutor(8) as ex:
            return list(ex.map(one, names))

    def secrets(self):
        s = _pages(self.c("secretsmanager"), "list_secrets", "SecretList")
        return [{"name": x["Name"], "rotation": bool(x.get("RotationEnabled"))} for x in s]

    # ---------- security / ops ----------
    def iam(self):
        iam = self.c("iam", "us-east-1")
        summary = iam.get_account_summary()["SummaryMap"]
        try:
            iam.get_account_password_policy()
            pw = True
        except Exception:  # noqa: BLE001
            pw = False
        now = dt.datetime.now(dt.timezone.utc)
        users = _pages(iam, "list_users", "Users")

        def one(u):
            n = u["UserName"]
            d = {"name": n}
            try:
                d["mfa"] = bool(iam.list_mfa_devices(UserName=n)["MFADevices"])
                try:
                    iam.get_login_profile(UserName=n)
                    d["console"] = True
                except Exception:  # noqa: BLE001
                    d["console"] = False
                keys = iam.list_access_keys(UserName=n)["AccessKeyMetadata"]
                d["key_ages_days"] = [(now - k["CreateDate"]).days for k in keys if k["Status"] == "Active"]
            except Exception as e:  # noqa: BLE001
                d.update(_err(e))
            return d

        with cf.ThreadPoolExecutor(8) as ex:
            users_out = list(ex.map(one, users))
        try:
            admins = iam.list_entities_for_policy(PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
            admin = {"users": [x["UserName"] for x in admins.get("PolicyUsers", [])],
                     "roles": [x["RoleName"] for x in admins.get("PolicyRoles", [])][:30],
                     "groups": [x["GroupName"] for x in admins.get("PolicyGroups", [])]}
        except Exception as e:  # noqa: BLE001
            admin = _err(e)
        return {"root_mfa": bool(summary.get("AccountMFAEnabled")), "root_access_keys": bool(summary.get("AccountAccessKeysPresent")),
                "password_policy": pw, "users": users_out, "admin_access": admin, "role_count": summary.get("Roles")}

    def governance(self):
        out = {}
        try:
            ct = self.c("cloudtrail")
            trails = ct.describe_trails().get("trailList", [])
            out["cloudtrail"] = [{"name": t["Name"], "multi_region": t.get("IsMultiRegionTrail"),
                                  "logging": ct.get_trail_status(Name=t["TrailARN"]).get("IsLogging")} for t in trails]
        except Exception as e:  # noqa: BLE001
            out["cloudtrail"] = _err(e)
        try:
            out["guardduty"] = bool(self.c("guardduty").list_detectors().get("DetectorIds"))
        except Exception as e:  # noqa: BLE001
            out["guardduty"] = _err(e)
        try:
            st = self.c("config").describe_configuration_recorder_status().get("ConfigurationRecordersStatus", [])
            out["config"] = any(s.get("recording") for s in st)
        except Exception as e:  # noqa: BLE001
            out["config"] = _err(e)
        try:
            self.c("securityhub").describe_hub()
            out["securityhub"] = True
        except Exception as e:  # noqa: BLE001
            out["securityhub"] = False if "not subscribed" in str(e).lower() or "InvalidAccess" in str(e) else _err(e)
        try:
            out["alarm_count"] = len(_pages(self.c("cloudwatch"), "describe_alarms", "MetricAlarms"))
        except Exception as e:  # noqa: BLE001
            out["alarm_count"] = _err(e)
        return out

    def run(self):
        jobs = {"network": self.vpcs, "security_groups": self.security_groups, "ec2": self.ec2, "lambda": self.lambdas,
                "containers": self.containers, "load_balancers": self.load_balancers, "apis": self.apis,
                "cloudfront": self.cloudfront, "s3": self.s3, "rds": self.rds, "dynamodb": self.dynamodb,
                "secrets": self.secrets, "iam": self.iam, "governance": self.governance}
        inv = {"region": self.region}
        try:
            inv["account"] = self.c("sts").get_caller_identity()["Account"]
        except Exception as e:  # noqa: BLE001
            inv["account"] = _err(e)
        with cf.ThreadPoolExecutor(len(jobs)) as ex:
            futs = {k: ex.submit(fn) for k, fn in jobs.items()}
            for k, f in futs.items():
                try:
                    inv[k] = f.result()
                except Exception as e:  # noqa: BLE001
                    inv[k] = _err(e)
        return inv
