"""Deterministic best-practice checks over a scanner Inventory -> list of Findings.

Findings ground the LLM: Ergo roasts and explains, but the facts come from here.
Finding = {"sev", "pillar", "resource", "title", "fix"}; resource is a diagram node id.
"""
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
RISKY_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "Postgres", 1433: "MSSQL", 27017: "MongoDB",
               6379: "Redis", 9200: "Elasticsearch", 5601: "Kibana", 11211: "Memcached"}
DEPRECATED_RUNTIMES = {"python2.7", "python3.6", "python3.7", "python3.8", "nodejs", "nodejs4.3", "nodejs6.10",
                       "nodejs8.10", "nodejs10.x", "nodejs12.x", "nodejs14.x", "nodejs16.x", "java8", "go1.x",
                       "ruby2.5", "ruby2.7", "dotnetcore2.1", "dotnetcore3.1", "dotnet5.0", "dotnet6"}


def _ok(v):
    """True when a collector returned real data (not an {"error": ...} dict)."""
    return not (isinstance(v, dict) and "error" in v)


def _f(out, sev, pillar, resource, title, fix):
    out.append({"sev": sev, "pillar": pillar, "resource": resource, "title": title, "fix": fix})


def check_network(inv, out):
    sgs = inv.get("security_groups") or []
    if _ok(sgs):
        for g in sgs:
            for r in g.get("world_ingress", []):
                lo, hi = r.get("from"), r.get("to")
                if r.get("proto") == "-1" or lo is None:
                    _f(out, "CRITICAL", "security", g["id"], f"SG {g['name']} allows ALL traffic from the internet",
                       "Remove the 0.0.0.0/0 all-traffic rule; allow only required ports from known CIDRs or SGs.")
                    continue
                hit = [f"{svc} ({port})" for port, svc in RISKY_PORTS.items() if lo <= port <= hi]
                if hit:  # one finding per rule, not one per port: a 0-65535 range is one mistake
                    _f(out, "CRITICAL", "security", g["id"],
                       f"SG {g['name']} exposes {', '.join(hit)} to 0.0.0.0/0" + (f" (ports {lo}-{hi})" if lo != hi else ""),
                       "Use SSM Session Manager instead of SSH/RDP; keep databases in private subnets reachable only from app SGs.")
    net = inv.get("network") or {}
    if _ok(net):
        for v in net.get("vpcs", []):
            if not v.get("flow_logs"):
                _f(out, "MEDIUM", "observability", v["id"], f"VPC {v.get('name') or v['id']} has no flow logs",
                   "Enable VPC Flow Logs to CloudWatch Logs or S3 (with retention).")
        nats = net.get("nat_gateways", [])
        if nats:
            _f(out, "LOW", "cost", nats[0]["id"], f"{len(nats)} NAT gateway(s) at ~$32/mo each + $0.045/GB processed",
               "Use VPC gateway endpoints for S3/DynamoDB and interface endpoints for AWS APIs; consolidate NATs in non-prod.")
        idle = [e for e in net.get("eips", []) if not e.get("attached")]
        if idle:
            _f(out, "LOW", "cost", "internet", f"{len(idle)} unattached Elastic IP(s) billing for nothing",
               "Release unattached Elastic IPs.")


def check_compute(inv, out):
    ec2 = inv.get("ec2") or {}
    if _ok(ec2):
        insts = ec2.get("instances", [])
        for i in insts:
            if i.get("imds_tokens") != "required":
                _f(out, "MEDIUM", "security", i["id"], f"EC2 {i.get('name') or i['id']} allows IMDSv1",
                   "Set HttpTokens=required (IMDSv2) to block SSRF credential theft.")
            if i.get("public_ip"):
                _f(out, "MEDIUM", "security", i["id"], f"EC2 {i.get('name') or i['id']} has a public IP",
                   "Put instances in private subnets behind an ALB; use SSM for admin access.")
        running = [i for i in insts if i.get("state") == "running"]
        if len(running) >= 2 and len({i.get("az") for i in running}) == 1:
            _f(out, "MEDIUM", "resilience", running[0]["id"], "All running EC2 instances are in a single AZ",
               "Spread instances across at least 2 AZs with an Auto Scaling group.")
        if ec2.get("ebs_encryption_by_default") is False:
            _f(out, "MEDIUM", "security", "account", "EBS encryption by default is OFF",
               "Enable EBS encryption by default for the region.")
        if ec2.get("volumes_unattached"):
            _f(out, "LOW", "cost", "account", f"{len(ec2['volumes_unattached'])} unattached EBS volume(s)",
               "Snapshot and delete unattached EBS volumes.")
    lams = inv.get("lambda") or []
    if _ok(lams):
        for fn in lams:
            if fn.get("runtime") in DEPRECATED_RUNTIMES:
                _f(out, "MEDIUM", "security", f"lambda:{fn['name']}", f"Lambda {fn['name']} runs deprecated {fn['runtime']}",
                   "Upgrade to a supported runtime (e.g. python3.13 / nodejs22.x).")
            if isinstance(fn.get("url_auth"), list) and "NONE" in fn["url_auth"]:
                _f(out, "MEDIUM", "security", f"lambda:{fn['name']}", f"Lambda {fn['name']} has a public unauthenticated Function URL",
                   "Use AWS_IAM auth, CloudFront + OAC, or validate a secret in the handler.")
    cont = inv.get("containers") or {}
    if _ok(cont):
        for c in cont.get("eks_clusters", []):
            if c.get("public_endpoint") and "0.0.0.0/0" in (c.get("public_cidrs") or []):
                _f(out, "HIGH", "security", f"eks:{c['name']}", f"EKS {c['name']} API endpoint is public to the world",
                   "Restrict publicAccessCidrs or switch to a private endpoint.")


def check_edge(inv, out):
    lbs = inv.get("load_balancers") or []
    if _ok(lbs):
        for lb in lbs:
            for li in lb.get("listeners", []):
                if li.get("protocol") == "HTTP" and li.get("default_action") != "redirect":
                    _f(out, "MEDIUM", "security", f"lb:{lb['name']}", f"LB {lb['name']} serves plain HTTP on :{li['port']}",
                       "Add an HTTPS listener with an ACM cert and redirect HTTP->HTTPS.")
    cfs = inv.get("cloudfront") or []
    if _ok(cfs):
        for d in cfs:
            if d.get("viewer_protocol") == "allow-all":
                _f(out, "MEDIUM", "security", f"cf:{d['id']}", f"CloudFront {d['id']} allows plain HTTP",
                   "Set ViewerProtocolPolicy to redirect-to-https.")
            if not d.get("waf"):
                _f(out, "LOW", "security", f"cf:{d['id']}", f"CloudFront {d['id']} has no WAF",
                   "Attach an AWS WAF web ACL with managed rule groups.")


def check_data(inv, out):
    s3 = inv.get("s3") or []
    if _ok(s3):
        for b in s3:
            if b.get("policy_public"):
                _f(out, "CRITICAL", "security", f"s3:{b['name']}", f"S3 bucket {b['name']} is PUBLIC via bucket policy",
                   "Remove public principals; serve content via CloudFront with Origin Access Control.")
            elif b.get("public_access_block") is False:
                _f(out, "HIGH", "security", f"s3:{b['name']}", f"S3 bucket {b['name']} lacks a full Block Public Access config",
                   "Enable all four Block Public Access settings (and at account level).")
            if b.get("versioning") is False:
                _f(out, "LOW", "resilience", f"s3:{b['name']}", f"S3 bucket {b['name']} has versioning off",
                   "Enable versioning + lifecycle rules for noncurrent versions.")
    rds = inv.get("rds") or []
    if _ok(rds):
        for d in rds:
            r = f"rds:{d['id']}"
            if d.get("public"):
                _f(out, "CRITICAL", "security", r, f"RDS {d['id']} is publicly accessible", "Set PubliclyAccessible=false; private subnets only.")
            if d.get("encrypted") is False:
                _f(out, "HIGH", "security", r, f"RDS {d['id']} storage is unencrypted", "Snapshot, copy with KMS encryption, restore.")
            if d.get("multi_az") is False:
                _f(out, "MEDIUM", "resilience", r, f"RDS {d['id']} is single-AZ", "Enable Multi-AZ for production databases.")
            if not d.get("backup_days"):
                _f(out, "HIGH", "resilience", r, f"RDS {d['id']} has automated backups disabled", "Set backup retention to >= 7 days.")
            if d.get("deletion_protection") is False:
                _f(out, "LOW", "resilience", r, f"RDS {d['id']} has no deletion protection", "Enable deletion protection.")
    ddb = inv.get("dynamodb") or []
    if _ok(ddb):
        for t in ddb:
            if t.get("pitr") is False:
                _f(out, "MEDIUM", "resilience", f"ddb:{t['name']}", f"DynamoDB {t['name']} has no point-in-time recovery", "Enable PITR.")
    secrets = inv.get("secrets") or []
    if _ok(secrets):
        norot = [s for s in secrets if not s.get("rotation")]
        if norot:
            _f(out, "LOW", "security", "secrets", f"{len(norot)} secret(s) without rotation", "Enable Secrets Manager rotation where supported.")


def check_iam_governance(inv, out):
    iam = inv.get("iam") or {}
    if _ok(iam) and iam:
        if not iam.get("root_mfa"):
            _f(out, "CRITICAL", "security", "iam", "Root account has no MFA", "Enable hardware/virtual MFA on root today.")
        if iam.get("root_access_keys"):
            _f(out, "CRITICAL", "security", "iam", "Root account has access keys", "Delete root access keys; use IAM roles.")
        if not iam.get("password_policy"):
            _f(out, "MEDIUM", "security", "iam", "No IAM password policy", "Set a password policy, or better, move humans to IAM Identity Center.")
        for u in iam.get("users", []):
            if u.get("console") and not u.get("mfa"):
                _f(out, "HIGH", "security", "iam", f"IAM user {u['name']} has console access without MFA", "Enforce MFA or move to Identity Center.")
            old = [a for a in u.get("key_ages_days", []) if a > 90]
            if old:
                _f(out, "MEDIUM", "security", "iam", f"IAM user {u['name']} has access key(s) {max(old)} days old",
                   "Rotate keys or replace long-lived keys with roles / Identity Center.")
        adm = iam.get("admin_access") or {}
        if _ok(adm) and (adm.get("users") or adm.get("groups")):
            _f(out, "MEDIUM", "security", "iam", f"AdministratorAccess attached to users/groups: {(adm.get('users') or []) + (adm.get('groups') or [])}",
               "Use least-privilege policies and Identity Center permission sets; reserve admin for break-glass.")
    gov = inv.get("governance") or {}
    ct = gov.get("cloudtrail")
    if isinstance(ct, list) and not any(t.get("logging") for t in ct):
        _f(out, "CRITICAL", "observability", "cloudtrail", "No active CloudTrail trail", "Create a multi-region org/account trail to S3 with log validation.")
    if gov.get("guardduty") is False:
        _f(out, "HIGH", "security", "guardduty", "GuardDuty is not enabled", "Enable GuardDuty in every region.")
    if gov.get("config") is False:
        _f(out, "MEDIUM", "observability", "config", "AWS Config is not recording", "Enable AWS Config recorder + conformance packs.")
    if gov.get("securityhub") is False:
        _f(out, "LOW", "security", "securityhub", "Security Hub is not enabled", "Enable Security Hub with AWS Foundational Best Practices.")
    if gov.get("alarm_count") == 0:
        _f(out, "MEDIUM", "observability", "account", "Zero CloudWatch alarms in this region", "Alarm on errors, latency, 5xx, billing and root logins.")


def evaluate(inv):
    out = []
    for check in (check_network, check_compute, check_edge, check_data, check_iam_governance):
        check(inv, out)
    out.sort(key=lambda f: SEV_ORDER[f["sev"]])
    return out


def score(findings):
    """0-100 'competence score'. Starts at 100, docked per finding."""
    penalty = {"CRITICAL": 15, "HIGH": 8, "MEDIUM": 3, "LOW": 1, "INFO": 0}
    return max(0, 100 - sum(penalty[f["sev"]] for f in findings))
