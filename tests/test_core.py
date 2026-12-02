import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))

import brain  # noqa: E402
import drawio  # noqa: E402
import rules  # noqa: E402

BAD = {
    "account": "123456789012", "region": "us-east-1",
    "security_groups": [{"id": "sg-1", "name": "web", "vpc": "vpc-1", "world_ingress": [{"proto": "tcp", "from": 22, "to": 22}]}],
    "network": {"vpcs": [{"id": "vpc-1", "cidr": "10.0.0.0/16", "default": True, "flow_logs": False}],
                "nat_gateways": [], "igws": [{"id": "igw-1", "vpcs": ["vpc-1"]}], "eips": [], "subnets": []},
    "ec2": {"instances": [{"id": "i-1", "name": "web", "type": "t3.micro", "state": "running", "public_ip": "1.2.3.4",
                           "az": "us-east-1a", "imds_tokens": "optional"}],
            "ebs_encryption_by_default": False, "volumes_unattached": []},
    "s3": [{"name": "leaky", "public_access_block": False, "policy_public": True, "versioning": False}],
    "rds": [{"id": "db1", "engine": "mysql 8", "public": True, "encrypted": False, "multi_az": False,
             "backup_days": 0, "deletion_protection": False}],
    "load_balancers": [{"name": "alb", "type": "application", "scheme": "internet-facing",
                        "listeners": [{"port": 80, "protocol": "HTTP", "default_action": "forward"}], "targets": ["i-1"]}],
    "iam": {"root_mfa": False, "root_access_keys": True, "password_policy": False, "users": [], "admin_access": {}},
    "governance": {"cloudtrail": [], "guardduty": False, "config": False, "securityhub": False, "alarm_count": 0},
}


def titles(fs):
    return " | ".join(f["title"] for f in fs)


def test_bad_account_gets_the_classics():
    fs = rules.evaluate(BAD)
    t = titles(fs)
    for needle in ("SSH (22)", "IMDSv1", "PUBLIC via bucket policy", "RDS db1 is publicly accessible",
                   "Root account has no MFA", "No active CloudTrail", "plain HTTP", "GuardDuty"):
        assert needle in t, needle
    assert fs[0]["sev"] == "CRITICAL"  # sorted worst first
    assert rules.score(fs) == 0


def test_wide_port_range_is_one_finding_not_ten():
    inv = {"security_groups": [{"id": "sg-9", "name": "lw", "world_ingress": [{"proto": "tcp", "from": 0, "to": 65535}]}]}
    fs = [f for f in rules.evaluate(inv) if f["resource"] == "sg-9"]
    assert len(fs) == 1 and "SSH (22)" in fs[0]["title"] and "Redis" in fs[0]["title"]


def test_collector_errors_never_crash_or_create_findings():
    inv = {k: {"error": "AccessDenied"} for k in BAD if k not in ("account", "region")}
    assert rules.evaluate(inv) == []


def test_clean_account_scores_high():
    inv = {"security_groups": [], "governance": {"cloudtrail": [{"logging": True}], "guardduty": True, "config": True,
                                                "securityhub": True, "alarm_count": 3},
           "iam": {"root_mfa": True, "password_policy": True, "users": [], "admin_access": {}}}
    assert rules.score(rules.evaluate(inv)) == 100


def test_drawio_is_valid_xml_and_flags_bad_nodes():
    fs = rules.evaluate(BAD)
    xml = drawio.build(BAD, fs, [{"from": "i-1", "to": "rds:db1", "label": "3306"}, {"from": "i-1", "to": "made-up", "label": "x"}])
    root = ET.fromstring(xml)
    objs = {o.get("resource"): o for o in root.iter("UserObject")}
    assert "#f8cecc" in objs["rds:db1"].find("mxCell").get("style")       # critical -> red
    assert "FIX:" in objs["rds:db1"].get("tooltip")
    assert "\n" in objs["rds:db1"].get("label")                            # newlines survive XML round trip
    edges = [c for c in root.iter("mxCell") if c.get("edge") == "1"]
    labels = {c.get("value") for c in edges}
    assert "3306" in labels and "x" not in labels                          # LLM can't invent nodes
    assert "target" in labels                                              # LB -> instance inferred


def test_drawio_caps_lanes():
    inv = {"s3": [{"name": f"b{i}"} for i in range(40)]}
    root = ET.fromstring(drawio.build(inv, []))
    assert any("more" in (c.get("value") or "") for c in root.iter("mxCell"))


def test_parse_edges_tolerates_junk():
    text = 'sure!\n{"from":"a","to":"b","label":"x"},\nnot json\n{"from":"a"}\n{bad'
    assert brain.parse_edges(text) == [{"from": "a", "to": "b", "label": "x"}]


def test_scope_to_vpc_keeps_vpc_resources_and_guardrails_only():
    import scope
    inv = {**BAD, "rds": BAD["rds"] + [{"id": "other", "vpc": "vpc-2"}]}
    inv["rds"][0] = {**inv["rds"][0], "vpc": "vpc-1"}
    inv["ec2"] = {**BAD["ec2"], "instances": [{**BAD["ec2"]["instances"][0], "vpc": "vpc-1"}, {"id": "i-2", "vpc": "vpc-2"}]}
    out = scope.to_vpc(inv, "vpc-1")
    assert [d["id"] for d in out["rds"]] == ["db1"]
    assert [i["id"] for i in out["ec2"]["instances"]] == ["i-1"]
    assert "s3" not in out and out["iam"] == BAD["iam"] and out["governance"] == BAD["governance"]
    assert scope.to_vpc(inv, None) is inv


def test_drill_cache_skips_llm_until_config_changes():
    import drill
    cache, calls, cfg = drill.Cache(table=""), [], {"port": 22, "ResponseMetadata": {"RequestId": "a"}}
    analyze = lambda d: calls.append(d) or f"analysis {len(calls)}"  # noqa: E731
    r1 = drill.inspect_cached("k", lambda: dict(cfg), analyze, cache)
    cfg["ResponseMetadata"] = {"RequestId": "b"}                       # volatile noise -> still a cache hit
    r2 = drill.inspect_cached("k", lambda: dict(cfg), analyze, cache)
    cfg["port"] = 3389                                                  # real change -> re-analyze
    r3 = drill.inspect_cached("k", lambda: dict(cfg), analyze, cache)
    assert (r1["cached"], r2["cached"], r3["cached"]) == (False, True, False)
    assert r3["changed"] and r3["markdown"] == "analysis 2" and len(calls) == 2
