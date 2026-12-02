"""Build a draw.io (mxGraph) XML diagram from an Inventory + Findings + LLM-proposed edges.

Nodes are deterministic (from the scan); Ergo only proposes traffic edges between known node ids.
Nodes are colored by worst finding severity; tooltips carry the fixes.
"""
from xml.sax.saxutils import quoteattr

from rules import SEV_ORDER

def qa(s):
    """XML attribute quoting that preserves newlines (raw \\n would be normalized to spaces)."""
    return quoteattr(str(s), {"\n": "&#10;"})


LANES = ["Internet", "Edge", "Network", "Compute", "Data", "Security & Ops"]
LANE_CAP = 14
W, H, GAP_Y, LANE_W, TOP = 170, 50, 18, 210, 60
FILL = {"CRITICAL": "#f8cecc", "HIGH": "#f8cecc", "MEDIUM": "#ffe6cc", "LOW": "#fff2cc", None: "#d5e8d4"}
STROKE = {"CRITICAL": "#b85450", "HIGH": "#b85450", "MEDIUM": "#d79b00", "LOW": "#d6b656", None: "#82b366"}


def nodes_from_inventory(inv):
    """Return [{id, label, lane}] for every resource worth drawing."""
    n = []

    def add(i, label, lane, data=None):
        n.append({"id": i, "label": label, "lane": lane, "data": data})

    add("internet", "🌍 Internet", "Internet")
    net = inv.get("network") if isinstance(inv.get("network"), dict) and "error" not in inv.get("network", {}) else {}
    for d in _list(inv.get("cloudfront")):
        add(f"cf:{d['id']}", f"CloudFront\n{d['domain']}", "Edge", d)
    for lb in _list(inv.get("load_balancers")):
        add(f"lb:{lb['name']}", f"{lb['type'].upper()} LB\n{lb['name']} ({lb['scheme']})", "Edge", lb)
    apis = inv.get("apis") or {}
    for a in _list(apis.get("rest")) + _list(apis.get("http")):
        add(f"api:{a['id']}", f"API GW\n{a['name']}", "Edge", a)
    for i in net.get("igws", []):
        add(i["id"], f"IGW\n{i['id']}", "Network", i)
    for v in net.get("vpcs", []):
        add(v["id"], f"VPC {v.get('name') or ''}\n{v['id']} {v['cidr']}{' (default)' if v.get('default') else ''}", "Network", v)
    for x in net.get("nat_gateways", []):
        add(x["id"], f"NAT GW\n{x['id']}", "Network", x)
    for g in _list(inv.get("security_groups")):
        if g.get("world_ingress"):
            add(g["id"], f"SG (open!)\n{g['name']}", "Network", g)
    ec2 = inv.get("ec2") if isinstance(inv.get("ec2"), dict) else {}
    for i in ec2.get("instances", []):
        add(i["id"], f"EC2 {i.get('name') or ''}\n{i['id']} {i['type']}", "Compute", i)
    for f in _list(inv.get("lambda")):
        add(f"lambda:{f['name']}", f"λ {f['name']}\n{f.get('runtime')}", "Compute", f)
    cont = inv.get("containers") if isinstance(inv.get("containers"), dict) else {}
    for c in _list(cont.get("ecs_clusters")):
        add(f"ecs:{c}", f"ECS\n{c}", "Compute", {"cluster": c})
    for c in _list(cont.get("eks_clusters")):
        add(f"eks:{c['name']}", f"EKS\n{c['name']} v{c.get('version')}", "Compute", c)
    for d in _list(inv.get("rds")):
        add(f"rds:{d['id']}", f"RDS\n{d['id']} ({d['engine']})", "Data", d)
    for t in _list(inv.get("dynamodb")):
        add(f"ddb:{t['name']}", f"DynamoDB\n{t['name']}", "Data", t)
    for b in _list(inv.get("s3")):
        add(f"s3:{b['name']}", f"S3\n{b['name']}", "Data", b)
    add("secrets", "Secrets Manager", "Data", inv.get("secrets"))
    for i, label in (("account", f"Account {inv.get('account', '')}\n{inv.get('region', '')}"), ("iam", "IAM"),
                     ("cloudtrail", "CloudTrail"), ("guardduty", "GuardDuty"), ("config", "AWS Config"),
                     ("securityhub", "Security Hub")):
        add(i, label, "Security & Ops", inv.get("iam") if i == "iam" else (inv.get("governance") or {}).get(i, {"account": inv.get("account"), "region": inv.get("region")}) if i != "account" else {"account": inv.get("account"), "region": inv.get("region"), "ec2": {k: v for k, v in (inv.get("ec2") or {}).items() if k != "instances"} if isinstance(inv.get("ec2"), dict) else None})
    return n


def _list(v):
    return v if isinstance(v, list) else []


def default_edges(inv):
    """Edges we can infer without an LLM: internet-facing entry points and LB targets."""
    e = []
    for d in _list(inv.get("cloudfront")):
        e.append({"from": "internet", "to": f"cf:{d['id']}", "label": d.get("viewer_protocol", "")})
    for lb in _list(inv.get("load_balancers")):
        if lb.get("scheme") == "internet-facing":
            e.append({"from": "internet", "to": f"lb:{lb['name']}", "label": ",".join(f"{li['protocol']}:{li['port']}" for li in lb.get("listeners", []))})
        for t in lb.get("targets", []):
            e.append({"from": f"lb:{lb['name']}", "to": t, "label": "target"})
    ec2 = inv.get("ec2") if isinstance(inv.get("ec2"), dict) else {}
    for i in ec2.get("instances", []):
        if i.get("public_ip"):
            e.append({"from": "internet", "to": i["id"], "label": "public IP"})
    for f in _list(inv.get("lambda")):
        if isinstance(f.get("url_auth"), list) and f["url_auth"]:
            e.append({"from": "internet", "to": f"lambda:{f['name']}", "label": f"Function URL ({f['url_auth'][0]})"})
    return e


def build(inv, findings, extra_edges=None, title="Ergo's Roast Map"):
    nodes = nodes_from_inventory(inv)
    worst, tips = {}, {}
    for f in findings:
        r = f["resource"]
        if r not in worst or SEV_ORDER[f["sev"]] < SEV_ORDER[worst[r]]:
            worst[r] = f["sev"]
        tips.setdefault(r, []).append(f"[{f['sev']}] {f['title']} -> FIX: {f['fix']}")

    cells, ids, per_lane = [], set(), {lane: 0 for lane in LANES}
    overflow = {lane: 0 for lane in LANES}
    for li, lane in enumerate(LANES):
        x = 20 + li * LANE_W
        cells.append(f'<mxCell id="lane{li}" value={qa(lane)} style="swimlane;fillColor=#dae8fc;strokeColor=#6c8ebf;fontStyle=1;" '
                     f'vertex="1" parent="1"><mxGeometry x="{x - 10}" y="{TOP - 30}" width="{LANE_W - 10}" '
                     f'height="{30 + (LANE_CAP + 1) * (H + GAP_Y)}" as="geometry"/></mxCell>')
    for node in nodes:
        lane = node["lane"]
        if per_lane[lane] >= LANE_CAP:
            overflow[lane] += 1
            continue
        idx = per_lane[lane]
        per_lane[lane] += 1
        sev = worst.get(node["id"])
        cid = f"n{len(ids)}"
        ids.add(node["id"])
        node["cid"] = cid
        label = node["label"] + (f"\n⚠ {len(tips[node['id']])} issue(s)" if node["id"] in tips else "")
        tip = "\n".join(tips.get(node["id"], ["No findings. Suspiciously competent."]))
        x, y = 20 + LANES.index(lane) * LANE_W, TOP + 10 + idx * (H + GAP_Y)
        cells.append(f'<UserObject id="{cid}" label={qa(label)} tooltip={qa(tip)} resource={qa(node["id"])}>'
                     f'<mxCell style="rounded=1;whiteSpace=wrap;html=0;fontSize=10;fillColor={FILL[sev]};strokeColor={STROKE[sev]};'
                     f'{"strokeWidth=3;" if sev in ("CRITICAL", "HIGH") else ""}" vertex="1" parent="1">'
                     f'<mxGeometry x="{x}" y="{y}" width="{W}" height="{H}" as="geometry"/></mxCell></UserObject>')
    for lane, extra in overflow.items():
        if extra:
            x, y = 20 + LANES.index(lane) * LANE_W, TOP + 10 + LANE_CAP * (H + GAP_Y)
            cells.append(f'<mxCell id="ov{LANES.index(lane)}" value="+{extra} more" style="text;fontStyle=2;" vertex="1" parent="1">'
                         f'<mxGeometry x="{x}" y="{y}" width="{W}" height="{H}" as="geometry"/></mxCell>')

    by_res = {n["id"]: n.get("cid") for n in nodes if n.get("cid")}
    seen = set()
    for i, e in enumerate((default_edges(inv) + list(extra_edges or []))):
        s, t = by_res.get(e.get("from")), by_res.get(e.get("to"))
        if not s or not t or s == t or (s, t) in seen:
            continue  # drop edges to unknown/overflowed nodes: the LLM does not get to invent resources
        seen.add((s, t))
        cells.append(f'<mxCell id="e{i}" value={qa(str(e.get("label", ""))[:40])} style="endArrow=classic;html=0;fontSize=9;'
                     f'edgeStyle=orthogonalEdgeStyle;curved=1;" edge="1" parent="1" source="{s}" target="{t}">'
                     f'<mxGeometry relative="1" as="geometry"/></mxCell>')

    top = "\n".join(f"{k + 1}. [{f['sev']}] {f['title']} → {f['fix']}" for k, f in enumerate(findings[:12])) or "Nothing to fix. Who are you?"
    fy = TOP + (LANE_CAP + 2) * (H + GAP_Y)
    cells.append(f'<mxCell id="fixes" value={qa("TOP FIXES\n" + top)} style="text;align=left;verticalAlign=top;whiteSpace=wrap;'
                 f'fontSize=11;fillColor=#f5f5f5;strokeColor=#666666;spacing=8;" vertex="1" parent="1">'
                 f'<mxGeometry x="10" y="{fy}" width="{len(LANES) * LANE_W}" height="{40 + 18 * min(len(findings), 12)}" as="geometry"/></mxCell>')
    cells.append(f'<mxCell id="title" value={qa(title)} style="text;fontSize=20;fontStyle=1;" vertex="1" parent="1">'
                 f'<mxGeometry x="10" y="0" width="600" height="28" as="geometry"/></mxCell>')
    body = "".join(cells)
    return (f'<mxfile host="ergo-roaster"><diagram id="roast" name={qa(title)}><mxGraphModel grid="1" gridSize="10">'
            f'<root><mxCell id="0"/><mxCell id="1" parent="0"/>{body}</root></mxGraphModel></diagram></mxfile>')
