"""Lambda Function URL entry point.

GET  /           -> chat UI (static HTML, no secrets in it)
POST /api/scan   -> scan account, run rules, ask Ergo -> {roast, report, drawio, findings, score}
POST /api/chat   -> follow-up chat with Ergo (stateless: browser sends history + context)
API routes require the shared token (x-ergo-token header), stored as an SSM SecureString.
"""
import base64
import hmac
import json
import os
import pathlib
import time

import boto3

import brain
import drawio
import drill
import rules
import scope
from scanner import Scanner

HTML = (pathlib.Path(__file__).parent / "index.html").read_text()
_token = None
_cache = None
_account = None


def cache():
    global _cache
    if _cache is None:
        _cache = drill.Cache()
    return _cache


def account():
    global _account
    if _account is None:
        _account = boto3.client("sts").get_caller_identity()["Account"]
    return _account


def log(**kw):
    print(json.dumps({"ts": time.time(), **kw}, default=str))


def token():
    global _token
    if _token is None:
        _token = boto3.client("ssm").get_parameter(Name=os.environ["TOKEN_PARAM"], WithDecryption=True)["Parameter"]["Value"]
    return _token


def resp(code, body, ctype="application/json"):
    return {"statusCode": code, "headers": {"content-type": ctype, "cache-control": "no-store",
                                            "x-content-type-options": "nosniff", "referrer-policy": "no-referrer"},
            "body": body if isinstance(body, str) else json.dumps(body, default=str)}


def run_scan(region=None, vpc=None):
    t0 = time.time()
    inv = scope.to_vpc(Scanner(region=region).run(), vpc)
    t1 = time.time()
    findings = rules.evaluate(inv)
    sc = rules.score(findings)
    nodes = drawio.nodes_from_inventory(inv)
    node_ids = [n["id"] for n in nodes]
    ai = brain.analyze(inv, findings, node_ids, sc)
    t2 = time.time()
    ids = set(node_ids)
    seen, all_edges = set(), []
    for e in drawio.default_edges(inv) + ai["edges"]:  # only edges between real nodes; LLM can't invent resources
        k = (e["from"], e["to"])
        if e["from"] in ids and e["to"] in ids and e["from"] != e["to"] and k not in seen:
            seen.add(k)
            all_edges.append(e)
    xml = drawio.build(inv, findings, ai["edges"], title=f"Ergo's Roast Map — {vpc or inv.get('account')} {inv.get('region')} — score {sc}/100")
    errors = {k: v["error"] for k, v in inv.items() if isinstance(v, dict) and "error" in v}
    log(event="scan", vpc=vpc, account=inv.get("account"), region=inv.get("region"), findings=len(findings), score=sc,
        scan_s=round(t1 - t0, 1), llm_s=round(t2 - t1, 1), usage=ai.get("usage"), stop=ai.get("stop"), collector_errors=errors)
    return {"account": inv.get("account"), "vpc": vpc, "region": inv.get("region"), "score": sc, "findings": findings,
            "roast": ai["roast"], "report": ai["report"], "drawio": xml, "collector_errors": errors,
            "nodes": node_details(nodes, findings, all_edges), "edges": all_edges}


def node_details(nodes, findings, edges):
    """Per-node info for the clickable diagram: raw scan data, findings, neighbours."""
    out = {n["id"]: {"label": n["label"], "lane": n["lane"], "data": n.get("data"), "findings": [], "links": []} for n in nodes}
    for f in findings:
        if f["resource"] in out:
            out[f["resource"]]["findings"].append(f)
    for e in edges:
        for a, b, d in ((e["from"], e["to"], "→"), (e["to"], e["from"], "←")):
            if a in out and b in out:
                out[a]["links"].append(f"{d} {b} {e.get('label', '')}".strip())
    return out


def run_inspect(body):
    s = Scanner(region=body.get("region") or None)
    kind = body.get("kind")
    findings = body.get("findings") or []
    if kind == "node":
        nid = str(body["id"])
        key = f"{account()}#{s.region}#node#{nid}"
        collect = lambda: drill.collect_node(s, nid, body.get("data"))  # noqa: E731
        analyze = lambda d: brain.deep(drill.NODE_ASK, {"id": nid, "findings": findings, "detail": d})  # noqa: E731
    elif kind == "edge":
        a, b = str(body["from"]), str(body["to"])
        key = f"{account()}#{s.region}#edge#{a}>{b}"
        collect = lambda: {"from": {"id": a, **drill.collect_node(s, a, body.get("from_data"))},  # noqa: E731
                           "to": {"id": b, **drill.collect_node(s, b, body.get("to_data"))}, "label": body.get("label")}
        analyze = lambda d: brain.deep(drill.EDGE_ASK, {"flow": f"{a} -> {b} ({body.get('label', '')})", "findings": findings, "detail": d})  # noqa: E731
    else:
        return resp(400, {"error": "kind must be node or edge"})
    t0 = time.time()
    out = drill.inspect_cached(key, collect, analyze, cache(), force=bool(body.get("force")))
    log(event="inspect", key=key, cached=out["cached"], changed=out["changed"], s=round(time.time() - t0, 1))
    return resp(200, out)


def lambda_handler(event, context):
    http = event.get("requestContext", {}).get("http", {})
    method, path = http.get("method", "GET"), event.get("rawPath", "/")
    if method == "GET" and path in ("/", "/index.html"):
        return resp(200, HTML, "text/html; charset=utf-8")
    if method == "GET" and path == "/health":
        return resp(200, {"ok": True, "model": brain.MODEL_ID})
    if not path.startswith("/api/"):
        return resp(404, {"error": "not found"})

    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    if not hmac.compare_digest(headers.get("x-ergo-token", ""), token()):
        log(event="auth_denied", path=path, ip=http.get("sourceIp"))
        return resp(401, {"error": "Wrong token. Even your auth is misconfigured."})
    raw = event.get("body") or "{}"
    if event.get("isBase64Encoded"):
        raw = base64.b64decode(raw).decode()
    try:
        body = json.loads(raw)
    except json.JSONDecodeError:
        return resp(400, {"error": "invalid JSON"})
    try:
        if method == "POST" and path == "/api/scan":
            return resp(200, run_scan(body.get("region") or None, body.get("vpc") or os.environ.get("DEFAULT_VPC") or None))
        if method == "POST" and path == "/api/vpcs":
            s = Scanner(region=body.get("region") or None)
            inv = {"network": s.vpcs(), "ec2": s.ec2(), "rds": s.rds(), "load_balancers": s.load_balancers(), "lambda": s.lambdas()}
            return resp(200, {"vpcs": scope.vpc_choices(inv)})
        if method == "POST" and path == "/api/inspect":
            return run_inspect(body)
        if method == "POST" and path == "/api/chat":
            return resp(200, brain.chat(body.get("history") or [], body.get("context") or ""))
    except Exception as e:  # noqa: BLE001 - surface to UI, full detail to logs
        log(event="error", path=path, error=repr(e))
        return resp(500, {"error": f"{type(e).__name__}: {e}"[:500]})
    return resp(404, {"error": "not found"})
