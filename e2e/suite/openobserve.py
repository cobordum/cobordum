"""Export one turn as OTLP JSON and protobuf, then read both back by SQL."""

import json
import secrets
import time

from . import OPENOBSERVE, PASSWORD, USER, agent, check, eventually, request, secret, sign_up, text


def stored(stream, trace_id):
    now = time.time_ns() // 1000
    query = {"sql": f"SELECT * FROM \"{stream}\" WHERE trace_id = '{trace_id}'",
             "start_time": now - 600_000_000, "end_time": now + 60_000_000, "from": 0, "size": 100}
    status, _, body = request(OPENOBSERVE + "/_search?type=traces", {"query": query}, basic=(USER, PASSWORD))
    return json.loads(body)["hits"] if status == 200 else []


def export(api, org, encoding, password):
    """Each project gets its own exporter, stream and caller trace ID."""
    name = "e2e_" + secrets.token_hex(4)
    created = api.call("createProject", {"name": name}, **org)
    project = {**org, "projectID": created.get("project", created)["id"]}
    api.call("createOtelExporter", {
        "name": name, "endpoint": OPENOBSERVE + "/v1/traces", "encoding": encoding,
        "sample_percent": 100, "headers": {"stream-name": name}, "auth_kind": "basic",
        "auth_options": {"username": USER}, "credential_secret_id": secret(api, project, name, password),
    }, **project)
    scope = {**project, "agentID": agent(api, project, name)}
    trace_id, parent = secrets.token_hex(16), secrets.token_hex(8)
    turn = api.call("createAgentInput", {**text("private-prompt-canary"), "sync": True}, **scope,
                    headers={"traceparent": f"00-{trace_id}-{parent}-01"})["turn_summary"]["turn_id"]
    group = api.call("getTurnTrace", turnID=turn, **scope)["resourceSpans"][0]
    spans = [span for part in group["scopeSpans"] for span in part["spans"]]
    check(spans and all(span["traceId"] == trace_id for span in spans), "turn lost the caller's trace")
    return name, trace_id, spans


def run(spec):
    api, project = sign_up(spec, "telemetry")
    org = {"orgID": project["orgID"]}
    denied, denied_trace, _ = export(api, org, "json", "wrong-password")
    for encoding in ("json", "protobuf"):
        stream, trace_id, spans = export(api, org, encoding, PASSWORD)
        expected = {s["spanId"]: (s["name"], s.get("parentSpanId", ""), int(s["startTimeUnixNano"]),
                                  int(s["endTimeUnixNano"])) for s in spans}
        rows = eventually(f"{len(expected)} {encoding} spans",
                          lambda: (r := stored(stream, trace_id)) and len(r) >= len(expected) and r)
        actual = {r["span_id"]: (r["operation_name"], r.get("reference_parent_span_id", ""),
                                 r["start_time"], r["end_time"]) for r in rows}
        check(actual == expected, f"{encoding} export differs from the turn trace\n{actual}\n{expected}")
        check("private-prompt-canary" not in json.dumps(rows), f"{encoding} export contains prompt text")
    check(not stored(denied, denied_trace), "stored a trace sent with a wrong password")
