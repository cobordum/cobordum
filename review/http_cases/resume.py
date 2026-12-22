"""Find paused runs, exercise claims and check receipt publication under failure."""
import contextlib
import http.client
import json
import sqlite3
import time

from . import check


def check_run_listing(api, project, other_id, report):
    operation = "listOpenFactoryRuns"
    other = {**project, "projectID": other_id}
    check(api.call(operation, **other) == {"data": [], "next_cursor": None}, "foreign run visible")
    pending = api.call(operation, query={"status": "paused_on_gate"}, **project)
    check(len(pending["data"]) == 1 and pending["next_cursor"] is None, "lost paused run")
    row = pending["data"][0]
    check(row["run_id"] == report["run_id"] and row["factory_name"] == report["factory_name"],
          "wrong run found after lost response")
    all_runs = api.call(operation, **project)
    check(len(all_runs["data"]) == 3 and all_runs["next_cursor"] is None, "unexpected run count")
    seen = []
    query = {"limit": 1}
    for i in range(len(all_runs["data"])):
        page = api.call(operation, query=query, **project)
        check(len(page["data"]) == 1, "wrong page size")
        seen.extend(page["data"])
        cursor = page["next_cursor"]
        if i == 0:
            check(cursor, "missing cursor")
            api.expect(400, operation, query={"cursor": cursor}, **other)
            api.expect(400, operation, query={"cursor": cursor, "status": "completed"}, **project)
        check(bool(cursor) == (i + 1 < len(all_runs["data"])), "wrong page boundary")
        query["cursor"] = cursor
    check(seen == all_runs["data"] and len({r["run_id"] for r in seen}) == len(seen),
          "duplicate or missing run")
    for invalid in ({"limit": 0}, {"limit": 101}, {"status": "unknown"}, {"cursor": "bad"}):
        api.expect(400, operation, query=invalid, **project)


def check_claim_rollback(api, at_gate, decision, paused):
    if api.database is None:
        return
    check(api.database.is_file(), "missing disposable database")
    with contextlib.closing(sqlite3.connect(api.database, isolation_level=None)) as db:
        db.execute("""CREATE TRIGGER reject_claim BEFORE INSERT ON audit_entries
                      WHEN NEW.action = 'open_factory.gate_resolved'
                      BEGIN SELECT RAISE(ABORT, 'simulated audit failure'); END""")
        try:
            api.expect(500, "resumeOpenFactory", decision, **at_gate)
            check(api.call("getOpenFactoryRun", **at_gate) == paused, "claim survived failed audit")
            state, payload = db.execute(
                "SELECT state, payload FROM resources WHERE kind='agent_interaction' AND id=?",
                (decision["interaction_id"],),
            ).fetchone()
            check(state == "open" and json.loads(payload).get("resolution") is None,
                  "resolution survived failed claim")
        finally:
            db.execute("DROP TRIGGER reject_claim")


def check_claim_record(api, at_gate, decision):
    if api.database is None:
        return
    with contextlib.closing(sqlite3.connect(api.database)) as db:
        entries = db.execute(
            "SELECT details FROM audit_entries WHERE action='open_factory.gate_resolved' AND resource_id=?",
            (decision["interaction_id"],),
        ).fetchall()
        check(len(entries) == 1 and json.loads(entries[0][0])["run_id"] == at_gate["runID"],
              "expected a single durable audit record for the successful claim")

@contextlib.contextmanager
def reject_trace_job(api, project, mock):
    """An optional trace write must not consume the worker without its receipt."""
    if api.database is None:
        yield
        return
    exporter = api.call("createOtelExporter", {
        "endpoint": mock + "/v1/traces", "sample_percent": 100,
    }, **project)
    with contextlib.closing(sqlite3.connect(api.database, isolation_level=None)) as db:
        db.execute("""CREATE TRIGGER reject_trace BEFORE INSERT ON resources
                      WHEN NEW.kind = 'otel_export_delivery'
                      BEGIN SELECT RAISE(ABORT, 'simulated trace failure'); END""")
        try:
            yield
        finally:
            db.execute("DROP TRIGGER reject_trace")
            api.call("deleteOtelExporter", exporterID=exporter["id"], **project)


def check_transition_limits(api, provider, project, bundle):
    """Distinguish a decoded zero budget from an unrepresentable request."""
    before = provider.calls
    for operation, options in (("runOpenFactory", {"stage": "spec"}),
                               ("triggerOpenFactory", {"provider": "github", "event": "unmatched"}),
                               ("benchmarkOpenFactory", {"suite": "core-delivery"})):
        for invalid, status in ((0, 400), (2**32, 422)):
            api.expect(status, operation, {"bundle": bundle, "max_transitions": invalid, **options}, **project)
    check(provider.calls == before, "invalid limit reached a model")


def check_benchmark_exhaustion(api, provider, project, bundle):
    request = {"bundle": bundle, "suite": "core-delivery", "max_transitions": 1}
    if api.database is not None:
        # Fail the commit of the first task. The next configuration must
        # never start, even when execution has already reached the limit.
        before = provider.calls
        with contextlib.closing(sqlite3.connect(api.database, isolation_level=None)) as db:
            db.execute("""CREATE TRIGGER reject_failure BEFORE UPDATE ON resources
                          WHEN NEW.kind = 'open_factory_run' AND NEW.state = 'failed'
                          BEGIN SELECT RAISE(ABORT, 'simulated checkpoint failure'); END""")
            try:
                api.expect(500, "benchmarkOpenFactory", request, **project)
                check(provider.calls == before + 3, "continued after a failed checkpoint write")
            finally:
                db.execute("DROP TRIGGER reject_failure")

    before = provider.calls
    exhausted = api.call("benchmarkOpenFactory", request, **project)["report"]["configurations"]
    check(len(exhausted) == 2, "one exhausted task suppressed a configuration")
    for config in exhausted:
        task, = config["tasks"]
        check(task["run_status"] == "failed" and task["error_code"] == "contract_violation"
              and not task["passed"] and task["score"] == 0 and not task.get("scorers")
              and config["total_tasks"] == 1 and config["passed_tasks"] == 0
              and config["mean_score"] == 0 and config["pass_rate"] == 0,
              "exhausted task received credit or lost its failure status")
        saved = api.call("getOpenFactoryRun", runID=task["run_id"], **project)["report"]
        check(saved["status"] == "failed" and saved["error_code"] == task["error_code"],
              "benchmark failed before the failure checkpoint committed")
        # Triage, one model-routed edge and specification. No judges.
        check(task["total_input_tokens"] == config["total_input_tokens"] == 36 and
              task["total_output_tokens"] == config["total_output_tokens"] == 6,
              "failed benchmark omitted stage or router usage")
    check(provider.calls == before + 6, "exhausted task repeated work or called a judge")


def check_factory_schemas(api, report, task, controls):
    """Check all pause-field combinations on otherwise valid wire objects."""
    def validator(name):
        return api.validator({"$ref": f"#/components/schemas/{name}"})

    limit = validator("FactoryTransitionLimit")
    for value in (None, 1, 32, 128, 129, 2**32 - 1):
        check(limit.is_valid(value), f"valid transition budget {value}")
    for value in (-1, 0, 2**32, 1.5, True, "128"):
        check(not limit.is_valid(value), f"invalid transition budget {value}")

    for name, key, sample in (("OpenFactoryRunReport", "status", report),
                              ("FactoryBenchmarkTask", "run_status", task)):
        schema = validator(name)
        base = {k: v for k, v in sample.items() if k not in ("pending_gate", "paused_tool_interaction")}
        for status in ("completed", "paused_on_gate", "paused_on_tool_approval"):
            for gate in (None, report["pending_gate"]):
                for control in (None, *controls):
                    payload = {**base, key: status}
                    if gate:
                        payload["pending_gate"] = gate
                    if control:
                        payload["paused_tool_interaction"] = control
                    expected = ((status == "paused_on_gate") == bool(gate) and
                                (status == "paused_on_tool_approval") == bool(control))
                    check(schema.is_valid(payload) == expected,
                          f"{name} status {status}, gate={bool(gate)}, control={bool(control)}")

        failed = {**base, key: "failed", "error_code": "contract_violation",
                  "final_output": "", "score": 0.0, "passed": False}
        check(schema.is_valid(failed) == (name == "FactoryBenchmarkTask"),
              f"{name} must distinguish a failed task from a run report")
        if name == "FactoryBenchmarkTask":
            check(not schema.is_valid({k: v for k, v in failed.items() if k != "error_code"}),
                  "failure without an error code")
            for change in ({"error_code": "budget_reached"}, {key: "completed"},
                           {"pending_gate": report["pending_gate"]}, {"paused_tool_interaction": controls[0]},
                           {"final_output": "partial"}, {"passed": True}, {"score": 0.1}):
                check(not schema.is_valid({**failed, **change}), f"invalid benchmark failure {change.keys()}")

    progress = validator("OpenFactoryRunProgress")
    for status in ("running", "failed"):
        for code in (None, "contract_violation", "budget_reached", "unrecognized_code"):
            payload = {"run_id": report["run_id"], "revision": 1,
                       "updated_at": "2026-03-01T10:00:00Z", "status": status}
            if code:
                payload["error_code"] = code
            expected = (status == "failed") == bool(code) and code != "unrecognized_code"
            check(progress.is_valid(payload) == expected, f"progress status {status}, code={code}")


def check_disconnect(api, provider, project):
    """Lose the response socket during a real, claimed suffix at the provider."""
    manifest = """schemaVersion: "0.2.0"
name: disconnected
repositories: [{owner: acme, name: demo}]
workerDefaults: {model: sample}
blueprint:
  worker: foreman
  start: {to: plan}
  stages:
    plan:
      worker: foreman
      prompt: Plan
      gates:
        release: {prompt: "Proceed?", outputs: "yes | no"}
      to: deliver
    deliver: {worker: maker, prompt: hold-for-backlog, to: end}
"""
    child = "label" * 17 + "\0"
    manifest = manifest.replace("deliver", json.dumps(child))
    files = {"factory.yaml": manifest, "workers/foreman/worker.md": "---\nworkerRole: foreman\n---\nPlan.",
             "workers/maker/worker.md": "---\nworkerRole: implement\n---\nBuild."}
    before = provider.calls
    report = api.call("runOpenFactory", {"bundle": {"files": files}}, **project)["report"]
    scope = {**project, "runID": report["run_id"]}
    answer = {"interaction_id": report["pending_gate"]["interaction_id"], "answer": "yes"}
    # A heavily escaped answer can exceed Axum's default wire limit.
    # It must reach the gate's choice validator (400), without claiming.
    api.expect(400, "resumeOpenFactory", {**answer, "answer": '"' * (1024 * 1024)}, **scope)
    method, path, _ = api.paths["resumeOpenFactory"]
    provider.waiting.clear()
    provider.release.clear()
    try:
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", api.port, timeout=10)) as conn:
            conn.request(method, "/api/v1" + path.format(**scope), json.dumps(answer), api.headers)
            check(provider.waiting.wait(timeout=10), "provider never received the suffix")
        # No client is left waiting on the original connection.
        check(api.call("getOpenFactoryRun", **scope)["report"]["status"] == "running",
              "claim disappeared after disconnect")
        api.expect(409, "resumeOpenFactory", answer, **scope)
    finally:
        provider.release.set()
    deadline = time.monotonic() + 8
    while True:
        outcome = api.call("getOpenFactoryRun", **scope)["report"]
        if outcome["status"] != "running":
            break
        check(time.monotonic() < deadline, "client disconnect stranded the factory claim")
        time.sleep(0.05)
    check(outcome["status"] == "completed", "disconnected factory did not complete")
    check(api.call("resumeOpenFactory", answer, **scope)["report"] == outcome, "retry changed result")
    check(provider.calls == before + 2, "lost response duplicated provider work")
    last = outcome["stages"][-1]
    check(last["stage"] == child, "agent display name changed stage identity")
    api.call("getAgent", agentID=last["agent_id"], **project)

    # A decoded file at the documented limit still has JSON envelope overhead.
    files["README.md"] = "x" * (2 * 1024 * 1024)
    api.call("validateOpenFactory", {"bundle": {"files": files}}, **project)
    files["README.md"] += "x"
    api.expect(400, "validateOpenFactory", {"bundle": {"files": files}}, **project)
