"""Replay HTTP contract checks on an isolated local server and scripted model."""

import argparse
import base64
import contextlib
import http.client
import json
import os
import re
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlencode

import yaml
from jsonschema import Draft202012Validator, FormatChecker
from openapi_spec_validator import OpenAPIV31SpecValidator

from http_cases import HttpError, Upload, check
from http_cases.identity import check_identity
from http_cases.history import check_history
from http_cases.resume import (check_transition_limits, check_benchmark_exhaustion,
                               check_claim_rollback, check_claim_record, check_run_listing,
                               check_disconnect, check_factory_schemas, reject_trace_job)
from http_cases.mcp_server import check_mcp_server
from http_cases.integrations import check_integrations
from http_cases.machines import check_machines
from http_cases.provisioning import check_legacy_profile, check_provider_provisioning
from http_cases.storage import check_artifacts, check_memory, check_secrets, check_skills
from http_cases.catalog import check_discovery, check_permissions

ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"


# Every other operation needs a successful scripted response. These fixtures
# require a live process, a wake-capable provider, or a setup exchange which the
# public API currently reports as unavailable. The daemon Rust tests compare the
# successful file and sleep responses with the OpenAPI document.
ERROR_ONLY = {
    "createIntegrationOAuthSetup", "inspectIntegrationGitHubInstallations",
    "getDaemonGitCredentials", "uploadDaemonFile", "downloadDaemonFile",
    "sleepMachineDaemonRuntime",
}


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/sandboxes":
            if self.headers.get("X-API-Key") != "machine-test-key":
                self.send_error(403)
                return
            self.reply([])
            return
        if self.path != "/api/tags":
            self.send_error(404)
            return
        self.reply({"models": [{"name": "sample"}]})

    def reply(self, value):
        body = json.dumps(value).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path in {"/token", "/mcp"}:
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if self.path == "/token":
                response = {"access_token": "local-test", "token_type": "Bearer", "expires_in": 600}
            elif self.headers.get("Authorization") == "Bearer local-test":
                request = json.loads(body)
                response = {"id": request.get("id"), "jsonrpc": "2.0", "result": {
                    "serverInfo": {"name": "local", "version": "1"},
                    "tools": [{"name": "local_lookup", "inputSchema": {"type": "object"}}],
                }}
            else:
                self.send_error(403)
                return
            self.reply(response)
            return
        if self.path != "/api/chat":
            self.send_error(404)
            return
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.calls += 1
        prompt = json.dumps(data["messages"])
        if "hold-for-backlog" in prompt:
            self.server.waiting.set()
            if not self.server.release.wait(timeout=20):
                self.send_error(504)
                return
        answer = "Ready"
        if "blueprint router" in prompt:
            answer = '{"edge_index":0}'
        elif "benchmark correctness judge" in prompt:
            answer = '{"passed":true,"score":1,"rationale":"complete"}'
        elif "one_of_valid_labels" in prompt:
            label = "approved" if "approved" in prompt else "pass"
            answer = json.dumps({"label": label, "rationale": "complete"})
        elif "rubric judge" in prompt:
            answer = '{"score_pct":100,"reason":"complete"}'
        message = {"role": "assistant", "content": answer}
        if tool := self.server.next_tool.pop(data["model"], None):
            args = {}
            if tool == "storage_read":
                args = {"path": "/memory/tool-output/notes.txt"}
            elif tool == "ask_question":
                args = {"questions": [{"prompt": "Proceed?", "options": [{"label": "Yes"}]}]}
            message = {"role": "assistant", "content": "", "tool_calls": [
                {"id": "request", "function": {"name": tool, "arguments": args}},
            ]}
        self.reply({
            "model": data["model"], "done": True, "done_reason": "stop",
            "message": message,
            "prompt_eval_count": 12, "eval_count": 2,
        })


class Client:
    def __init__(self, port, spec, host=HOST):
        self.host = host
        self.port = port
        self.spec = spec
        self.headers = {"Content-Type": "application/json", "Origin": f"http://{host}:{port}"}
        self.paths = {}
        self.checked = set()
        self.rejections = set()
        for path, methods in self.spec["paths"].items():
            for method, operation in methods.items():
                if method in {"get", "post", "put", "patch", "delete"}:
                    name = operation["operationId"]
                    check(name not in self.paths, "duplicate operation " + name)
                    self.paths[name] = (method.upper(), path, operation)

    def send(self, method, url, data=None, *, headers=None, binary=False):
        with contextlib.closing(http.client.HTTPConnection(self.host, self.port, timeout=30)) as conn:
            headers = {**self.headers, **(headers or {})}
            if isinstance(data, Upload):
                headers["Content-Type"] = data.content_type
                body = data.data
            else:
                body = json.dumps(data) if data is not None else None
            conn.request(method, url, body, headers)
            resp = conn.getresponse()
            raw = resp.read()
            cookies = SimpleCookie()
            for name, value in resp.getheaders():
                if name.lower() == "set-cookie":
                    cookies.load(value)
            if cookies:
                self.headers["Cookie"] = "; ".join(f"{key}={c.value}" for key, c in cookies.items())
            if resp.status >= 400:
                raise HttpError(method, url, resp.status, raw)
            self.response_headers = resp.headers
            if binary or resp.getheader("Content-Type", "").startswith("application/octet-stream"):
                return resp.status, raw
            if not raw or resp.getheader("Content-Type", "").startswith("text/"):
                return resp.status, None
            return resp.status, json.loads(raw)

    def validator(self, schema):
        doc = {"components": self.spec["components"], **schema}
        return Draft202012Validator(doc, format_checker=FormatChecker())

    def validate(self, operation, schema, value):
        errors = list(self.validator(schema).iter_errors(value))
        if errors:
            details = [f"{e.json_path}: {e.message[:190]}" for e in errors[:6]]
            raise AssertionError(f"{operation} schema mismatch\n" + "\n".join(details))

    def validate_parameters(self, operation, params, query, headers):
        _, path, op = self.paths[operation]
        declared = {}
        for field in [*self.spec["paths"][path].get("parameters", []), *op.get("parameters", [])]:
            if "$ref" in field:
                field = self.spec["components"]["parameters"][field["$ref"].split("/")[-1]]
            declared[field["in"], field["name"]] = field
        # A caller may pass a shared scope with IDs for other routes. Validate
        # only IDs included in this URL. Every query field goes on the wire.
        values = {
            "path": params,
            "query": {},
            "header": {k.lower(): v for k, v in {**self.headers, **(headers or {})}.items()},
        }
        for key, value in (query or {}).items():
            nested = re.fullmatch(r"([^\[]+)\[([^\[\]]+)\]", key)
            name = nested[1] if nested else key
            field = declared.get(("query", name))
            check(field, f"{operation} undocumented query parameter {key}")
            if nested:
                check(field.get("style") == "deepObject", f"{operation} {key} needs deepObject")
                values["query"].setdefault(name, {})[nested[2]] = value
            else:
                values["query"][name] = value
        for (location, name), field in declared.items():
            key = name.lower() if location == "header" else name
            label = f"{operation} {location} {name}"
            if key not in values[location]:
                check(not field.get("required"), label + " missing")
                continue
            schema = field["schema"]
            value = values[location][key]
            if schema.get("type") == "boolean" and value in ("true", "false"):
                value = value == "true"
            if schema.get("type") == "integer" and isinstance(value, str) and re.fullmatch(r"-?\d+", value):
                value = int(value)
            self.validate(label, schema, value)

    def call(self, operation, data=None, *, query=None, headers=None, **params):
        method, path, op = self.paths[operation]
        self.validate_parameters(operation, params, query, headers)
        if isinstance(data, Upload):
            check({data.content_type.split(";")[0], "*/*"} & op["requestBody"]["content"].keys(), operation + " upload type")
        elif data is not None:
            self.validate(operation + " request", op["requestBody"]["content"]["application/json"]["schema"], data)
        elif op.get("requestBody", {}).get("required"):
            raise AssertionError("request body missing for " + operation)
        url = "/api/v1" + path.format(**params)
        if query:
            url += "?" + urlencode(query, doseq=True)
        binary = any("*/*" in outcome.get("content", {}) for outcome in op["responses"].values())
        status, response = self.send(method, url, data, headers=headers, binary=binary)
        contract = op["responses"][str(status)]
        for name, field in contract.get("headers", {}).items():
            value = self.response_headers.get(name)
            if value is not None:
                self.validate(f"{operation} header {name}", field["schema"], value)
            else:
                check(not field.get("required"), f"{operation} missing response header {name}")
        if contract.get("content"):
            actual = self.response_headers.get_content_type()
            check(actual in contract["content"] or "*/*" in contract["content"],
                  f"{operation} unexpected response type {actual}")
        if "application/json" in contract.get("content", {}):
            check(response is not None, f"{operation} missing JSON response")
        if isinstance(response, bytes):
            check({"application/octet-stream", "*/*"} & contract.get("content", {}).keys(), operation + " download type")
        elif response is not None:
            self.validate(operation + " response", contract["content"]["application/json"]["schema"], response)
        self.checked.add(operation)
        return response

    def expect(self, status, operation, data=None, *, query=None, headers=None, **params):
        """For invalid cases send the raw request, bypassing normal request validation."""
        method, path, op = self.paths[operation]
        url = "/api/v1" + path.format(**params)
        if query:
            url += "?" + urlencode(query, doseq=True)
        try:
            self.send(method, url, data, headers=headers)
        except HttpError as error:
            if error.status != status:
                raise AssertionError(f"{operation} expected {status}, received {error.status}") from error
            responses = op["responses"]
            contract = responses.get(str(status), responses.get(f"{status // 100}XX"))
            check(contract, f"{operation} undocumented rejection {status}")
            if "$ref" in contract:
                contract = self.spec["components"]["responses"][contract["$ref"].split("/")[-1]]
            schema = contract["content"]["application/json"]["schema"]
            self.validate(f"{operation} {status}", schema, json.loads(error.body))
            self.rejections.add((operation, status))
            return
        raise AssertionError(f"{operation} unexpectedly succeeded")

    def sign_up(self, log, email="review@example.com"):
        # The dev server is local to this test. Only its synthetic verification
        # link goes to the private temporary log. No external email is sent.
        self.log = log
        with log.open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            self.send("POST", "/api/auth/signup", {"email": email})
            match = re.search(rb"verify-email#token=([a-f0-9]+)", stream.read())
        check(match, "the loopback server did not emit its local signup email")
        _, session = self.send("POST", "/api/auth/email/verify", {
            "token": match[1].decode(), "display_name": "Review",
            "password": secrets.token_hex(18) + "Ca4!",
        })
        self.headers["X-Cobordum-CSRF"] = session["csrf_token"]


@contextlib.contextmanager
def local_test(binary, spec, *, postgres=False):
    with tempfile.TemporaryDirectory() as work, ThreadingHTTPServer((HOST, 0), Provider) as provider:
        provider.calls = 0
        provider.next_tool = {}
        provider.waiting = threading.Event()
        provider.release = threading.Event()
        thread = threading.Thread(target=provider.serve_forever, daemon=True)
        thread.start()
        log = Path(work) / "server.log"
        with socket.socket() as sock:
            sock.bind((HOST, 0))
            port = sock.getsockname()[1]
        args = [
            str(binary),
            "--listen-addr", f"{HOST}:{port}", "--metrics-addr", f"{HOST}:0",
            "--public-url", f"http://{HOST}:{port}", "--log-json", "serve",
        ]
        mock = f"http://{HOST}:{provider.server_port}"
        skill_key = secrets.token_bytes(32)
        env = {"PATH": os.environ.get("PATH", ""), "HOME": work,
               "COBORDUM_LOG_EMAIL_BODIES": "1", "OLLAMA_BASE_URL": mock,
               "COBORDUM_SKILL_DOWNLOAD_SIGNING_KEY": base64.b64encode(skill_key).decode()}
        if postgres:
            url = os.environ.get("COBORDUM_TEST_POSTGRES_URL", "")
            check(url.startswith(("postgres://", "postgresql://")), "use a fresh disposable COBORDUM_TEST_POSTGRES_URL")
            env["COBORDUM_DATABASE_URL"] = url
        else:
            env["COBORDUM_DATABASE_URL"] = "sqlite://test.db?mode=rwc"
        with log.open("wb") as file:
            server = subprocess.Popen(args, cwd=work, stdout=file, stderr=file, env=env)
        try:
            client = Client(port, spec)
            client.skill_key = skill_key
            client.database = None if postgres else Path(work) / "test.db"
            for _ in range(200):
                check(server.poll() is None, "local test server exited before startup")
                try:
                    client.send("GET", "/healthz")
                    break
                except ConnectionError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("local test server did not start")
            client.sign_up(log)
            yield client, provider, mock
        finally:
            provider.release.set()
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
            provider.shutdown()
            thread.join()


def check_catalog(api, project, mock):
    oid = project["orgID"]
    for invalid in ("", " p", "a" * 65, "a\nb"):
        api.expect(400, "createModelProviderConfig", {
            "name": invalid, "api_format": "ollama-native", "base_url": mock,
        }, orgID=oid)
    saved = api.call("createModelProviderConfig", {
        "name": "test-provider", "api_format": "ollama-native",
        "base_url": mock, "request_timeout_ms": 4000, "auth_kind": "none",
    }, orgID=oid)
    check(saved["model_catalog"]["status"] == "ok", "catalog probe failed")
    check(saved["config"] == saved["model_provider_config"], "stale provider alias")
    provider = {"orgID": oid, "modelProviderConfigID": saved["config"]["id"]}
    api.call("listModelProviderConfigs", orgID=oid)
    api.call("getModelProviderConfig", **provider)
    api.call("updateModelProviderConfig", {"headers": {"X-Client": "local"}}, **provider)
    catalog = api.call("getModelCatalog", **provider)
    check(catalog["models"][0]["slug"] == "sample", "missing provider slug")

    saved = api.call("createConfiguredModel", {
        "name": "local model", "provider_model_slug": "sample", "context_window_tokens": 8192,
        "max_output_tokens": 2000, "supports_tools": True, "default_cache_retention": "short",
        "pricing": {"input_mtok": "1.25", "output_mtok": "0"},
    }, **provider)
    model = {**provider, "configuredModelID": saved["id"]}
    api.call("listConfiguredModels", **provider)
    api.call("getConfiguredModel", **model)
    updated = api.call("updateConfiguredModel", {"default_max_output_tokens": 1024}, **model)
    check(updated["current_revision_id"] != saved["current_revision_id"], "model revision not advanced")

    grant = api.call("createProjectModelGrant", {
        "configured_model_id": saved["id"], "enabled": True, "max_tokens_per_turn": 4096,
        "max_output_tokens": 1500, "notes": "loopback",
    }, **project)["grant"]
    scope = {**project, "modelGrantID": grant["id"]}
    api.call("listProjectModelGrants", **project)
    api.call("getProjectModelGrant", **scope)
    api.call("updateProjectModelGrant", {"enabled": False, "max_output_tokens": None}, **scope)
    api.call("deleteProjectModelGrant", **scope)
    api.call("deleteConfiguredModel", **model)
    api.call("deleteModelProviderConfig", **provider)


def check_usage(api, project, scope, profile_id, model_name):
    request = {"scope": {"type": "project", "project_id": project["projectID"]},
               "interval": "month", "amount_usd": "50.00"}
    budget = api.call("createBudget", request, **project)
    budget_id = {**project, "budgetID": budget["id"]}
    budgets = api.call("listBudgets", **project, query={
        "limit": 1, "scope_type": "project", "project_id": project["projectID"],
    })
    current = api.call("getBudget", **budget_id)
    check(budgets["data"] == [{k: v for k, v in current.items() if k != "budget"}]
          and current["usage"]["amount_usd"] == "0", "spend or budget identity mismatch")
    api.call("updateBudget", {"amount_usd": "51.25"}, **budget_id)
    api.call("deleteBudget", **budget_id)
    by_org = api.call("getOrgUsage", **project, query={"include_project_ids": [project["projectID"]]})
    by_project = api.call("getProjectUsage", **project)
    check(by_org == by_project, "scope filters disagree")
    series = api.call("getOrgUsageTimeseries", **project,
                      query={"group_by": "model", "metric": "count_model_calls"})
    check(series["totals"] == by_org["totals"], "time series and usage report disagree")
    check(model_name in {r["model"]["name"] for r in by_org["by_model"]}
          and model_name in {r.get("name") for r in series["series"]},
          "usage reports changed a local model identifier")
    agent = api.call("getAgentUsage", **scope)
    profile = api.call("getAgentProfileUsage", agentProfileID=profile_id, **project)
    check(agent == profile and agent["totals"]["model_calls"] == 1, "profile attribution failed")


def check_backlog(api, provider, project, config):
    created = api.call("createAgentProfile", {"name": "backlog", "config": config["id"]}, **project)
    profile_id = created["agent_profile"]["id"]
    launched = api.call("createAgent", {"profile": profile_id}, **project)
    scope = {**project, "agentID": launched["agent"]["id"]}
    future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    schedule = {"message": "later", "scheduled_for": future}
    api.headers["Idempotency-Key"] = "schedule-once"
    first = api.call("createAgentInput", schedule, **scope)["agent_input"]
    retry = api.call("createAgentInput", schedule, **scope)["agent_input"]
    del api.headers["Idempotency-Key"]
    check(first == retry and first["state"] == "scheduled", "schedule replay failed")
    api.call("getActor", actorID=first["actor_id"], **project)
    api.call("listActors", **project)
    api.call("cancelQueuedBacklogInput", inputID=first["id"], **scope)

    text = lambda value: {"content_blocks": [{"type": "text", "text": value}]}
    trace_id, caller = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
    sync = api.call("createAgentInput", {**text("canary"), "sync": True}, **scope,
                    headers={"traceparent": f"00-{trace_id}-{caller}-01"})
    trace = api.call("getTurnTrace", turnID=sync["turn_summary"]["turn_id"], **scope)
    root = trace["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    check(root["traceId"] == trace_id and root.get("parentSpanId") == caller, "lost caller context")
    check(sync["turn_summary"]["stop_reason"] == "end_turn", "sync summary failed")
    check_usage(api, project, scope, profile_id, config["model"]["name"])
    api.call("createAgentInput", text("hold-for-backlog"), **scope)
    check(provider.waiting.wait(timeout=10), "test model never received the holding turn")
    try:
        a, b = [api.call("createAgentInput", text(v), **scope)["agent_input"]["id"]
                for v in ("first", "second")]
        api.call("moveQueuedBacklogInput", {"position": "before", "anchor_input_id": a},
                 inputID=b, **scope)
        queue = api.call("listQueuedBacklogInputs", **scope)
        check([i["id"] for i in queue["data"]] == [b, a], "incorrect queue order")
        api.call("promoteQueuedInputToSteering", {}, inputID=b, **scope)
        api.call("demoteSteeringInputToQueued", inputID=b, **scope)
        for key in (a, b):
            api.call("cancelQueuedBacklogInput", inputID=key, **scope)
    finally:
        provider.release.set()


def check_crons(api, project, agent_id, profile_id):
    agent = {"type": "agent", "agent_id": agent_id}
    profile = {"type": "profile", "agent_profile_id": profile_id, "agent_name": "Cafe\u0301"}
    body = {"name": "Sync A", "cron": "0 9 * * 1-5", "target": agent,
            "message_template": "Run {{.trigger.name}} on {{.trigger.local_date}}"}
    api.headers["Idempotency-Key"] = "schedule"
    first = api.call("createCronTrigger", body, **project)
    check(api.call("createCronTrigger", body, **project) == first, "schedule duplicated")
    del api.headers["Idempotency-Key"]
    second = api.call("createCronTrigger", {**body, "name": "Sync B", "target": profile,
                                            "enabled": False}, **project)
    check(second["target"]["agent_name"] == "Café", "schedule did not normalize its agent name")
    target = {"cronTriggerID": first["id"], **project}
    manual = {"cronTriggerID": second["id"], **project}
    check(first["target"]["delivery_mode"] == "queued", "agent delivery default")
    check(api.call("getCronTrigger", **target) == first, "stored schedule changed")
    changed = api.call("updateCronTrigger", {"target": {**agent, "delivery_mode": "steering"}}, **target)
    check(changed["target"]["delivery_mode"] == "steering", "target edit lost")
    query = {"name": "sy?c *", "sort": "name", "limit": 1}
    page = api.call("listCronTriggers", query=query, **project)
    check(page["data"][0]["id"] == first["id"] and page["next_cursor"], "schedule paging")
    api.call("deleteCronTrigger", **target)
    after = api.call("listCronTriggers", query={**query, "cursor": page["next_cursor"]}, **project)
    check([c["id"] for c in after["data"]] == [second["id"]], "lost next schedule after deletion")
    check(not api.call("listCronTriggers", query={"agent_id": agent_id}, **project)["data"], "agent filter")
    api.headers["Idempotency-Key"] = "one-manual-launch"
    run = api.call("runCronTrigger", **manual)
    check(api.call("runCronTrigger", **manual) == run, "manual retry launched another agent")
    del api.headers["Idempotency-Key"]
    check(run["next_fire_at"] is None and run["agent_input_id"], "manual run enabled the schedule")
    launched = {"agentID": run["agent_id"], **project}
    deadline = time.monotonic() + 10
    while True:
        record = api.call("getAgent", **launched)["agent"]
        check(record["name"] == "Café", "incorrect profile launch")
        if record["turn_counter"] and record["activity_state"] == "idle":
            break
        check(time.monotonic() < deadline, "scheduled agent did not complete")
        time.sleep(0.03)
    api.call("deleteCronTrigger", **manual)
    return launched


def check_agents(api, mock):
    org = api.call("createOrganization", {"name": "Agent contract"})
    oid, pid = org["organization"]["id"], org["default_project"]["id"]
    project = {"orgID": oid, "projectID": pid}
    tools = {"get_current_time": {"enabled": False}}

    def source(instruction):
        return {"source_format": "json", "source": {
            "instruction": instruction, "tools": tools,
            "model": {"name": "sample", "provider_config": "local-ollama"},
        }}

    config = api.call("createAgentConfig", source("review"), **project)
    retry = api.call("createAgentConfig", source("review"), **project)
    check(config["id"] == retry["id"], "same definition created two immutable configs")
    selected = {"agentConfigID": config["id"], **project}
    api.call("getAgentConfig", **selected)
    api.call("getAgentConfigGeneratedSource", query={"source_format": "json"}, **selected)
    api.call("resolveAgentConfigTools", {"source_format": "json", "source": {"tools": tools}}, **project)

    profile = api.call("createAgentProfile", {"config": config["id"], "name": "test"}, **project)
    target = {"agentProfileID": profile["id"], **project}
    api.call("getAgentProfile", **target)
    api.call("renameAgentProfile", {"name": "demo"}, **target)
    api.call("listAgentProfiles", query={"include_stats": "true"}, **project)
    api.call("listOrgAgentProfiles", orgID=oid, query={"include_stats": "true"})
    launch = api.call("createAgent", {
        "profile": profile["id"], "sync": True,
        "initial_input": {"content_blocks": [{"type": "text", "text": "Hello"}]},
    }, **project)
    scope = {"agentID": launch["agent"]["id"], **project}
    api.call("getAgent", **scope)
    api.call("listAgents", query={"include_usage": "true", "limit": 1}, **project)
    api.call("listOrgAgents", orgID=oid, query={"include_usage": "true"})
    api.call("cancelAgent", {}, **scope)
    expected = {"expected_current_config_id": config["id"]}
    updated = api.call("updateAgentConfig", {**expected, **source("updated")}, **scope)["agent_config"]
    api.call("updateAgentProfile", {**expected, "config": updated["id"]}, **target)
    edited = api.call("editAgentConfigs", {
        "targets": [{"type": "profile", "agent_profile_id": profile["id"], "apply_to_instances": True}],
        "edits": [{"type": "set", "path": "/instruction", "value": "next"}],
    }, **project)
    check([r["status"] for r in edited["data"]] == ["updated", "updated"], "partial batch edit")
    scheduled = check_crons(api, project, scope["agentID"], profile["id"])
    api.call("archiveAgent", **scope)
    archived = api.call("listAgents", query={"activity_state": "archived"}, **project)
    check([a["id"] for a in archived["data"]] == [scope["agentID"]], "archive filter mismatch")
    api.call("archiveAgent", **scheduled)
    check_legacy_profile(api, project, profile["id"])
    api.call("deleteAgentProfile", **target)

    provider = api.call("createModelProviderConfig", {
        "name": "local-provider", "api_format": "ollama-native", "base_url": mock, "auth_kind": "none",
    }, orgID=oid)
    model = api.call("createConfiguredModel", {
        "name": "sample", "provider_model_slug": "sample", "supports_tools": True,
        "context_window_tokens": 8192,
    }, orgID=oid, modelProviderConfigID=provider["config"]["id"])
    api.call("createProjectModelGrant", {"configured_model_id": model["id"], "enabled": True}, **project)
    assistant = api.call("createAssistantAgent", {"project_id": pid, "model_id": model["id"]}, orgID=oid)
    managed = api.call("getAgent", agentID=assistant["agent_id"], **project)
    check(managed["managed"], "managed assistant lost its classification")
    api.call("getAgentConfig", agentConfigID=managed["agent"]["current_config_id"], **project)


def check_worker_resume(api, provider, project):
    """Use only the public agent controls to finish a paused worker."""
    controls = []
    for tool in ("ask_question", "ticket"):
        name = "worker-" + tool.replace("_", "-")
        worker = """---
workerRole: foreman
x-cobordum:
  tools:
    ask_question: {}
    ticket: {type: custom, description: Ticket, input_schema: {type: object}}
---
Answer after completing the request."""
        manifest = f"""schemaVersion: "0.2.0"
name: {name}
repositories: [{{owner: acme, name: demo}}]
workerDefaults: {{model: {name}}}
"""
        bundle = {"files": {"factory.yaml": manifest, "workers/foreman/worker.md": worker}}
        provider.next_tool[name] = tool
        start = provider.calls
        pause = api.call("runOpenFactory", {"bundle": bundle}, **project)["report"]
        check(pause["status"] == "paused_on_tool_approval", "worker did not pause")
        waiting = api.call("listOpenFactoryRuns", query={"status": pause["status"]}, **project)
        check([r["run_id"] for r in waiting["data"]] == [pause["run_id"]], "lost worker pause")
        run = {**project, "runID": pause["run_id"]}
        agent = {**project, "agentID": pause["stages"][0]["agent_id"]}
        controls.append(pause["paused_tool_interaction"])
        decision = {"after_tool": pause["paused_tool_interaction"]}
        pending = api.call("listProjectToolCalls", query={"names": [tool]}, **project)
        check(len(pending["data"]) == 1, "wrong pending tool count")
        call_id = pending["data"][0]["id"]
        call = api.call("getToolCall", toolCallID=call_id, **agent)
        check(call["name"] == tool and call["agent_id"] == agent["agentID"], "wrong tool binding")
        if tool == "ask_question":
            waiting = api.call("listAgentInteractions", query={"state": "open"}, **agent)
            project_forms = api.call("listProjectInteractions", query={"interaction_kind": "question"}, **project)
            check(waiting["data"][0]["id"] == decision["after_tool"], "wrong interaction")
            check(waiting["data"] == project_forms["data"], "project interaction mismatch")
            resolved = api.call("resolveAgentInteraction", {"answers": [{"option_indices": [0]}]},
                                interactionID=decision["after_tool"], **agent)
            check(resolved["state"] == "resolved", "question did not resolve")
        else:
            check(call_id == decision["after_tool"], "wrong tool call ID")
            text = "valid ticket\0 with literal \\u0000"
            result = api.call("submitToolCallResult", {
                "outcome": "succeeded", "content_blocks": [{"type": "text", "text": text}],
            }, toolCallID=call_id, **agent)
            check(result["tool_result"]["tool_call_id"] == call_id, "missing result event")
            check(result["tool_result"]["content_blocks"][0]["text"] == text, "tool result changed")
        deadline = time.monotonic() + 10
        while True:
            # GET can observe the committed agent result briefly before the
            # worker releases its runtime lock. A busy claim must be retryable.
            worker_state = api.call("getAgent", **agent)["agent"]
            if worker_state["activity_state"] == "idle":
                try:
                    done = api.call("resumeOpenFactory", decision, **run)
                    break
                except HttpError as exc:
                    if exc.status != 409 or time.monotonic() > deadline:
                        raise
            check(time.monotonic() < deadline, "worker did not finish in time")
            time.sleep(0.03)
        history = api.call("listToolCalls", query={"state": "completed"}, **agent)
        check([c["id"] for c in history["data"]] == [call_id], "completed call missing in history")
        check(not api.call("listProjectToolCalls", **project)["data"], "completed call still pending")
        report = done["report"]
        check(report["status"] == "completed" and report["final_output"] == "Ready", "bad worker result")
        check(report["total_input_tokens"] == 24 and report["total_output_tokens"] == 4, "usage mismatch")
        check(api.call("resumeOpenFactory", decision, **run) == done, "replay changed worker result")
        check(provider.calls == start + 2, "resume repeated model work")
        check_history(api, agent)
    return controls


def exercise(api, provider, mock):
    check_identity(api)
    check_agents(api, mock)
    attachments = [{"amount_usd": "250.00", "interval": "month"}]
    org = api.call("createOrganization", {"name": "Contract review", "budgets": attachments})
    oid, pid = org["organization"]["id"], org["default_project"]["id"]
    project = {"orgID": oid, "projectID": pid}
    check_memory(api, project)
    check_secrets(api, project)
    check_skills(api, project)
    check_discovery(api, project, mock)
    check_permissions(api)
    check_integrations(api, project, mock)
    check_machines(api, project, mock)
    extra = api.call("createProject", {"name": "Budgeted", "budgets": attachments}, orgID=oid)
    check(extra["id"] != pid, "new project must have a separate ID")
    attached = api.call("listBudgets", orgID=oid)["data"]
    check(len(attached) == 2 and
          {b["scope"].get("project_id") for b in attached} == {None, extra["id"]},
          "missing budget attachments")
    # The local scripted model deliberately has no price. Release the budget
    # before dispatch so unpriced calls cannot accidentally test as free.
    for budget in attached:
        api.call("deleteBudget", orgID=oid, budgetID=budget["id"])
    check_catalog(api, project, mock)
    check_artifacts(api, provider, project)
    api.call("getPublicKeyBundles")
    entries = api.call("listAuditEntries", query={"limit": 1}, orgID=oid)["entries"]
    check(len(entries) == 1, "empty audit trail")
    after = entries[0]["sequence"]
    next_page = api.call("listAuditEntries", query={"after_sequence": after}, orgID=oid)
    check(next_page["entries"] and all(e["sequence"] > after for e in next_page["entries"]),
          "audit cursor was not exclusive")
    for query in ({"after_sequence": 2**64 - 1}, {"after_sequence": 2**53}, {"limit": 0}, {"limit": 5001}):
        api.expect(400, "listAuditEntries", query=query, orgID=oid)
    api.call("verifyAuditLog", orgID=oid)
    model = {"provider_config": "local-ollama", "name": "local-model-reference-" * 4}
    config = {"instruction": "Answer the user", "model": model}
    manifest = {"version": "v1", "name": "review" * 11, "entrypoint": "agent",
                "agents": {"agent": {"config": config, "initial_message": "test"}}}
    api.call("validateSwarm", {"source": manifest}, **project)
    for key, url in (("x" * 65, mock), (" short", mock), ("normal", mock + "?query=true")):
        invalid = {**manifest, "providers": {key: {"api_format": "ollama-native", "base_url": url}}}
        api.expect(400, "validateSwarm", {"source": invalid}, **project)
    swarm = api.call("runSwarm", {"source": manifest}, **project)["report"]
    check(swarm["outcome"] == "completed", "scripted swarm did not finish")
    api.call("getAgent", agentID=swarm["agents"][0]["agent_id"], **project)
    # These are distinct workflow keys, but normalize to one display name.
    keys = ("Café", "Cafe\u0301")
    pair = {**manifest, "name": "pair", "entrypoint": keys[0],
            "agents": {key: manifest["agents"]["agent"] for key in keys}}
    together = api.call("runSwarm", {"source": pair}, **project)["report"]
    check(together["outcome"] == "completed"
          and {a["key"] for a in together["agents"]} == set(keys)
          and len({a["profile_id"] for a in together["agents"]}) == len(keys),
          "profile normalization merged distinct workflow keys")

    agent = api.call("createAgentConfig", {"source_format": "json", "source": config}, **project)
    check(agent["model"]["name"] == model["name"], "local model identifier was shortened")
    check_backlog(api, provider, project, agent)
    suite = api.call("createEvalSuite", {
        "name": "Review", "target_agent_config_id": agent["id"],
        "cases": [{"case_id": "alpha" * 13, "name": "first", "input_message": "check",
                   "assertions": [{"kind": "contains", "substring": "Ready", "case_insensitive": False},
                                  {"kind": "llm_rubric", "criterion": "Ready", "min_score_pct": 90}]}],
    }, **project)["eval_suite"]
    api.call("listEvalSuites", **project)
    run = api.call("runEvalSuite", {}, suiteID=suite["id"], **project)["eval_run"]
    check(run["passed"], "scripted eval should pass")
    api.call("getAgent", agentID=run["case_results"][0]["agent_id"], **project)
    api.call("listEvalRuns", suiteID=suite["id"], **project)
    api.call("getEvalRun", runID=run["id"], **project)
    cycle = api.call("runLearningCycle", {"eval_suite_id": suite["id"]}, **project)["learning_cycle"]
    api.call("listLearningCycles", **project)
    saved_cycle = api.call("getLearningCycle", cycleID=cycle["id"], **project)["learning_cycle"]
    check(saved_cycle == cycle, "stored learning cycle changed")
    baseline = api.call("getEvalRun", runID=cycle["baseline_eval_run_id"], **project)["eval_run"]
    check(cycle["generations"] == [] and baseline["suite_id"] == suite["id"]
          and baseline["id"] != run["id"] and baseline["mean_score_pct"] == cycle["baseline_score_pct"],
          "cycle did not retain the independently scored baseline")

    with reject_trace_job(api, project, mock):
        controls = check_worker_resume(api, provider, project)
    factory = ROOT / "examples" / "open-factory"
    bundle = {"files": {p.relative_to(factory).as_posix(): p.read_text()
                        for p in factory.rglob("*") if p.is_file()}}
    api.call("validateOpenFactory", {"bundle": bundle}, **project)
    check_transition_limits(api, provider, project, bundle)
    paused = api.call("runOpenFactory", {"bundle": bundle, "stage": "spec", "max_transitions": 129}, **project)
    report = paused["report"]
    at_gate = {**project, "runID": report["run_id"]}
    before = provider.calls
    check_run_listing(api, project, extra["id"], report)
    check(api.call("getOpenFactoryRun", **at_gate) == paused, "saved report mismatch")
    decision = {"interaction_id": report["pending_gate"]["interaction_id"], "answer": "reject"}
    check_claim_rollback(api, at_gate, decision, paused)
    done = api.call("resumeOpenFactory", decision, **at_gate)
    check(done["report"]["status"] == "completed", "gate did not finish")
    check(api.call("resumeOpenFactory", decision, **at_gate) == done, "retry changed outcome")
    completed = api.call("listOpenFactoryRuns", query={"status": "completed"}, **project)
    check(len(completed["data"]) == 3 and all(r["status"] == "completed" for r in completed["data"]),
          "completion missing from run list")
    check(provider.calls == before, "a completed stage was repeated")
    check_claim_record(api, at_gate, decision)
    api.call("triggerOpenFactory", {"bundle": bundle, "provider": "github", "event": "unmatched",
                                    "max_transitions": 2**32 - 1}, **project)
    benchmark = api.call("benchmarkOpenFactory", {
        "bundle": bundle, "suite": "core-delivery", "gate_answers": {"spec:plan_approval": ""},
        "max_transitions": 2**32 - 1,
    }, **project)["report"]
    check_factory_schemas(api, report, benchmark["configurations"][0]["tasks"][0], controls)
    check_benchmark_exhaustion(api, provider, project, bundle)
    check_mcp_server(api, provider, mock)
    check_disconnect(api, provider, project)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/debug/cobordum")
    parser.add_argument("--postgres", action="store_true",
                        help="use a fresh disposable COBORDUM_TEST_POSTGRES_URL instead of temporary SQLite")
    args = parser.parse_args()
    spec = yaml.safe_load((ROOT / "api/openapi/openapi.yaml").read_text())
    OpenAPIV31SpecValidator(spec).validate()
    with local_test(args.binary.resolve(), spec, postgres=args.postgres) as (api, provider, mock):
        if not args.postgres:
            check_provider_provisioning(args.binary.resolve(), mock)
        exercise(api, provider, mock)
        only_rejected = api.paths.keys() - api.checked
        missing = only_rejected - {name for name, _ in api.rejections}
        check(not missing, f"unexercised HTTP operations {sorted(missing)}")
        check(only_rejected == ERROR_ONLY, f"unexpected error-only coverage {sorted(only_rejected)}")
        backend = "PostgreSQL" if args.postgres else "SQLite"
        print(f"{backend} HTTP contracts passed for {len(api.paths)} operations, "
              f"{len(api.checked)} successful and {len(only_rejected)} error-only.")
        print(f"Validated {len(api.rejections)} distinct operation and rejection status pairs.")


if __name__ == "__main__":
    main()
