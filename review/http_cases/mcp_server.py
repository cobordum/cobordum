"""Call each advertised management tool against a fresh loopback project."""
import json
import time

from jsonschema import Draft202012Validator

from . import HttpError, Upload, check
from .storage import _archive, _skill_upload

CURRENT = "2026-07-28"
LEGACY = "2025-11-25"
VERSION = "io.modelcontextprotocol/protocolVersion"
CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
ACCEPT = "application/json, text/event-stream"


def _request(method, params, seq):
    headers = {"Mcp-Protocol-Version": CURRENT, "Mcp-Method": method, "Accept": ACCEPT}
    if method == "tools/call":
        headers["Mcp-Name"] = params["name"]
    params = {**params, "_meta": {VERSION: CURRENT, CAPABILITIES: {}}}
    return headers, {"jsonrpc": "2.0", "id": seq, "method": method, "params": params}


def _legacy(api):
    headers = {"Mcp-Protocol-Version": LEGACY, "Accept": ACCEPT}
    status, reply = api.send("POST", "/mcp", {
        "jsonrpc": "2.0", "id": "start", "method": "initialize",
        "params": {"protocolVersion": LEGACY, "capabilities": {}, "clientInfo": {"name": "review", "version": "1"}},
    }, headers=headers)
    check(status == 200 and reply["id"] == "start" and reply["result"]["protocolVersion"] == LEGACY
          and "tools" in reply["result"]["capabilities"], "legacy MCP version negotiation")
    status, reply = api.send("POST", "/mcp", {
        "jsonrpc": "2.0", "method": "notifications/initialized",
    }, headers=headers)
    check(status == 202 and reply is None, "legacy initialization notification must have no body")
    _, reply = api.send("POST", "/mcp", {
        "jsonrpc": "2.0", "id": 2, "method": "tools/list",
    }, headers=headers)
    return reply["result"]["tools"]


def _check_envelope(api):
    def rejected(headers, body, code, status=400):
        try:
            api.send("POST", "/mcp", body, headers=headers)
        except HttpError as exc:
            check(exc.status == status, f"expected MCP HTTP {status}, got {exc.status}")
            error = json.loads(exc.body)["error"]
            check(error["code"] == code, f"expected MCP error {code}, got {error['code']}")
            if code == -32022:
                check(CURRENT in error["data"]["supported"], "missing supported protocol versions")
        else:
            raise AssertionError(f"invalid MCP call should have returned {code}")

    headers, call = _request("tools/call", {"name": "orgs_create", "arguments": {"name": "Rejected"}}, 88)
    for bad in [None, True, 3.5, ["bad"], {}]:
        rejected(headers, {**call, "id": bad}, -32600)
    rejected(headers, {k: v for k, v in call.items() if k != "id"}, -32600)
    rejected(headers, {**call, "jsonrpc": "1.0"}, -32600)
    rejected(headers, {**call, "result": {}}, -32600)
    rejected(headers, {**call, "params": []}, -32602)
    rejected(headers, {**call, "params": {**call["params"], "_meta": {VERSION: CURRENT}}}, -32602)
    for key in ["Mcp-Method", "Mcp-Name", "Mcp-Protocol-Version"]:
        rejected({k: v for k, v in headers.items() if k != key}, call, -32020)
        rejected({**headers, key: "different"}, call, -32020)
    rejected({**headers, "Origin": "https://other.invalid"}, call, -32600, 403)
    rejected({}, Upload(b"{", "application/json"), -32700)
    rejected(*_request("tools/call", {"name": "unknown"}, 89), -32602)
    rejected(*_request("unknown", {}, 90), -32601, 404)
    headers, body = _request("server/discover", {}, 91)
    headers["Mcp-Protocol-Version"] = body["params"]["_meta"][VERSION] = "1900-01-01"
    rejected(headers, body, -32022)


class Tools:
    def __init__(self, api):
        self.api = api
        self.seq = 0
        self.checked = set()
        self.rejected = set()
        legacy = _legacy(api)
        discovered = self.rpc("server/discover", {})
        check(CURRENT in discovered["supportedVersions"] and "tools" in discovered["capabilities"]
              and discovered["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "cobordum",
              "incomplete MCP discovery")
        self.rpc("ping", {})
        listing = self.rpc("tools/list", {})["tools"]
        check(legacy == listing, "legacy and current tool definitions differ")
        self.schemas = {tool["name"]: tool["inputSchema"] for tool in listing}
        check(len(self.schemas) == len(listing) == 75, "MCP tool inventory changed")
        for schema in self.schemas.values():
            Draft202012Validator.check_schema(schema)
        before = self.call("orgs_list")["organizations"]
        _check_envelope(api)
        check(self.call("orgs_list")["organizations"] == before, "invalid MCP request created an organization")

    def rpc(self, method, params):
        self.seq += 1
        headers, body = _request(method, params, self.seq)
        status, response = self.api.send("POST", "/mcp", body, headers=headers)
        check(status == 200 and response["jsonrpc"] == "2.0" and response["id"] == self.seq,
              "MCP reply does not match request")
        check(response["result"]["resultType"] == "complete", "expected a complete result")
        return response["result"]

    def call(self, name, scope=None, /, *, reject=False, **fields):
        args = {**(scope or {}), **fields}
        valid = Draft202012Validator(self.schemas[name]).is_valid(args)
        check(valid != reject, f"{name} advertised schema disagrees with fixture")
        reply = self.rpc("tools/call", {"name": name, "arguments": args})
        content = reply["structuredContent"]
        check(reply["content"][0]["type"] == "text" and json.loads(reply["content"][0]["text"]) == content,
              f"{name} text and structured content disagree")
        check(isinstance(content, dict), f"{name} structured content must be an object")
        if reject:
            check(reply["isError"] and "error" in content, f"{name} accepted an invalid request")
            self.rejected.add(name)
        else:
            check(not reply["isError"], f"{name} rejected the fixture ({content.get('code', '')})")
            self.checked.add(name)
        return content


def _models(call, org, project, mock):
    for name in ("", " p", "a" * 65, "a\nb"):
        call("model_providers_create", org, name=name, api_format="ollama-native",
             base_url=mock, auth_kind="none", reject=True)
    provider = call("model_providers_create", org, name="mcp-models", api_format="ollama-native",
                    base_url=mock, auth_kind="none")
    target = {**org, "model_provider_id": provider["id"]}
    check(call("model_providers_get", target) == provider, "provider readback")
    call("model_providers_list", org)
    call("model_providers_update", target, request_timeout_ms=30000)
    check(call("model_providers_catalog", target)["models"], "empty provider catalog")
    model = call("models_create", target, name="MCP model", provider_model_slug="sample",
                 context_window_tokens=8192, supports_tools=True)
    mid = model["id"]
    call("models_list", org)
    call("models_update", org, model_id=mid, context_window_tokens=16384)
    grant = call("grant_models_add", project, model_id=mid, settings={"enabled": True})
    check(call("grant_models_list", project)["grants"] == [grant], "grant readback")
    call("grant_models_edit", project, grant_id=grant["id"], settings={"enabled": False})
    call("grant_models_delete", project, grant_id=grant["id"])
    call("models_delete", org, model_id=mid)
    call("model_providers_delete", target)


def _machines(call, org, project, mock, provider_secret):
    machine = call("machines_create", org, name="local")["machine"]
    by_id = {**org, "machine_id": machine["id"]}
    call("machines_list", org)
    call("machines_get", by_id)
    call("machines_update", by_id, description="Development")
    grant = call("grant_machines_add", project, machine_id=machine["id"])
    check(call("grant_machines_list", project)["grants"] == [grant], "machine grant readback")
    call("grant_machines_delete", project, grant_id=grant["id"])
    call("machines_delete", by_id)
    call("pools_create", org, name="incomplete", provider="e2b", provider_auth_secret_id=provider_secret,
         default_machine_provider_options={"template_id": "sample"}, reject=True)
    pool = call("pools_create", org, name="review-pool", provider="e2b",
                provider_auth_secret_id=provider_secret, provider_config={"api_base_url": mock},
                max_total_machines=2, max_total_memory_mb=8192, max_total_cpu=4,
                max_machine_memory_mb=4096, max_machine_cpu=2, default_machine_provider_options={"template_id": "sample"})
    by_id = {**org, "machine_pool_id": pool["id"]}
    call("pools_list", org)
    call("pools_get", by_id)
    call("pools_update", by_id, description="Development")
    grant = call("grant_pools_add", project, machine_pool_id=pool["id"])
    check(call("grant_pools_list", project)["grants"] == [grant], "pool grant readback")
    check(call("grant_pools_get", project, grant_id=grant["id"]) == grant, "pool grant detail")
    call("grant_pools_edit", project, grant_id=grant["id"], settings={"enabled": False})
    call("grant_pools_delete", project, grant_id=grant["id"])
    call("pools_delete", by_id)


def _storage(api, call, org, project, mock):
    value = "machine-test-key"
    secret = call("secrets_create", org, name="Machine provider", kind="generic", payload={"value": value})
    target = {**org, "secret_id": secret["id"]}
    call("secrets_list", org, project_id=1, reject=True)
    check(value not in json.dumps(call("secrets_list", org)), "raw material in listing")
    check(value not in json.dumps(call("secrets_get", target)), "raw material in metadata")
    call("secrets_update", target, payload={"value": value})
    grant = call("grant_secrets_add", project, secret_id=secret["id"])
    check(call("grant_secrets_list", project)["grants"] == [grant], "secret grant readback")
    call("grant_secrets_delete", project, grant_id=grant["id"])
    _machines(call, org, project, mock, secret["id"])
    call("secrets_delete", target)
    content = _archive("---\nname: mcp-guide\ndescription: Help\n---\nTest\n", b"fixture")
    skill = api.call("createSkill", _skill_upload(owner={"kind": "org"}, archive=content), orgID=org["org_id"])
    call("skills_list", org)
    call("skills_get", org, skill_id=skill["id"])
    grant = call("grant_skills_add", project, skill_id=skill["id"])
    check(call("grant_skills_list", project)["grants"] == [grant], "skill grant readback")
    call("grant_skills_delete", project, grant_id=grant["id"])
    call("skills_delete", org, skill_id=skill["id"])


def _agents(call, project, provider):
    def config(text):
        return {"source_format": "json", "source": json.dumps({"instruction": text,
                "model": {"provider_config": "local-ollama", "name": "mcp-worker"},
                "tools": {"ask_question": {}}})}

    first, second = [call("configs_create", project, **config(text)) for text in ("One", "Two")]
    call("configs_create", project, source="{}", source_format="invalid", reject=True)
    call("agents_launch", project, agent_config_id=first["id"], sync="false", reject=True)
    call("agents_launch", project, agent_config_id=first["id"], name="x" * 65, reject=True)
    call("agents_launch", project, agent_config_id=first["id"], message="hello", initial_message="two",
         reject=True)
    check(call("configs_get", agent_config_id=first["id"]) == first, "config readback")
    profile = call("profiles_create", project, name="Helper", agent_config_id=first["id"])
    target = {**project, "agent_profile_id": profile["id"]}
    check(call("profiles_get", target) == profile, "profile readback")
    call("profiles_list", project)
    call("profiles_create", project, name="invalid", agent_config_id=first["id"], description=1, reject=True)
    call("profiles_rename", target, name="Assistant")
    call("profiles_update", target, agent_config_id=second["id"], expected_current_config_id=first["id"])
    call("profiles_delete", target)

    start = call("agents_launch", project, agent_config_id=first["id"], message="hello", sync=True)
    agent = start["agent"]["id"]
    scope = {**project, "agent_id": agent}
    calls = provider.calls
    for fields in ({"sync": "true"}, {"delivery_mode": "unknown"}, {"idempotency_key": False},
                   {"idempotency_key": "    "}, {"idempotency_key": "x" * 256},
                   {"idempotency_key": "retour\n"}, {"idempotency_key": "café"}):
        call("agents_input", scope, message="invalid", reject=True, **fields)
    call("agents_update", scope, expected_current_config_id=False, reject=True, **config("Invalid"))
    check(provider.calls == calls, "invalid options dispatched work")
    call("agents_list", project)
    check(call("agents_get", agent_id=agent)["id"] == agent, "agent readback")
    call("agents_update", scope, expected_current_config_id=first["id"], **config("Three"))
    call("crons_create", project, name="Wrong", schedule="0 9 * * 1-5",
         target={"type": "agent", "agent_id": agent}, reject=True)
    cron = call("crons_create", project, name="Check", schedule="0 9 * * 1-5",
                target={"type": "agent", "agent_id": agent}, message_template="Test", enabled=False)
    ident = {**project, "cron_trigger_id": cron["id"]}
    call("crons_list", project)
    check(call("crons_get", ident) == cron, "schedule readback")
    call("crons_update", ident, name="Check weekdays")
    call("crons_delete", ident)
    provider.next_tool["mcp-worker"] = "ask_question"
    call("agents_input", scope, message="question", sync=True, idempotency_key="question")
    waiting = call("agents_interactions_list", scope)["interactions"]
    check(len(waiting) == 1, "wrong number of interactions")
    call("agents_interactions_resolve", scope, interaction_id=waiting[0]["id"],
         resolution={"answers": [{"option_indices": [0]}]})
    deadline = time.monotonic() + 10
    while call("agents_get", agent_id=agent)["activity_state"] != "idle":
        check(time.monotonic() < deadline, "MCP worker did not finish")
        time.sleep(0.03)
    for invalid in ({"limit": 0}, {"limit": 501}, {"after_sequence": -1},
                    {"after_sequence": 2**53}, {"after_sequence": 2**64 - 1}):
        call("agents_events_list", scope, reject=True, **invalid)
    page = call("agents_events_list", scope, limit=1, after_sequence=0)
    check(len(page["events"]) == 1 and page["events"][0]["sequence"] == 1
          and page["has_more"] and page["next_after_sequence"] == 1, "wrong event cursor")
    more = call("agents_events_list", scope, after_sequence=page["next_after_sequence"])
    check(more["events"][0]["sequence"] == 2 and not more["has_more"], "event cursor did not advance")
    call("agents_cancel", scope)
    call("agents_archive", scope)


def check_mcp_server(api, provider, mock):
    tools = Tools(api)
    call = tools.call
    call("whoami")
    call("tools_catalog")
    created = call("orgs_create", name="MCP checks")
    org = {"org_id": created["organization"]["id"]}
    call("orgs_list")
    project = {**org, "project_id": call("projects_create", org, name="Tools")["id"]}
    call("projects_list", org)
    _models(call, org, project, mock)
    _storage(api, call, org, project, mock)
    _agents(call, project, provider)
    check(tools.checked == set(tools.schemas), f"missing MCP calls {sorted(set(tools.schemas) - tools.checked)}")
    print(f"MCP management contracts passed for {len(tools.checked)} tools, "
          f"including invalid arguments on {len(tools.rejected)}.")
