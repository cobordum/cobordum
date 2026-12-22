"""Provision a container through a Docker Engine and run a command inside it."""

import base64
import json
import os
import secrets
import uuid
from urllib.parse import quote

from . import ENGINE, Harness, agent, check, eventually, request, sign_up, text

IMAGE = os.environ.get("E2E_SANDBOX_IMAGE", "cobordum-e2e-sandbox:local")


def containers(machine):
    # Labels carry the UUID inside the public ID.
    encoded = machine.removeprefix("mch_").upper()
    identity = uuid.UUID(bytes=base64.b32decode(encoded + "=" * (-len(encoded) % 8)))
    label = json.dumps({"label": [f"cobordum.machine_id={identity}"]})
    status, _, body = request(f"{ENGINE}/containers/json?all=true&filters={quote(label)}")
    check(status == 200, "Engine container list")
    return json.loads(body)


def run(spec):
    api, project = sign_up(spec, "machines")
    org = {"orgID": project["orgID"]}
    # This Engine ignores the bearer token, but every pool must name a credential.
    credential = api.call("createSecret", {
        "name": "engine", "owner": {"kind": "org"}, "material": {"kind": "generic", "value": "unused"},
    }, **org)["id"]
    provider = {"provider": "docker", "provider_auth_secret_id": credential,
                "provider_config": {"api_base_url": ENGINE}}
    api.call("checkMachinePoolConnection", provider, **org)
    pool = api.call("createMachinePool", {
        **provider, "name": "e2e-docker", "default_machine_provider_options": {"image": IMAGE},
        "max_total_machines": 1, "max_total_cpu": 1, "max_total_memory_mb": 256,
        "max_machine_cpu": 1, "max_machine_memory_mb": 256,
        "default_machine_cpu": 1, "default_machine_memory_mb": 256,
    }, **org)
    api.call("createProjectMachinePoolGrant", {"machine_pool_id": pool["id"]}, **project)
    marker = "e2e-" + secrets.token_hex(6)
    worker = agent(api, project, "machines", machine_sources=[{
        "machine_pool_name": "e2e-docker", "machine_cpu": 1, "machine_memory_mb": 256,
    }], tools={"run_command": {"type": "built_in", "enabled": True, "permission": {"mode": "always_allow"}}})
    scope = {**project, "agentID": worker}

    def online():
        rows = api.call("listVisibleProjectMachines", **project)["data"]
        rows = [row.get("machine", row) for row in rows]
        return next((row for row in rows if row["connection_state"] == "online"), None)

    machine = eventually("the sandbox daemon to connect", online, 45)
    guests = containers(machine["id"])
    check(len(guests) == 1 and guests[0]["State"] == "running", f"Engine containers: {guests}")

    # The API owns the daemon socket. The turn runs in the separate worker.
    Harness.scripts["machines"] = [("run_command", {
        "machine_id": machine["id"], "command": f"echo {marker}; cat /etc/hostname", "wait_ms": 10_000})]
    api.call("createAgentInput", text("Run it"), **scope)
    eventually("the command turn to finish",
               lambda: (a := api.call("getAgent", **scope)["agent"])["turn_counter"] and a["activity_state"] == "idle")
    events = json.dumps(api.call("listEvents", **scope))
    output = events.replace(f"echo {marker}", "")
    check(marker in output and guests[0]["Id"][:12] in output, f"command did not run in the sandbox: {events[-1500:]}")

    api.call("deleteMachine", machineID=machine["id"], **org)
    eventually("the container to be removed", lambda: not containers(machine["id"]))
