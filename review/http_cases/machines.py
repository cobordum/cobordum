"""Loopback machine contracts. No daemon subprocess, shell or sandbox is started."""
import base64
import hashlib
import hmac
import json
import secrets
import time
import uuid
from datetime import datetime, timedelta

from . import Upload, check
from .storage import _archive, _skill_upload


def _pools(api, project, mock):
    org = {"orgID": project["orgID"]}
    secret = api.call("createSecret", {
        "owner": {"kind": "org"}, "name": "Machine provider",
        "material": {"kind": "generic", "value": "machine-test-key"},
    }, **org)
    probe = {"provider": "e2b", "provider_auth_secret_id": secret["id"],
             "provider_config": {"api_base_url": mock}}
    api.call("checkMachinePoolConnection", probe, **org)
    api.expect(422, "checkMachinePoolConnection",
               {**probe, "provider_config": {"api_base_url": mock + "/unavailable"}}, **org)
    settings = {
        **probe, "name": "review-pool", "default_machine_provider_options": {"template_id": "sample"},
        "default_machine_env": {"REGION": "one"}, "max_total_machines": 2, "max_total_cpu": 4,
        "max_total_memory_mb": 8192, "max_machine_cpu": 2, "max_machine_memory_mb": 4096,
        "delete_after_idle_minutes": 10, "runtime_protection_enabled": True,
    }
    pool = api.call("createMachinePool", settings, **org)
    check(pool == api.call("createMachinePool", settings, **org), "pool creation replay")
    target = {**org, "poolID": pool["id"]}
    usage = {"machines": 0, "cpu": 0, "memory_mb": 0}
    check(api.call("getMachinePool", **target) == {**pool, "usage": usage}, "empty pool usage")
    changed = api.call("updateMachinePool", {"delete_after_idle_minutes": None, "max_total_cpu": 3},
                       **target)
    check(changed["delete_after_idle_minutes"] is None and changed["max_total_cpu"] == 3,
          "pool limits did not change")
    page = api.call("listMachinePools", query={"name": "review-*"}, **org)
    check(page["data"] == [{**changed, "usage": usage}], "pool settings readback")
    data = {"machine_pool_id": pool["id"], "max_total_machines": 1, "max_total_cpu": 2,
            "max_total_memory_mb": 4096, "default_machine_env_overlay": {"REGION": None, "TEAM": "one"},
            "default_cwd": "/workspace", "delete_after_idle_minutes": 0}
    key = {"Idempotency-Key": "project-pool"}
    grant = api.call("createProjectMachinePoolGrant", data, headers=key, **project)
    check(api.call("createProjectMachinePoolGrant", data, headers=key, **project) == grant,
          "duplicate pool grant")
    scope = {**project, "poolGrantID": grant["id"]}
    check(api.call("getProjectMachinePoolGrant", **scope) == grant, "pool grant readback")
    page = api.call("listProjectMachinePoolGrants", query={"machine_pool_id": pool["id"]}, **project)
    check([item["grant"] for item in page["data"]] == [grant], "pool filter")
    api.expect(400, "updateProjectMachinePoolGrant", {"max_total_cpu": 4}, **scope)
    edit = {"max_total_cpu": None, "default_machine_env_overlay": {"TEAM": "two"}, "enabled": False}
    updated = api.call("updateProjectMachinePoolGrant", edit, **scope)
    check(all(updated[k] == v for k, v in edit.items()) and updated["default_cwd"] == data["default_cwd"],
          "pool grant replacement, clearing or preservation")
    check(api.call("getProjectMachinePoolGrant", **scope) == updated, "pool grant edit lost")
    api.expect(409, "createProjectMachinePoolGrant", data, headers=key, **project)
    api.call("deleteProjectMachinePoolGrant", **scope)
    api.expect(404, "getProjectMachinePoolGrant", **scope)
    api.expect(409, "createProjectMachinePoolGrant", data, headers=key, **project)
    api.call("deleteMachinePool", **target)
    api.expect(404, "getMachinePool", **target)
    api.call("deleteSecret", secretID=secret["id"], **org)


def _daemon(api, target, token):
    auth = {"Authorization": "Bearer " + token}
    mid = target["machineID"]
    boot = api.call("bootstrapDaemon", headers=auth)
    check(boot["machine_id"] == mid and boot["pqc_public_keys"] == api.call("getPublicKeyBundles"),
          "daemon bootstrap identity")
    check(boot["ws_url_template"] == f"ws://127.0.0.1:{api.port}/api/v1/daemon/runtimes/{{runtime_id}}/socket",
          "wrong daemon socket route")
    api.call("recordMachineFailure", query={"stage": "daemon_runtime", "capture_status": 1}, headers=auth)
    report = api.call("getMachine", **target)["failure_report"]
    check(report["output_truncated"] and report["output_tail"] == "", "failed output capture")
    info = {"stage": "startup_script", "exit_status": 2, "capture_status": 0}
    api.call("recordMachineFailure", Upload(b"fixture", "text/plain"), query=info, headers=auth)
    report = api.call("getMachine", **target)["failure_report"]
    check(report["stage"] == info["stage"] and report["exit_status"] == 2
          and report["output_tail"] == "fixture" and not report["output_truncated"], "failure report")
    tail = "é" * 4096
    update = {"stage": "daemon_update", "daemon_version": "1", "target_version": "2"}
    api.call("recordMachineFailure", Upload(("x" + tail).encode(), "text/plain; charset=utf-8"),
             query=update, headers=auth)
    api.expect(400, "recordMachineFailure", query={"stage": "unknown"}, headers=auth)
    api.expect(400, "recordMachineFailure", query={**info, "exit_status": 0}, headers=auth)
    api.expect(400, "recordMachineFailure", Upload(b"x" * 4098, "text/plain"), query=info, headers=auth)
    report = api.call("getMachine", **target)["failure_report"]
    check(all(report[k] == v for k, v in update.items()) and report["output_tail"] == tail
          and report["output_truncated"], "latest failure or Unicode tail lost")

    registration = {"daemon_instance_id": str(uuid.uuid4()), "daemon_version": "1",
                    "capacity": {"cores": 2}, "observed_platform": {"os": "test"}, "processes": []}
    started = api.call("registerMachineDaemonRuntime", registration, headers=auth)
    live = started["runtime"]
    session = {"runtimeID": live["id"], "headers": auth}
    check(live["machine_id"] == mid and live["org_id"] == target["orgID"]
          and all(live[k] == registration[k] for k in ("daemon_instance_id", "daemon_version", "capacity"))
          and live["state"] == "active" and live["ended_at"] is None
          and started["reconciliation"]["processes"] == [], "daemon runtime binding")
    check(datetime.fromisoformat(live["lease_expires_at"]) - datetime.fromisoformat(live["last_seen_at"])
          == timedelta(seconds=120) and live["next_heartbeat_after_ms"] == 1000 * boot["heartbeat_interval_seconds"],
          "daemon lease or heartbeat interval")
    # Prior process claims have no reconciliation implementation. An unsupported
    # claim cannot silently replace this machine's valid runtime.
    claim = {"process_id": mid.replace("mch_", "prc_"), "supervisor_instance_id": "fixture",
             "phase": "terminal", "supervisor_live": False, "execution_committed": True,
             "action_admission_closed": True, "resolved_action_seq": 0, "actions": []}
    api.expect(422, "registerMachineDaemonRuntime", {**registration, "processes": [claim]}, headers=auth)
    # BYO has no wake-capable provider. A rejected sleep must leave this session active.
    api.expect(409, "sleepMachineDaemonRuntime", **session)
    online = api.call("getMachine", **target)
    check(online["connection_state"] == "online" and "observed_platform" in online["metadata"],
          "registration or rejected sleep changed machine state")
    ended = api.call("endMachineDaemonRuntime", **session)
    check(ended["state"] == "ended" and ended["ended_at"] and ended["id"] == live["id"]
          and ended["state_reason_code"] == "graceful_end", "runtime did not end")
    check(ended == api.call("endMachineDaemonRuntime", **session), "runtime end retry")
    check(api.call("getMachine", **target)["connection_state"] == "offline", "ended machine still online")
    socket = api.call("registerMachineDaemonRuntime", registration, headers=auth)["runtime"]
    upgrade = {**auth, "Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13",
               "Sec-WebSocket-Key": base64.b64encode(secrets.token_bytes(16)).decode()}
    api.call("socketMachineDaemonRuntime", headers=upgrade, runtimeID=socket["id"])

    # No live process is created by enrollment. The in-process Rust tests supply
    # that fixture for successful file transfers.
    process = {"processID": claim["process_id"], "headers": auth}
    api.expect(404, "getDaemonGitCredentials", **process)
    api.expect(404, "uploadDaemonFile", Upload(b"fixture"), query={"filename": "file.bin"}, **process)
    api.expect(404, "downloadDaemonFile", **process)
    _skill_archive(api, target, auth)


def _skill_archive(api, target, auth):
    """No server path issues this capability yet, so sign it with the test server's key."""
    org = {"orgID": target["orgID"]}
    content = _archive("---\nname: review-helper\ndescription: Fixture\n---\nGuide\n", bytes(range(256)))
    skill = api.call("createSkill", _skill_upload(owner={"kind": "org"}, archive=content), **org)
    expires = int(time.time()) + 60

    def signed(machine):
        message = f"v1\n{skill['id']}\n{skill['revision_id']}\n{machine}\n{expires}".encode()
        return {**auth, "X-Skill-Download-Token": hmac.new(api.skill_key, message, hashlib.sha256).hexdigest()}

    request = {"skillID": skill["id"], "query": {"revision_id": skill["revision_id"], "expires_at": expires}}
    raw = api.call("getDaemonSkillArchive", headers=signed(target["machineID"]), **request)
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    check(raw == content and api.response_headers["X-Cobordum-Archive-Digest"] == digest,
          "skill archive bytes or digest changed")
    api.expect(401, "getDaemonSkillArchive", headers=auth, **request)
    api.expect(401, "getDaemonSkillArchive", headers=signed("mch_" + "a" * 26), **request)
    api.call("deleteSkill", **org, skillID=skill["id"])


def check_machines(api, project, mock):
    org = {"orgID": project["orgID"]}
    pid = project["projectID"]
    _pools(api, project, mock)
    key = {"Idempotency-Key": "machine"}
    body = {"display_name": "review-a", "cwd": "/work", "env": {"A": "one"}, "metadata": {"team": "dev"}}
    created = api.call("createMachine", body, headers=key, **org)
    target = {**org, "machineID": created["id"]}
    check(api.call("createMachine", body, headers=key, **org) == created, "duplicate machine")
    check(not api.call("listBYOMachineDaemonTokens", **target)["data"], "implicit daemon credential")
    edit = {"cwd": "/workspace", "env": {"B": "two"}}
    updated = api.call("updateMachine", edit, **target)
    check(updated["env"] == edit["env"] and updated["cwd"] == edit["cwd"]
          and api.call("getMachine", **target) == updated, "machine defaults readback")
    api.expect(400, "createBYOMachineDaemonToken", {}, headers=key, **target)
    issued = api.call("createBYOMachineDaemonToken", {"name": "review", "metadata": {"env": "dev"}}, **target)
    default = api.call("createBYOMachineDaemonToken", **target)
    tokens = api.call("listBYOMachineDaemonTokens", **target, query={"limit": 1})
    older = api.call("listBYOMachineDaemonTokens", **target, query={"cursor": tokens["next_cursor"]})
    check(default["token_record"]["name"] == "daemon" and tokens["data"] == [default["token_record"]]
          and older["data"] == [issued["token_record"]] and issued["token"] not in json.dumps(older),
          "token metadata or pagination")
    token = {**target, "tokenID": issued["token_record"]["id"]}
    revoked = api.call("revokeMachineDaemonToken", **token)
    check(revoked["revoked_at"] and revoked == api.call("revokeMachineDaemonToken", **token), "token revocation")

    scope = {"Idempotency-Key": "project-machine"}
    grant = {"machine_id": created["id"], "description": "Review", "metadata": {"team": "dev"}}
    direct = api.call("createProjectMachineGrant", grant, headers=scope, **project)
    detail = {**project, "grantID": direct["grant"]["id"]}
    check(direct["machine"] == updated and api.call("getProjectMachineGrant", **detail) == direct,
          "machine grant detail")
    enroll = {"display_name": "review-b", "token_name": "agent", "project_ids": [pid]}
    api.expect(400, "connectBYOMachine", {**enroll, "project_ids": [pid, pid]}, **org)
    connected = api.call("connectBYOMachine", enroll, **org)
    machine = connected["machine"]
    check(connected["token_record"]["name"] == "agent" and machine["connection_state"] == "offline"
          and [g["project_id"] for g in connected["project_grants"]] == [pid], "atomic enrollment")
    query = {"name": "review-*", "source_kind": "byo", "sort": "name", "limit": 1}
    for action, args in [("listVisibleMachines", org), ("listVisibleProjectMachines", project)]:
        page = api.call(action, query=query, **args)
        cursor = page["next_cursor"]
        second = api.call(action, query={**query, "cursor": cursor}, **args)
        check([m["id"] for m in page["data"] + second["data"]] == [created["id"], machine["id"]]
              and second["next_cursor"] is None, "machine pagination")
        api.expect(400, action, query={**query, "cursor": cursor, "name": "other"}, **args)
    grants = api.call("listProjectMachineGrants", query={"sort": "name"}, **project)
    check([r["grant"] for r in grants["data"]] == [direct["grant"], *connected["project_grants"]],
          "direct and automatic machine grants")
    api.call("deleteProjectMachineGrant", **detail)
    api.expect(409, "createProjectMachineGrant", grant, headers=scope, **project)
    api.expect(404, "getProjectMachineGrant", **detail)
    api.call("deleteMachine", **target)
    api.expect(409, "createMachine", body, headers=key, **org)
    target = {**org, "machineID": machine["id"]}
    _daemon(api, target, connected["token"])
    api.call("deleteMachine", **target)
    api.expect(404, "getMachine", **target)
    check(not api.call("listProjectMachineGrants", **project)["data"], "deleted machine left a grant")
