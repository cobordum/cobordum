"""Round-trip project memory, grants and owned resources through the public API."""
import json

from . import Upload, check


def check_memory(api, project):
    org = {"orgID": project["orgID"]}
    created = []
    for name in ("review-logs", "review-daily"):
        store = api.call("createMemoryStore", {"name": name, "description": "Review"}, **project)
        created.append(store["id"])
    target = {"memoryStoreID": store["id"], **project}
    check(api.call("getMemoryStore", **target) == store, "store readback")
    new = api.call("updateMemoryStore", {"description": "Daily notes", "agent_access": "read"}, **target)
    check(new["description"] == "Daily notes" and new["agent_access"] == "read", "store update")
    for action, scope in [("listOrgMemoryStores", org), ("listMemoryStores", project)]:
        query = {"name": "review-*", "limit": 1}
        page = api.call(action, query=query, **scope)
        check([s["name"] for s in page["data"]] == ["review-daily"], "store order")
        page2 = api.call(action, query={**query, "cursor": page["next_cursor"]}, **scope)
        check(len(page2["data"]) == 1 and page2["next_cursor"] is None, "memory cursor")
        check(page2["data"][0]["id"] == created[0], "wrong memory store on next page")
        api.expect(400, action, query={"name": "other", "cursor": page["next_cursor"]}, **scope)
    binary = bytes(range(256)) + b"\x00\xff"
    paths = ["week/today.bin", "week/yesterday.bin", "latest.bin"]
    files = [api.call("writeMemoryFile", Upload(binary), query={"path": path}, **target) for path in paths]
    check(api.call("downloadMemoryFile", query={"path": paths[0]}, **target) == binary, "byte readback")
    root = api.call("listMemoryFiles", **target)
    check([f["type"] for f in root["data"]] == ["file", "directory"], "recursive listing at root")
    query = {"path": "week", "limit": 1}
    page = api.call("listMemoryFiles", query=query, **target)
    second = api.call("listMemoryFiles", query={**query, "cursor": page["next_cursor"]}, **target)
    check([f["path"] for f in page["data"] + second["data"]] == paths[:2], "file pagination")
    api.expect(400, "listMemoryFiles", query={"cursor": page["next_cursor"]}, **target)
    api.expect(409, "writeMemoryFile", Upload(b"new"), query={"path": paths[0]}, **target)
    api.expect(409, "deleteMemoryFile", query={"path": paths[0]}, **target)
    for item in files:
        api.call("deleteMemoryFile", query={"path": item["path"], "expected_digest": item["digest"]}, **target)
    api.call("deleteMemoryStore", **target)
    api.call("deleteMemoryStore", memoryStoreID=created[0], **project)


def check_secrets(api, project):
    org = {"orgID": project["orgID"]}
    pid = project["projectID"]
    unique = "loopback-secret-material-65534"
    base = {"material": {"kind": "generic", "value": unique}, "name": "Team", "metadata": {"env": "review"}}
    created = []
    for owner in [{"kind": "org"}, {"kind": "project", "project_id": pid}, {"kind": "user"}]:
        data = {**base, "name": "Team " + owner["kind"], "owner": owner}
        secret = api.call("createSecret", data, **org)
        check(secret["owner"]["kind"] == owner["kind"], "wrong resource owner")
        check(secret["current_version_number"] == 1 and secret["payload_keys"] == ["value"], "version")
        target = {**org, "secretID": secret["id"]}
        check(api.call("getSecret", **target) == secret, "secret readback")
        check(unique not in json.dumps(secret), "material must stay private")
        created.append(target)
    query = {"name": "team *", "sort": "name", "metadata[env]": "review", "kind": "generic", "limit": 1}
    found = []
    while True:
        page = api.call("listSecrets", query=query, **org)
        check(len(page["data"]) == 1 and unique not in json.dumps(page), "secret list")
        found.append(page["data"][0]["id"])
        if page["next_cursor"] is None:
            break
        check(len(found) <= len(created), "unbounded secret cursor")
        query["cursor"] = page["next_cursor"]
    check(found == [s["secretID"] for s in created], "secret ordering and visibility")
    api.expect(400, "listSecrets", query={**query, "metadata[env]": "missing"}, **org)
    by_owner = {"owner_kind": "project", "owner_project_id": pid}
    check(len(api.call("listSecrets", query=by_owner, **org)["data"]) == 1, "project filter")
    api.expect(400, "listSecrets", query={"owner_kind": "project"}, **org)
    shared, local, private = created
    renamed = api.call("updateSecret", {"name": "Updated", "metadata": {"region": "east"}}, **shared)
    check(renamed["metadata"] == {"region": "east"}, "replace secret metadata")
    api.expect(400, "createSecretVersion", {"material": {"kind": "oauth_token_set", "access_token": unique}}, **shared)
    rotated = api.call("createSecretVersion", {"material": base["material"]}, **shared)
    check(rotated["current_version_number"] == 2 and unique not in json.dumps(rotated), "secret rotation")
    grant = api.call("createSecretGrant", {"target_project_id": pid}, **shared)
    g = {**shared, "grantID": grant["id"]}
    check(api.call("getSecretGrant", **g) == grant, "grant detail")
    item = api.call("listSecretGrants", **shared)["data"][0]
    check(item["grant"]["id"] == g["grantID"] and item["target_project"]["id"] == pid, "grant target")
    for record, source in [(shared, "grant"), (local, "direct")]:
        result = api.call("getProjectAvailableSecret", **project, secretID=record["secretID"])
        provenance = result["availability"]
        check(provenance["source"] == source and provenance["project_id"] == pid, "secret availability")
        if source == "grant":
            check(provenance["grant_id"] == grant["id"], "actual grant ID is required")
        page = api.call("listProjectAvailableSecrets", query={"availability_source": source}, **project)
        check(page["data"] == [result], "availability filter")
    api.expect(404, "getProjectAvailableSecret", **project, secretID=private["secretID"])
    api.call("deleteSecretGrant", **g)
    api.expect(404, "getSecretGrant", **g)
    api.expect(404, "getProjectAvailableSecret", **project, secretID=shared["secretID"])
    for target in created:
        api.call("deleteSecret", **target)
    for material in [
        {"kind": "oauth_token_set", "access_token": unique, "access_token_expires_in_seconds": 3600,
         "refresh": {"client_id": "test", "token_endpoint": "https://example.invalid/token",
                     "refresh_token": unique, "resource": "https://example.invalid/mcp"}},
        {"kind": "aws_credentials", "access_key_id": "example", "secret_access_key": unique},
        {"kind": "github_app_credentials", "app_id": "7", "private_key": unique, "webhook_secret": unique},
    ]:
        data = {"owner": {"kind": "org"}, "name": "Fixture", "material": material}
        meta = api.call("createSecret", data, **org)
        check(unique not in json.dumps(meta) and meta["kind"] == material["kind"], "typed secret material")
        api.call("deleteSecret", secretID=meta["id"], **org)


def _archive(markdown, binary):
    import io
    import tarfile

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", format=tarfile.USTAR_FORMAT) as pack:
        for path, body in [("SKILL.md", markdown.encode()), ("examples/payload", binary)]:
            entry = tarfile.TarInfo("review-helper/" + path)
            entry.size = len(body)
            pack.addfile(entry, io.BytesIO(body))
    return buffer.getvalue()


def _skill_upload(**parts):
    boundary = "cobordum-upload-case"
    data = bytearray()
    for name, value in parts.items():
        content = f'form-data; name="{name}"'
        if name == "archive":
            content += '; filename="skill.tar.gz"'
            mime = "application/gzip"
        elif name == "owner":
            mime = "application/json"
            value = json.dumps(value).encode()
        else:
            mime = "text/plain"
            value = value.encode()
        data += (f"--{boundary}\r\nContent-Disposition: {content}\r\nContent-Type: {mime}\r\n\r\n").encode()
        data += value + b"\r\n"
    data += f"--{boundary}--\r\n".encode()
    return Upload(bytes(data), f"multipart/form-data; boundary={boundary}")


def check_skills(api, project):
    org = {"orgID": project["orgID"]}
    pid = project["projectID"]
    text = "---\nname: review-helper\ndescription: Draft\n---\nGuide\n"
    binary = bytes(range(256))
    content = _archive(text, binary)
    skill = api.call("createSkill", _skill_upload(owner={"kind": "org"}, archive=content), **org)
    target = {**org, "skillID": skill["id"]}
    check(api.call("getSkill", **target) == skill, "skill readback with archive")
    changed = api.call("updateSkill", _skill_upload(skill_md=text.replace("Draft", "Reviewed")), **target)
    check(changed["id"] == skill["id"] and changed["revision"] == 2, "skill revision")
    check(changed["revision_id"] != skill["revision_id"] and changed["description"] == "Reviewed",
          "skill metadata was not refreshed")
    check({"path": "examples/payload", "size": len(binary)} in changed["files"], "binary file lost in edit")
    grant = api.call("createSkillGrant", {"target_project_id": pid}, **target)
    detail = {**target, "grantID": grant["id"]}
    check(api.call("getSkillGrant", **detail) == grant, "grant detail")
    item = api.call("listSkillGrants", **target)["data"][0]
    check(item["grant"]["id"] == grant["id"] and item["target_project"]["id"] == pid, "grant target")
    second = api.call("createSkill", _skill_upload(owner={"kind": "project", "project_id": pid},
                                                  archive=content), **org)
    page = api.call("listSkills", query={"sort": "name", "limit": 1}, **org)
    other = api.call("listSkills", query={"sort": "name", "cursor": page["next_cursor"]}, **org)
    check([s["id"] for s in page["data"] + other["data"]] == sorted((skill["id"], second["id"])),
          "skill cursor lost a matching name")
    for record, source in [(skill, "grant"), (second, "direct")]:
        result = api.call("listProjectAvailableSkills", query={"availability_source": source}, **project)
        check([s["skill"]["id"] for s in result["data"]] == [record["id"]], "skill availability")
        access = result["data"][0]
        check(access["availability"]["source"] == source and access["project_id"] == pid, "skill ownership")
        if source == "grant":
            check(access["availability"]["grant_id"] == grant["id"], "wrong skill grant")
    api.call("deleteSkillGrant", **detail)
    check(len(api.call("listProjectAvailableSkills", **project)["data"]) == 1, "stale skill grant")
    api.call("deleteSkill", **target)
    api.call("deleteSkill", **org, skillID=second["id"])


def check_artifacts(api, provider, project):
    """Use a real memory tool and split a multibyte character at the byte bound."""
    import hashlib
    import re
    import time

    store = api.call("createMemoryStore", {"name": "tool-output", "description": "Review"}, **project)
    text = "a" + "界" * 20480 + "last-line"
    raw = text.encode("utf-8")
    api.call("writeMemoryFile", Upload(raw), query={"path": "notes.txt"}, memoryStoreID=store["id"], **project)
    config = api.call("createAgentConfig", {"source_format": "json", "source": {
        "instruction": "Read notes",
        "model": {"provider_config": "local-ollama", "name": "sample"},
        "memory_stores": [{"name": "tool-output", "access": "read"}],
    }}, **project)
    provider.next_tool["sample"] = "storage_read"
    launch = api.call("createAgent", {
        "config": config["id"], "sync": True,
        "initial_input": {"content_blocks": [{"type": "text", "text": "Read the notes"}]},
    }, **project)
    agent = {**project, "agentID": launch["agent"]["id"]}
    deadline = time.monotonic() + 10
    while True:
        rows = api.call("listEvents", **agent)["data"]
        result = [e for e in rows if e["event_kind"] == "tool_result"]
        if result:
            break
        check(time.monotonic() < deadline, "memory read did not return a tool result")
        time.sleep(0.03)
    check(len(result) == 1 and result[0]["outcome"] == "succeeded", "memory read failed")
    blocks = result[0]["content_blocks"]
    preview = blocks[0]["text"]
    suffix = re.search(r"\n\n\[Output truncated: full (\d+) bytes saved to /artifacts/(art_[a-z2-7]{26})\]$", preview)
    check(suffix and int(suffix[1]) == len(raw), "artifact link missing or wrong byte count")
    artifact = {**agent, "artifactID": suffix[2]}
    meta = api.call("getArtifact", **artifact)
    check(meta["artifact"] == {k: v for k, v in meta.items() if k != "artifact"}, "metadata disagreement")
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    check(meta["digest"] == digest and meta["size_bytes"] == len(raw)
          and meta["agent_id"] == agent["agentID"], "artifact metadata")
    check(api.call("getArtifactContent", **artifact) == raw, "artifact was truncated")
    headers = api.response_headers
    check(headers["Content-Type"] == meta["content_type"] == "text/plain", "artifact type")
    check(headers["ETag"] == f'"{digest}"' and headers["Content-Disposition"] == "attachment"
          and headers["Cache-Control"] == "no-store" and headers["X-Content-Type-Options"] == "nosniff",
          "artifact download headers")
    check(len(blocks) == 1 and preview[:suffix.start()] == raw[:8192].decode("utf-8", "ignore"),
          "tool preview exceeded its byte bound or duplicated unbounded structured output")
    other = api.call("createAgent", {"config": config["id"]}, **project)["agent"]["id"]
    for op in ("getArtifact", "getArtifactContent"):
        api.expect(404, op, **{**artifact, "agentID": other})
        api.expect(400, op, **{**artifact, "artifactID": other})
