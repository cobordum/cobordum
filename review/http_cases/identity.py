"""Exercise identity, membership and actor lifecycles on a disposable installation."""

from . import check


def _client(api, token=None):
    """Use an independent browser or bearer principal while sharing coverage."""
    peer = type(api)(api.port, api.spec)
    peer.checked = api.checked
    peer.rejections = api.rejections
    if token is not None:
        peer.headers["Authorization"] = "Bearer " + token
    return peer


def _check_personal_tokens(member, user):
    created = member.call("createPersonalAccessToken", {"name": "Loopback"})
    record = created["token_record"]
    check(record["user_id"] == user["id"] and record["last_used_at"] is None, "new token owner")
    client = _client(member, created["token"])
    check(client.call("getCurrentUser")["user"] == user, "personal token identity")
    tokens = member.call("listPersonalAccessTokens")["data"]
    check(len(tokens) == 1 and tokens[0]["id"] == record["id"] and tokens[0]["last_used_at"],
          "personal token usage missing")
    revoked = member.call("revokePersonalAccessToken", tokenID=record["id"])
    check(revoked["revoked_at"] and revoked["id"] == record["id"], "personal token revocation")
    check(not member.call("listPersonalAccessTokens")["data"], "revoked personal token still listed")


def _check_actors(api, project):
    identity = {"provider_user_id": "participant", "provider_tenant_id": "first"}
    request = {**identity, "display_name": "Initial", "metadata": {"source": "local"}}
    created = api.call("putActor", request, **project)
    for field in ("provider", "provider_tenant_id", "display_name", "metadata"):
        api.expect(422, "putActor", {**request, field: None}, **project)
    check(api.call("putActor", request, **project) == created, "unchanged actor was rewritten")
    updated = api.call("putActor", {**identity, "display_name": ""}, **project)
    check(updated["id"] == created["id"] and updated["display_name"] == ""
          and updated["metadata"] == request["metadata"], "actor omitted fields overwritten")
    updated = api.call("putActor", {**identity, "metadata": {}}, **project)
    check(updated["metadata"] == {}, "actor metadata was not cleared")
    check(api.call("getActor", actorID=created["id"], **project) == updated, "actor readback")
    other = api.call("putActor", {**identity, "provider_tenant_id": "second"}, **project)
    check(other["id"] != created["id"], "actor tenant identity collapsed")
    selection = api.call("listActors", query={"provider": "external", **identity}, **project)
    check(selection["data"] == [updated["actor"]], "actor filters returned another tenant")


def _check_keys(api, org, project, owner_id):
    created = api.call("createOrgAPIKey", {"name": "Key", "org_role": "member"}, **org)
    key = created["api_key"]
    target = {**org, "keyID": key["id"]}
    grant = {**target, **project}
    check(key["created_by_user_id"] == owner_id, "missing key creator")
    check(api.call("getOrgAPIKey", **target)["api_key"] == key, "key readback")
    client = _client(api, created["token"])
    check([o["id"] for o in client.call("listOrganizations")["data"]] == [org["orgID"]],
          "key organization list")
    api.call("setOrgAPIKeyProjectRole", {"role": "developer"}, **grant)
    grants = api.call("listOrgAPIKeyProjectAccess", **target)["data"]
    check(len(grants) == 1 and grants[0]["role"] == "developer"
          and grants[0]["project_id"] == project["projectID"], "key project grant")
    access = client.call("listVisibleProjects", **org)["data"]
    check(len(access) == 1 and access[0]["access"]["can_manage"]
          and not access[0]["access"]["can_manage_access"], "developer permissions")
    api.call("removeOrgAPIKeyProjectRole", **grant)
    check(not client.call("listVisibleProjects", **org)["data"], "key removal did not clear access")
    api.expect(400, "updateOrgAPIKey", {}, **target)
    api.expect(422, "updateOrgAPIKey", {"name": "Invalid", "org_role": None}, **target)
    api.expect(422, "updateOrgAPIKey", {"name": None, "org_role": "admin"}, **target)
    unchanged = api.call("getOrgAPIKey", **target)["api_key"]
    check(unchanged["name"] == key["name"] and unchanged["org_role"] == key["org_role"],
          "invalid update partially applied to key")
    changed = api.call("updateOrgAPIKey", {"name": "Changed", "org_role": "admin"}, **target)
    check(changed["name"] == "Changed" and changed["org_role"] == "admin"
          and changed["last_used_at"], "key update")
    check(len(client.call("listVisibleProjects", **org)["data"]) == 2, "admin project inheritance")
    revoked = api.call("revokeOrgAPIKey", **target)
    check(revoked["revoked_at"] and revoked["org_role"] == "", "key revocation")
    check(api.call("revokeOrgAPIKey", **target) == revoked, "repeated revocation changed the key")
    check(api.call("listOrgAPIKeys", **org)["data"] == [revoked], "revoked key missing from list")
    api.expect(404, "updateOrgAPIKey", {"name": "Old"}, **target)


def _check_members(api, member, org, project, user):
    invite = {"email": user["email"], "role": "member"}
    withdrawn = api.call("createOrgInvitation", invite, **org)
    api.expect(409, "createOrgInvitation", invite, **org)
    check(api.call("listOrgInvitations", **org)["data"] == [withdrawn["invitation"]], "org invites")
    api.call("deleteOrgInvitation", invitationID=withdrawn["id"], **org)
    check(not member.call("listPendingInvitations")["data"], "withdrawn invitation was visible")
    for action, expected in [("declineInvitation", "declined"), ("acceptInvitation", "accepted")]:
        issued = api.call("createOrgInvitation", invite, **org)
        check(member.call("listPendingInvitations")["data"] == [issued["invitation"]],
              "missing pending invitation")
        response = member.call(action, invitationID=issued["id"])
        check(response["id"] == issued["id"] and response["status"]["status"] == expected,
              "wrong invitation decision")
        member.expect(409, action, invitationID=issued["id"])
        check(not api.call("listOrgInvitations", **org)["data"], "invitation still pending")
    target = {**org, "userID": user["id"]}
    grant = {**target, **project}
    current = member.call("getCurrentOrgMembership", **org)
    check(current["welcome_pending"] and current["role"] == "member", "initial member state")
    member.expect(400, "updateCurrentOrgMembership", {"welcome_pending": True}, **org)
    member.expect(422, "updateCurrentOrgMembership", {"display_name": "No", "unknown": 1}, **org)
    member.expect(422, "updateCurrentOrgMembership", {"display_name": "No", "welcome_pending": None}, **org)
    member.expect(422, "updateCurrentOrgMembership", {"display_name": None, "welcome_pending": False}, **org)
    check(member.call("getCurrentOrgMembership", **org) == current, "invalid member update partially applied")
    changed = member.call("updateCurrentOrgMembership",
                          {"welcome_pending": False, "display_name": "Alex"}, **org)
    check(not changed["welcome_pending"] and member.call("getCurrentOrgMembership", **org) == changed,
          "membership preferences not saved")
    page = api.call("listOrgMembers", query={"name": "a?e*", "sort": "name"}, **org)
    check([m["user_id"] for m in page["data"]] == [user["id"]], "member display-name filter")
    check(not member.call("listVisibleProjects", **org)["data"], "new member has implicit grants")
    api.call("setMemberProjectAccess", {"role": "viewer"}, **grant)
    grants = api.call("listMemberProjectAccess", **target)["data"]
    check(len(grants) == 1 and grants[0]["role"] == "viewer"
          and grants[0]["project_id"] == project["projectID"], "viewer grant missing")
    read = member.call("getProject", **project)
    check(read["access"] == {"can_read": True, "can_manage": False, "can_manage_access": False,
                             "can_operate": False}, "viewer permissions")
    overview = member.call("getOrgOverview", **org)
    check([p["id"] for p in overview["projects"]] == [project["projectID"]]
          and not any(overview[k] for k in ("project_activity", "recent_agents",
                                            "recent_agent_profiles", "referenced_agent_profiles")),
          "overview included another project's activity")
    api.call("removeMemberProjectAccess", **grant)
    check(not api.call("listMemberProjectAccess", **target)["data"], "removed member grant")
    promoted = api.call("updateOrgMember", {"role": "admin"}, **target)
    check(promoted["role"] == "admin" and promoted["created_at"] == current["created_at"],
          "member promotion changed join time")
    api.call("removeOrgMember", **target)
    check(not member.call("listOrganizations")["data"], "organization survived removal")


def _check_overview(api, org, project):
    cfg = api.call("createAgentConfig", {"source_format": "json", "source": {
        "instruction": "Local", "model": {"provider_config": "local-ollama", "name": "sample"},
    }}, **project)
    profile = api.call("createAgentProfile", {"name": "Local", "config": cfg["id"]}, **project)
    launch = {"profile": profile["id"]}
    previous = api.call("createAgent", launch, **project)["agent"]
    api.call("archiveAgent", agentID=previous["id"], **project)
    active = api.call("createAgent", launch, **project)["agent"]
    view = api.call("getOrgOverview", **org)
    check(view["projects"][0]["id"] == project["projectID"]
          and view["project_activity"] == [{"project_id": project["projectID"],
                                            "last_active_at": active["updated_at"]}],
          "project activity did not reflect the latest launch")
    check([a["id"] for a in view["recent_agents"]] == [active["id"]], "recent active agents")
    check([p["id"] for p in view["recent_agent_profiles"]] == [profile["id"]], "recent profiles")
    check(view["referenced_agent_profiles"] == [{"id": profile["id"], "name": "Local",
                                                 "agent_count": 2}], "profile launch count")


def check_identity(api):
    owner = api.call("getCurrentUser")["user"]
    member = _client(api)
    member.sign_up(api.log, "member@example.com")
    user = member.call("getCurrentUser")["user"]
    check(user["id"] != owner["id"] and user["email"] == "member@example.com", "second local account")
    _check_personal_tokens(member, user)

    setup = api.call("createOrganization", {"name": "Identity review"})
    org = {"orgID": setup["organization"]["id"]}
    default = {**org, "projectID": setup["default_project"]["id"]}
    extra = api.call("createProject", {"name": "Another"}, **org)
    project = {**org, "projectID": extra["id"]}
    api.expect(409, "updateOrgMember", {"role": "admin"}, userID=owner["id"], **org)
    _check_actors(api, project)
    _check_keys(api, org, project, owner["id"])
    _check_overview(api, org, default)
    _check_members(api, member, org, project, user)
    member.call("deleteCurrentUser")
    changed = api.call("updateProject", {"name": "Renamed"}, **project)
    check(api.call("getProject", **project)["project"] == changed["project"], "project rename")
    first = api.call("listVisibleProjects", query={"limit": 1}, **org)
    check(first["next_cursor"] and first["data"][0]["id"] == project["projectID"], "project order")
    api.call("deleteProject", **project)
    last = api.call("listVisibleProjects", query={"cursor": first["next_cursor"]}, **org)
    check([p["id"] for p in last["data"]] == [default["projectID"]], "lost next project on deletion")
    check([p["id"] for p in api.call("listVisibleProjects", **org)["data"]] == [default["projectID"]],
          "deleted project still visible")
    api.call("deleteOrganization", **org)
    check(all(o["id"] != org["orgID"] for o in api.call("listOrganizations")["data"]),
          "deleted organization still visible")
