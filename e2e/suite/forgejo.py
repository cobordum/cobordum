"""Signed webhooks and repository discovery against a real Git forge."""

import base64
import json

from . import API, FORGEJO, PASSWORD, USER, agent, check, eventually, request, sign_up

LOGIN = (USER.split("@")[0], PASSWORD)


def forge(method, path, data=None, expected=(200, 201)):
    status, _, body = request(FORGEJO + path, data, method=method, basic=LOGIN)
    check(status in expected, f"Forgejo {method} {path}: {status} {body[:300]}")
    return json.loads(body) if body else None


def run(spec):
    api, project = sign_up(spec, "forge")
    repo = forge("POST", "/user/repos", {"name": "demo", "auto_init": True, "default_branch": "main"})
    token = forge("POST", f"/users/{LOGIN[0]}/tokens", {
        "name": "cobordum", "scopes": ["read:repository", "read:user"]})["sha1"]
    worker = agent(api, project, "forge")
    created = api.call("createIntegration", {"name": "forgejo", "integration_kind": "github_pr"}, **project)
    target = {**project, "integrationID": created["id"]}
    api.call("configureIntegration", {
        "credentials": {"webhook_secret": "e2e-hook-secret", "access_token": token},
        "settings": {"api_base_url": FORGEJO},
    }, **target)
    api.call("createIntegrationSubscription", {
        "agent_id": worker, "event_kinds": ["commit"],
        "conversation_kind": "repository", "conversation_key": str(repo["id"]),
    }, **target)

    hook = f"http://{API}/api/integrations/github/events"
    # Forgejo signs the second copy of every event with the wrong key.
    for key in ("e2e-hook-secret", "not-the-secret"):
        forge("POST", f"/repos/{repo['full_name']}/hooks", {
            "type": "forgejo", "active": True, "events": ["push", "issue_comment", "pull_request_comment"],
            "config": {"url": hook, "content_type": "json", "secret": key}})

    scope = {**project, "agentID": worker}

    def answered(marker, turns):
        eventually(f"'{marker}' to reach the agent",
                   lambda: marker in json.dumps(api.call("listEvents", **scope)))
        eventually(f"the answer to '{marker}'",
                   lambda: (a := api.call("getAgent", **scope)["agent"])["turn_counter"] >= turns
                   and a["activity_state"] == "idle")
        seen = [event for event in api.call("listEvents", **scope)["data"] if marker in json.dumps(event)]
        check(len(seen) == 1, f"a badly signed copy was admitted: {json.dumps(seen)}")
        check(api.call("getAgent", **scope)["agent"]["turn_counter"] == turns, "one event ran more than one turn")

    def commit(path, message, **branch):
        forge("POST", f"/repos/{repo['full_name']}/contents/{path}", {
            "content": base64.b64encode(b"hello").decode(), "message": message, **branch})

    commit("a.txt", "e2e push marker", branch="main")
    answered("e2e push marker", 1)

    api.call("createIntegrationSubscription", {
        "agent_id": worker, "event_kinds": ["discussion_comment"],
        "conversation": {"repository_id": str(repo["id"]), "pull_request": 1},
    }, **target)
    # Creating the branch is itself a push, which the first subscription delivers.
    commit("b.txt", "e2e branch marker", branch="main", new_branch="topic")
    answered("e2e branch marker", 2)
    pull = forge("POST", f"/repos/{repo['full_name']}/pulls", {"title": "Topic", "head": "topic", "base": "main"})
    check(pull["number"] == 1, "unexpected pull request number")
    forge("POST", f"/repos/{repo['full_name']}/issues/1/comments", {"body": "e2e comment marker"})
    answered("e2e comment marker", 3)

    page = api.call("listIntegrationGitHubRepositories", **target)
    check(page["data"] == [{"id": repo["id"], "name": "demo"}], f"repository discovery: {page['data']}")
