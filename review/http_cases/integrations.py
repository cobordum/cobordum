"""Outbound destinations, manual integration setup and local repository discovery."""

import contextlib
import json
import sqlite3

from . import check


def _check_event_rollback(api, project, agent):
    if api.database is None:
        return
    scope = {**project, "agentID": agent}
    prior = api.call("getAgent", **scope)["agent"]["current_config_id"]
    events = api.call("listEvents", **scope)
    edit = {"source_format": "json", "source": {
        "instruction": "Reject if the associated webhook cannot be saved",
        "model": {"provider_config": "local-ollama", "name": "sample"},
    }, "expected_current_config_id": prior}
    # A config change inserts a control, appends an event, then stages the job.
    # An error on that last write must make the whole edit invisible.
    with contextlib.closing(sqlite3.connect(api.database, isolation_level=None)) as db:
        db.execute("""CREATE TRIGGER reject_delivery BEFORE INSERT ON resources
                      WHEN NEW.kind = 'webhook_delivery'
                      BEGIN SELECT RAISE(ABORT, 'simulated delivery insertion failure'); END""")
        try:
            api.expect(500, "updateAgentConfig", edit, **scope)
        finally:
            db.execute("DROP TRIGGER reject_delivery")
    check(api.call("getAgent", **scope)["agent"]["current_config_id"] == prior,
          "failed delivery insertion published the agent config")
    check(api.call("listEvents", **scope) == events,
          "failed delivery insertion published an event")


def _check_webhooks(api, project, mock, agent, profile, secret):
    body = {"url": mock + "/events", "event_types": ["agent_input", "model_output"]}
    webhook = api.call("createEventWebhook", {
        **body, "scope": {"type": "agent", "agent_id": agent}, "signing_secret_id": secret,
    }, **project)
    target = {**project, "webhookID": webhook["id"]}
    check(webhook["payload_format"] == "envelope", "structured webhook default")
    check(api.call("getEventWebhook", **target) == webhook, "webhook readback")
    _check_event_rollback(api, project, agent)
    api.expect(409, "createEventWebhook", {**body, "scope": webhook["scope"]}, **project)
    changed = api.call("updateEventWebhook", {
        "scope": {"type": "profile", "agent_profile_id": profile},
        "event_types": ["tool_call_update"], "signing_secret_id": None,
    }, **target)
    check("signing_secret_id" not in changed and "agent_id" not in changed, "stale webhook fields")
    legacy = api.call("createEventWebhook", {**body, "scope_type": "project"}, **project)
    check(legacy["payload_format"] == "raw", "legacy webhook default")
    query = {"scope_type": "profile", "agent_profile_id": profile}
    selected = api.call("listEventWebhooks", query=query, **project)
    check(selected["data"] == [changed["event_webhook"]], "webhook filter")
    api.call("deleteEventWebhook", **target)
    api.expect(404, "getEventWebhook", **target)
    api.call("deleteEventWebhook", webhookID=legacy["id"], **project)


def _check_exporters(api, project, mock, secret):
    exporter = api.call("createOtelExporter", {
        "endpoint": mock + "/v1/traces", "sample_percent": 12.5,
        "headers": {"X-Client": "local"}, "secret_headers": {"X-Review": secret},
        "auth_kind": "api_key_header", "auth_options": {"header_name": "X-Key"},
        "credential_secret_id": secret,
    }, **project)
    target = {**project, "exporterID": exporter["id"]}
    check(api.call("getOtelExporter", **target) == exporter, "exporter readback")
    api.expect(400, "updateOtelExporter", {"variant": "braintrust", "encoding": "json"}, **target)
    check(api.call("getOtelExporter", **target) == exporter, "rejected update changed exporter")
    changed = api.call("updateOtelExporter", {
        "variant": "langfuse", "encoding": "json", "auth_kind": "none",
        "credential_secret_id": None, "secret_headers": {}, "enabled": False,
    }, **target)
    check("credential_secret_id" not in changed and changed["auth_options"] == {}
          and changed["secret_headers"] == {}, "stale exporter credentials")
    for action in ("listOrgOtelExporters", "listOtelExporters"):
        page = api.call(action, **project)
        check(page["data"] == [changed["otel_exporter"]], "exporter list")
    api.call("deleteOtelExporter", **target)
    api.expect(404, "getOtelExporter", **target)


def _check_subscription(api, target, agent, conversation, expected):
    body = {"agent_id": agent["id"], "conversation": conversation}
    subscription = api.call("createIntegrationSubscription", body, **target)
    sub = {**target, "subscriptionID": subscription["id"]}
    check(subscription["agent_name"] == agent["name"] and subscription["conversation"] == expected,
          "subscription address or target")
    check(api.call("createIntegrationSubscription", body, **target) == subscription, "duplicate subscription")
    check(api.call("getIntegrationSubscription", **sub) == subscription, "subscription readback")
    page = api.call("listIntegrationSubscriptions", **target)
    check(page["data"] == [subscription["subscription"]], "subscription list")
    api.call("deleteIntegrationSubscription", **sub)
    api.expect(404, "getIntegrationSubscription", **sub)


def _check_setups(api, project, agent, secret):
    definitions = api.call("listIntegrationDefinitions", **project)
    kinds = {d["integration_kind"] for d in definitions["data"]}
    check(kinds == {"slack_thread", "discord_thread", "github_pr"}, "integration definitions")
    slack = api.call("createIntegration", {"name": "review-slack", "kind": "slack_thread"}, **project)
    target = {**project, "integrationID": slack["id"]}
    api.expect(503, "createIntegrationOAuthSetup", {
        "client_id": "local", "client_secret": "local", "signing_secret": "local",
    }, **target)
    api.expect(503, "createIntegrationSlackSetup", {
        "app_name": "local", "app_configuration_token": "local",
    }, **target)
    check(api.call("getIntegration", **target) == slack, "unsupported setup changed integration")
    revision = slack["setup_revision"]
    marker = "local-review-callback"
    plan = {"expected_setup_revision": revision, "credentials": {"signing_secret": marker},
            "provider_agent_display_name": " Review ", "provider_tenant_id": "T100"}
    linked = api.call("createIntegrationSlackSetup", plan, **target)
    check(linked["setup_revision"] == revision + 1 and linked["state"] == "active"
          and linked["provider_agent_display_name"] == "Review" and marker not in json.dumps(linked),
          "manual Slack setup")
    api.expect(409, "configureIntegration", plan, **target)
    address = {"channel_id": "C100", "thread_ts": "100.020"}
    _check_subscription(api, target, agent, address, address)
    disabled = api.call("updateIntegration", {"enabled": False}, **target)
    check(disabled["state"] == "disconnected", "disabled integration still active")
    disconnected = api.call("disconnectIntegration", **target)
    check(not disconnected["connected"] and "credential_secret_id" not in disconnected, "disconnect")
    api.call("deleteSecret", secretID=linked["credential_secret_id"], orgID=project["orgID"])

    discord = api.call("createIntegration", {
        "name": "review-discord", "integration_kind": "discord_thread",
    }, **project)
    chat = {**project, "integrationID": discord["id"]}
    linked = api.call("configureIntegration", {
        "credential_secret_id": secret, "provider_config": {"public_key": "ab" * 32},
    }, **chat)
    check(linked["provider_config"] == {"public_key": "ab" * 32}, "Discord settings")
    _check_subscription(api, chat, agent, {"thread_id": "10", "channel_id": "11"}, {"thread_id": "10"})

    github = api.call("createIntegration", {
        "name": "review-github", "integration_kind": "github_pr",
    }, **project)
    git = {**project, "integrationID": github["id"]}
    api.expect(503, "inspectIntegrationGitHubInstallations", {"credential_secret_id": secret}, **git)
    api.expect(503, "createIntegrationGitHubSetup", {"expected_setup_revision": 1}, **git)
    api.expect(409, "listIntegrationGitHubRepositories", **git)
    for invalid in (
        {"repositories": [{"id": -1, "name": "invalid"}]},
        {"installation_id": 25, "settings": {"installation_id": 26}},
        {"settings": {"repositories": [{"id": 4}, {"id": 4}]}},
    ):
        api.expect(400, "configureIntegration", invalid, **git)
    api.expect(400, "updateIntegration", {"settings": {"provider_agent_display_name": "é" * 257}}, **git)
    check(api.call("getIntegration", **git) == github, "rejected settings changed setup revision")
    repos = [{"id": n, "full_name": f"local/repo-{n}"} for n in range(1, 102)]
    api.call("createIntegrationGitHubSetup", {
        "expected_setup_revision": github["setup_revision"], "repositories": repos,
        "installation_id": 25,
    }, **git)
    first = api.call("listIntegrationGitHubRepositories", **git)
    query = {"cursor": first["next_cursor"]}
    last = api.call("listIntegrationGitHubRepositories", query=query, **git)
    check(len(first["data"]) == 100 and last["data"] == [{"id": 101, "name": "repo-101"}]
          and last["next_cursor"] is None, "GitHub repository paging")
    address = {"repository_id": "101", "pull_request": 2}
    _check_subscription(api, git, agent, address, address)
    api.call("configureIntegration", {"repositories": [{"id": 7}]}, **git)
    api.expect(400, "listIntegrationGitHubRepositories", query=query, **git)
    legacy = api.call("listIntegrationGitHubRepositories", **git)
    check(legacy["data"] == [{"id": 7, "name": ""}], "ID-only local repository")

    for action in ("listIntegrations", "listOrgIntegrations"):
        query = {"limit": 1, "name": "review-*"}
        ids = []
        for _ in range(3):
            page = api.call(action, query=query, **project)
            check(len(page["data"]) == 1 and marker not in json.dumps(page), "integration list")
            ids.append(page["data"][0]["id"])
            query["cursor"] = page["next_cursor"]
        check(ids == [github["id"], discord["id"], slack["id"]] and query["cursor"] is None,
              "integration ordering and paging")
    for item in (target, chat, git):
        api.call("deleteIntegration", **item)
        api.expect(404, "getIntegration", **item)


def check_integrations(api, project, mock):
    model = {"provider_config": "local-ollama", "name": "sample"}
    config = api.call("createAgentConfig", {
        "source_format": "json", "source": {"instruction": "Receive subscriptions", "model": model},
    }, **project)
    profile = api.call("createAgentProfile", {"name": "receiver", "config": config["id"]}, **project)
    agent = api.call("createAgent", {"profile": profile["id"], "name": "inbox"}, **project)["agent"]
    secret = api.call("createSecret", {
        "name": "local delivery", "owner": {"kind": "project", "project_id": project["projectID"]},
        "material": {"kind": "generic", "value": "review-loopback"},
    }, orgID=project["orgID"])
    _check_webhooks(api, project, mock, agent["id"], profile["id"], secret["id"])
    _check_exporters(api, project, mock, secret["id"])
    _check_setups(api, project, agent, secret["id"])
    api.call("deleteSecret", secretID=secret["id"], orgID=project["orgID"])
