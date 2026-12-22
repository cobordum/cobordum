"""Public permission profiles and a local MCP server with a synthetic credential."""

from urllib.parse import urlencode

from . import check


def check_discovery(api, project, mock):
    registry = api.call("listMCPServers", query={"limit": 2})
    check(len(registry["data"]) <= 2, "MCP registry page limit")
    org = {"orgID": project["orgID"]}
    endpoint = mock + "/mcp"
    flow = api.call("startSecretMCPOAuth", {
        "mcp_url": endpoint, "name": "local discovery",
        "owner": {"kind": "project", "project_id": project["projectID"]},
        "metadata": {f"key-{i}": str(i) for i in range(15)},
    }, **org)
    callback = urlencode({"code": "local", "state": flow["state"]})
    _, result = api.send("GET", "/api/mcp-oauth/callback?" + callback)
    secret = result["secret"]["id"]
    discovery = api.call("listMCPServerTools", {
        "url": endpoint, "auth": {"type": "oauth", "secret_id": secret},
    }, **project)
    check([t["name"] for t in discovery["tools"]] == ["local_lookup"], "MCP discovery")
    label = {"flow_id": "unrelated"}
    api.call("updateSecret", {"metadata": label}, secretID=secret, **org)
    records = api.call("listSecrets", query={"mcp_oauth_flow_id": flow["flow_id"]}, **org)
    check([s["id"] for s in records["data"]] == [secret], "flow attribution lost on metadata edit")
    api.call("deleteSecret", secretID=secret, **org)


def check_permissions(api):
    catalog = api.call("getToolCatalog")
    tools = {t["name"]: t for t in catalog["built_in_tools"]}
    check(len(tools) == len(catalog["built_in_tools"]) and "tool_search" in tools, "duplicate/missing tools")
    for profile in [*tools.values(), catalog["mcp_tool_permissions"], catalog["custom_tool_permissions"]]:
        names = {m["name"] for m in profile["permission_modes"]}
        expected = {"always_allow"}
        if profile.get("name") != "tool_search":
            expected |= {"always_ask", "always_deny"}
        check(names == expected and profile["default_permission"]["mode"] in names, "permission modes")
