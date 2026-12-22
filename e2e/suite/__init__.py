"""End-to-end cases against real services. Runs inside the disposable network."""

import base64
import io
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "review"))

from http_cases import check  # noqa: E402
from http_contracts import Client, Provider  # noqa: E402

API = os.environ.get("E2E_API", "172.30.77.2:8000")
DRIVER = os.environ.get("E2E_DRIVER", "172.30.77.20:9000")
RAUTHY = os.environ.get("E2E_RAUTHY", "http://172.30.77.10:8080/auth/v1")
OPENOBSERVE = os.environ.get("E2E_OPENOBSERVE", "http://172.30.77.12:5080/api/default")
FORGEJO = os.environ.get("E2E_FORGEJO", "http://172.30.77.11:3000/api/v1")
ENGINE = os.environ.get("E2E_ENGINE", "http://172.30.77.13:2375")
USER, PASSWORD = "e2e@example.test", "E2e-local-only-1"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


OPENER = urllib.request.build_opener(NoRedirect, urllib.request.ProxyHandler({}))


def request(url, data=None, *, method=None, headers=None, basic=None):
    """Return (status, headers, body) for any HTTP outcome."""
    headers = {"Content-Type": "application/json", **(headers or {})}
    if basic:
        headers["Authorization"] = "Basic " + base64.b64encode(":".join(basic).encode()).decode()
    body = data if data is None or isinstance(data, bytes) else json.dumps(data).encode()
    call = urllib.request.Request(url, body, headers, method=method)
    try:
        with OPENER.open(call, timeout=20) as reply:
            return reply.status, reply.headers, reply.read()
    except urllib.error.HTTPError as error:
        with error:
            return error.code, error.headers, error.read()


def eventually(what, probe, seconds=30):
    """Poll until probe returns a truthy value. A probe error is not a pass."""
    deadline, last = time.monotonic() + seconds, None
    while True:
        try:
            if value := probe():
                return value
        except OSError as error:
            last = error
        check(time.monotonic() < deadline, f"timed out waiting for {what}" + (f": {last}" if last else ""))
        time.sleep(0.2)


class Harness(Provider):
    """Scripted model, mailbox and an MCP server that trusts only live Rauthy tokens."""

    mail, scripts, tokens = {}, {}, []

    def do_POST(self):
        if self.path == "/api/chat":
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            model = json.loads(raw)["model"]
            if calls := self.scripts.get(model):
                name, arguments = calls.pop(0)
                return self.reply({
                    "model": model, "done": True, "done_reason": "stop",
                    "message": {"role": "assistant", "content": "", "tool_calls": [
                        {"id": "call", "function": {"name": name, "arguments": arguments}}]},
                    "prompt_eval_count": 12, "eval_count": 2,
                })
            self.rfile = io.BytesIO(raw)
            return super().do_POST()
        if self.path == "/emails":
            message = self.body()
            self.mail[message["to"]] = message["text"]
            return self.reply({"id": "local"})
        if self.path == "/mcp":
            auth = self.headers.get("Authorization", "")
            status, _, claims = request(RAUTHY + "/oidc/userinfo", headers={"Authorization": auth})
            if status != 200:
                return self.send_error(401)
            self.tokens.append((auth.removeprefix("Bearer "), json.loads(claims)))
            call = self.body()
            return self.reply({"id": call.get("id"), "jsonrpc": "2.0", "result": {
                "serverInfo": {"name": "e2e", "version": "1"},
                "tools": [{"name": "e2e_lookup", "inputSchema": {"type": "object"}}],
            }})
        return super().do_POST()

    def body(self):
        return json.loads(self.rfile.read(int(self.headers["Content-Length"])))


def sign_up(spec, name):
    host, port = API.split(":")
    api = Client(int(port), spec, host=host)
    email = f"{name}-{secrets.token_hex(4)}@example.test"
    api.send("POST", "/api/auth/signup", {"email": email})
    text = eventually("the verification email", lambda: Harness.mail.get(email))
    token = re.search(r"verify-email#token=([a-f0-9]+)", text)
    check(token, "verification email has no token")
    _, session = api.send("POST", "/api/auth/email/verify", {
        "token": token[1], "display_name": name, "password": secrets.token_hex(18) + "Ca4!",
    })
    api.headers["X-Cobordum-CSRF"] = session["csrf_token"]
    created = api.call("createOrganization", {"name": f"E2E {name}"})
    return api, {"orgID": created["organization"]["id"], "projectID": created["default_project"]["id"]}


def secret(api, project, name, value):
    return api.call("createSecret", {
        "name": name, "owner": {"kind": "project", "project_id": project["projectID"]},
        "material": {"kind": "generic", "value": value},
    }, orgID=project["orgID"])["id"]


def agent(api, project, model="sample", **source):
    """Each caller names its own model so that scripted tool calls cannot cross cases."""
    config = api.call("createAgentConfig", {"source_format": "json", "source": {
        "instruction": "Answer briefly", "model": {"provider_config": "local-ollama", "name": model}, **source,
    }}, **project)
    profile = api.call("createAgentProfile", {"name": "e2e", "config": config["id"]}, **project)
    return api.call("createAgent", {"profile": profile["id"], "name": "e2e"}, **project)["agent"]["id"]


def text(value):
    return {"content_blocks": [{"type": "text", "text": value}]}


