"""OAuth authorization code flow with PKCE against a real identity provider."""

import base64
import hashlib
import json
import re
from urllib.parse import parse_qs, urlencode, urlsplit

from . import API, DRIVER, PASSWORD, RAUTHY, Harness, check, request, sign_up


def solve(challenge):
    """Rauthy's login proof of work (spow). Version 2 chains four easier searches."""
    version, difficulty = challenge[0], int(challenge[2:4])
    check(version in "12", f"unknown proof of work version {version}")
    rounds, bits = (1, difficulty) if version == "1" else (4, difficulty - 2)
    solved = challenge
    for step in range(rounds):
        prefix, count = solved.encode(), 0
        while int.from_bytes(hashlib.sha256(prefix + str(count).encode()).digest(), "big") >> (256 - bits):
            count += 1
        solved += str(count) + (":" if step < rounds - 1 else "")
    return solved


def log_in(url):
    """Act as the browser: sign in, accept the consent page, return the redirect."""
    query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    status, headers, page = request(url)
    check(status == 200, f"authorize page: {status} {page[:300]}")
    cookies = [c.split(";")[0] for c in headers.get_all("Set-Cookie", [])]
    csrf = re.search(rb'<template id="tpl_csrf_token">([^<]+)</template>', page)
    check(csrf, "authorize page has no CSRF token")
    session = {"Cookie": "; ".join(cookies), "x-csrf-token": csrf[1].decode()}
    login = {key: query[key] for key in ("client_id", "redirect_uri", "state", "nonce", "code_challenge",
                                         "code_challenge_method", "resource") if key in query}
    login |= {"email": "ada@example.test", "password": PASSWORD, "scopes": query["scope"].split()}
    for _ in range(2):
        login["pow"] = solve(request(RAUTHY + "/pow", b"", method="POST")[2].decode())
        status, headers, body = request(RAUTHY + "/oidc/authorize", login, headers=session)
        if status != 400 or b"ConsentRequired" not in body:
            break
        content = json.loads(json.loads(body)["message"])["content"]
        login["consent"] = {"content_hash": content["content_hash"],
                            "accepted_scopes": [scope["name"] for scope in content["scopes"]]}
    check(status == 202, f"login: {status} {body[:400]}")
    return headers["Location"]


def run(spec):
    api, project = sign_up(spec, "oauth")
    status, _, body = request(RAUTHY + "/.well-known/openid-configuration")
    check(status == 200, "Rauthy discovery")
    provider, resource = json.loads(body), f"http://{DRIVER}/mcp"
    start = api.call("startSecretMCPOAuth", {
        "mcp_url": resource, "name": "rauthy", "scopes": ["openid", "email"],
        "authorization_endpoint": provider["authorization_endpoint"],
        "token_endpoint": provider["token_endpoint"],
        "owner": {"kind": "project", "project_id": project["projectID"]},
    }, orgID=project["orgID"])

    # No client is registered. Rauthy has to fetch Cobordum's client metadata.
    back = urlsplit(log_in(start["authorization_url"]))
    check(back.netloc == API, "redirected to another origin")
    callback = f"{back.path}?{back.query}"
    answer = parse_qs(back.query)
    check(answer["iss"] == [provider["issuer"]], "authorization response issuer")

    other, _ = sign_up(spec, "oauth-other")
    for client, expected in ((other, 403), (api, 200), (api, 409)):
        status, _, body = request(f"http://{API}{callback}", headers=client.headers)
        check(status == expected, f"callback expected {expected}, received {status} {body[:300]}")
        if status == 200:
            saved, answered = json.loads(body)["secret"], body.decode()
    forged = f"http://{API}{back.path}?" + urlencode({"code": answer["code"][0], "state": "0" * 48})
    check(request(forged, headers=api.headers)[0] == 401, "accepted an unknown state")

    # The resource server asks Rauthy about the token before it lists a tool.
    before = len(Harness.tokens)
    found = api.call("listMCPServerTools", {
        "url": resource, "auth": {"type": "oauth", "secret_id": saved["id"]},
    }, **project)
    check([tool["name"] for tool in found["tools"]] == ["e2e_lookup"], "MCP discovery")
    token, claims = Harness.tokens[before]
    check(token not in answered, "callback disclosed the token")
    check(claims["email"] == "ada@example.test", "token belongs to another user")
    part = token.split(".")[1]
    access = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    audience = access["aud"] if isinstance(access["aud"], list) else [access["aud"]]
    check(resource in audience, f"token audience {audience} does not include the MCP server")
