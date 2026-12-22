"""Browser sign-in to Cobordum through a real identity provider."""

import json
from urllib.parse import urlencode, urlsplit

from . import API, RAUTHY, check, request
from .rauthy import log_in

BASE = f"http://{API}/api/auth"


def cookies(headers):
    return dict(c.split(";")[0].split("=", 1) for c in headers.get_all("Set-Cookie", []))


def visit(query=""):
    """Leave for the provider, sign in there and return the way back."""
    status, headers, body = request(f"{BASE}/oidc/start{query}")
    check(status == 303, f"start: {status} {body[:300]}")
    pending = "; ".join(f"{k}={v}" for k, v in cookies(headers).items())
    check("__Host-cobordum_oidc=" in pending, "the pending sign-in is not bound to this browser")
    check(headers["Location"].startswith(RAUTHY), "redirected to another provider")
    return pending, log_in(headers["Location"])


def finish(url, pending):
    check(urlsplit(url).netloc == API, "the provider returned to another origin")
    return request(url, headers={"Cookie": pending})


def run(_):
    status, _, body = request(f"{BASE}/connectors")
    connector = next(c for c in json.loads(body)["connectors"] if c["kind"] == "oidc")
    check(connector["sign_in_url"] == f"{BASE}/oidc/start", f"connector: {connector}")

    pending, back = visit()
    other = visit()
    for browser in ("", other[0]):
        status, headers, _ = finish(back, browser)
        check(status == 401 and not cookies(headers), f"another browser received {status}")
    status, headers, body = finish(back, pending)
    check(status == 200, f"callback: {status} {body[:300]}")
    user = json.loads(body)["user"]
    check(user["email"] == "ada@example.test", "signed in as someone else")
    check(finish(back, pending)[0] == 401, "a used code signed in again")
    session = "__Host-cobordum_session=" + cookies(headers)["__Host-cobordum_session"]
    status, _, body = request(f"http://{API}/api/v1/me", headers={"Cookie": session})
    check(status == 200 and user["id"] in body.decode(), f"session: {status}")

    # The second visit finds the same account and continues where it was asked to.
    pending, back = visit("?" + urlencode({"return_to": "/api/v1/me?again=1"}))
    status, headers, _ = finish(back, pending)
    check((status, headers["Location"]) == (303, "/api/v1/me?again=1"), f"return: {status}")
    session = "__Host-cobordum_session=" + cookies(headers)["__Host-cobordum_session"]
    _, _, body = request(f"http://{API}/api/v1/me", headers={"Cookie": session})
    check(user["id"] in body.decode(), "the second sign-in reached another account")

    reset = request(f"{BASE}/password-reset/request", {"email": "ada@example.test"})
    check(reset[0] == 202, "the reset answer reveals the kind of account")
