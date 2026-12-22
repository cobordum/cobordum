"""Compare both cursor directions, individual turns and live SSE replay."""

import contextlib
import http.client
import json

from . import check


def _reconnect(api, agent, expected, last):
    operation = "streamEvents"
    method, template, contract = api.paths[operation]
    url = "/api/v1" + template.format(**agent) + "?after_sequence=0"
    headers = {**api.headers, "Accept": "text/event-stream", "Last-Event-ID": str(last)}
    api.validate_parameters(operation, agent, {"after_sequence": 0}, headers)
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", api.port, timeout=5)) as conn:
        conn.request(method, url, headers=headers)
        response = conn.getresponse()
        check(response.status == 200 and response.getheader("Content-Type").startswith("text/event-stream"),
              "no event stream")
        schema = contract["responses"]["200"]["content"]["text/event-stream"]["schema"]
        frame = {}
        for _ in range(32):
            raw = response.readline()
            check(raw, "unexpected end of event stream")
            line = raw.decode().strip()
            if line and not line.startswith(":"):
                field, _, value = line.partition(":")
                frame[field] = value.lstrip()
            if not line and "data" in frame:
                event = json.loads(frame["data"])
                api.validate(operation, schema, event)
                check(event == expected and frame["event"] == expected["event_kind"],
                      "stream diverged from durable log")
                check(int(frame["id"]) == last + 1, "wrong stream position")
                api.checked.add(operation)
                return
    raise AssertionError("event stream never delivered a durable event")


def check_history(api, agent):
    forward, cursor = [], 0
    while True:
        page = api.call("listEvents", query={"limit": 2, "after_sequence": cursor}, **agent)
        check(page.get("next_before_sequence") is None, "forward cursor direction")
        check(0 < len(page["data"]) <= 2, "empty or unbounded event page")
        forward.extend(page["data"])
        cursor = page["next_after_sequence"]
        check(cursor == forward[-1]["sequence"] and len(forward) < 30, "event cursor not advancing")
        if not page["has_more"]:
            break
    check([e["sequence"] for e in forward] == list(range(1, len(forward) + 1)), "event gap")
    empty = api.call("listEvents", query={"after_sequence": cursor}, **agent)
    check(not empty["data"] and not empty["has_more"] and empty["next_after_sequence"] == cursor,
          "empty page lost the event boundary")
    reverse, before = [], 0
    while before is not None:
        page = api.call("listEvents", query={"limit": 2, "before_sequence": before,
                                             "after_sequence": cursor}, **agent)
        before = page["next_before_sequence"]
        reverse = page["data"] + reverse
        check(page["has_more"] == (before is not None) and len(reverse) <= len(forward), "backward cursor")
    check(forward == reverse, "event directions disagree")

    before, turns = 0, []
    while before is not None:
        page = api.call("listTurns", query={"limit": 1, "before_turn_sequence": before}, **agent)
        check(len(page["data"]) == 1 and len(turns) < 3, "turn cursor")
        before = page["next_before_turn_sequence"]
        turns.extend(page["data"])
    check([t["turn_sequence"] for t in turns] == [2, 1], "resumed worker must have two distinct turns")
    for turn in turns:
        params = {**agent, "turnID": turn["id"]}
        rows = [e for e in forward if e["turn_id"] == turn["id"]]
        check(turn["event_count"] == len(rows) and turn["latest_event"] == rows[-1], "turn summary")
        check(turn["opening_events"] == [e for e in rows if e["is_opening_event"]], "opening inputs")
        older, before = [], 0
        while before is not None:
            page = api.call("listTurnEvents", query={"limit": 1, "before_sequence": before}, **params)
            before = page["next_before_sequence"]
            older = page["data"] + older
            check(len(older) <= len(rows), "turn cursor not advancing")
        check(older == rows, "turn log disagrees with event list")
        trace = api.call("getTurnTrace", **params)
        check(len(trace["resourceSpans"][0]["scopeSpans"][0]["spans"]) == 1 + len(rows), "span count")
    for operation, query in [("listEvents", {"limit": 0}), ("listEvents", {"before_sequence": -1}),
                             ("listTurns", {"limit": 101})]:
        api.expect(400, operation, query=query, **agent)
    _reconnect(api, agent, forward[1], 1)
