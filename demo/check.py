"""Smoke-test the running demo via Grafana's anonymous viewer API (standard library)."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
from urllib.request import Request, urlopen

BASE = "http://127.0.0.1:" + os.getenv("LOGRAPH_PORT", "3030")


def api(path, data=None):
    body = None if data is None else json.dumps(data).encode()
    req = Request(BASE + "/api/" + path, data=body, headers={"Content-Type": "application/json"})
    with urlopen(req, timeout=10) as response:
        return json.load(response)


def panels(dashboard):
    for panel in dashboard["panels"]:
        yield panel
        yield from panel.get("panels", [])


def query(target, variables, span):
    sql = target["rawSql"]
    for key, value in variables.items():
        sql = sql.replace("${" + key + ":sqlstring}", "'" + value.replace("'", "''") + "'")
    result = api("ds/query", {
        **span,
        "queries": [{**target, "rawSql": sql, "intervalMs": 1000, "maxDataPoints": 500}],
    })["results"]["A"]
    if "error" in result:
        raise RuntimeError(result["error"])
    frames = result["frames"]
    return frames[0]["data"]["values"] if frames else []


def millis(instant):
    return str(int(datetime.fromisoformat(instant.replace("Z", "+00:00")).timestamp() * 1000))


def main():
    docs = {}
    for path in Path(__file__).with_name("dashboards").glob("*.json"):
        uid = json.loads(path.read_text(encoding="utf-8"))["uid"]
        docs[uid] = api("dashboards/uid/" + uid)["dashboard"]
    assert len(docs) == 5
    print("Home:", api("dashboards/home").get("redirectUri"))
    for uid, doc in docs.items():
        for linked in re.findall(r"/d/([\w-]+)/", json.dumps(doc)):
            assert linked in docs, linked
        variables = {v["name"]: v["current"]["value"] for v in doc["templating"]["list"]}
        now = int(datetime.now(timezone.utc).timestamp() * 1000)
        span = {"from": str(now - 7 * 86400000), "to": str(now)}
        if doc["time"]["to"] != "now":
            span = {k: millis(v) for k, v in doc["time"].items()}
        for panel in panels(doc):
            for target in panel.get("targets", []):
                values = query(target, variables, span)
                print(uid, panel["id"], len(values[0]) if values else 0)
                assert values and values[0], panel["title"]
                if uid == "lograph-stream-alerts" and panel["id"] == 5:
                    assert values[0] == ["Process 10000"] and float(values[1][0]) == 0.967
                if uid == "flow-alert-demo" and panel["id"] == 2:
                    assert len(values[0]) == 3
                    for flow in ("F2", "F3"):
                        other = query(target, {"flow": flow}, span)
                        assert not other or not other[0], flow
    print("Dashboard checks passed.")


if __name__ == "__main__":
    main()
