"""Offline SOC shift replay. No network calls, endpoint changes or external dependencies."""
from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path

ROOT = Path(__file__).resolve().parent
UTC = timezone.utc
CORRELATION = timedelta(minutes=10)
STALE = timedelta(minutes=15)
DAY = timedelta(days=1)


def utc(raw):
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("Timestamps must include a timezone")
    return dt.astimezone(UTC)


def iso(dt):
    return dt.isoformat().replace("+00:00", "Z")


def read_exports(folder):
    def load(name):
        return json.loads((folder / name).read_text(encoding="utf-8"))

    def lines(name):
        text = (folder / name).read_text(encoding="utf-8")
        return [line for line in text.splitlines() if line.strip()]

    return dict(
        inventory=load("inventory.json"), agents=load("agents.json"),
        misp=load("misp.json"),
        alerts=[json.loads(line) for line in lines("alerts.jsonl")],
        firewall=[json.loads(line) for line in lines("firewall.jsonl")],
        flows=lines("vpc-flow.log"),
    )


def unique(rows, key):
    result = {}
    for row in rows:
        k = str(row[key])
        if not k or (k in result and result[k] != row):
            raise ValueError(f"Missing or conflicting {key}: {k}")
        result[k] = row
    return result


def indicators(misp):
    """Use exact, direction-specific, actionable IP attributes from one reviewed event."""
    matches = {}
    for a in misp["Event"]["Attribute"]:
        if a["type"] not in ("ip-src", "ip-dst"):
            continue
        if a.get("to_ids") is not True or a.get("deleted", False) is not False:
            continue
        key = (a["type"], str(ip_address(a["value"])))
        matches.setdefault(key, []).append(str(a["id"]))
    return matches


@dataclass(frozen=True)
class Event:
    time: datetime
    host: str
    ref: str
    source: str
    detail: str
    kind: str
    peer: str = ""
    action: str = ""
    intel: str = ""


def normalize(data, assets, intel):
    events = []
    by_ip = {str(ip_address(a["ip"])): a["name"] for a in assets.values()}
    by_eni = {a["interface"]: a["name"] for a in assets.values() if a.get("interface")}
    if len(by_ip) != len(assets) or len(by_eni) != sum("interface" in x for x in assets.values()):
        raise ValueError("Ambiguous address or interface in inventory")

    alerts = unique(data["alerts"], "id")
    for key, a in alerts.items():
        host = assets[a["agent"]["id"]]["name"]
        if a["agent"]["name"] != host:
            raise ValueError("Wazuh agent name does not match inventory")
        rule = a["rule"]
        kind = "alert" if int(rule["level"]) >= 7 else "context"
        detail = f'Rule {rule["id"]} (level {rule["level"]}): {rule["description"]}'
        if a.get("syscheck", {}).get("event") in {"added", "modified", "deleted"}:
            kind = "fim"
            detail += " | " + a["syscheck"]["path"]
        events.append(Event(utc(a["timestamp"]), host, "W-" + key, "Wazuh", detail, kind))

    def network(when, source, ref, src, dst, action, detail, expected=None):
        src, dst = str(ip_address(src)), str(ip_address(dst))
        if (src in by_ip) == (dst in by_ip):
            raise ValueError(f"{ref}: expected one inventoried endpoint")
        if src in by_ip:
            host, peer, side = by_ip[src], dst, "ip-dst"
        else:
            host, peer, side = by_ip[dst], src, "ip-src"
        if expected is not None and expected != host:
            raise ValueError(f"{ref}: interface does not match asset")
        ids = ",".join(sorted(intel.get((side, peer), [])))
        desc = f"{action} {src} to {dst} | {detail}"
        if ids:
            desc += f" | MISP {side} attribute {ids}"
        events.append(Event(when, host, ref, source, desc, "network", peer, action, ids))

    for i, row in enumerate(data["flows"], 1):
        cols = row.split()
        ref = f"V-{i}"
        if len(cols) != 14 or cols[0] != "2":
            raise ValueError(f"{ref}: expected the default VPC v2 format")
        _, _, eni, src, dst, _, port, _, _, _, start, end, action, status = cols
        when = datetime.fromtimestamp(int(end), UTC)
        if int(start) > int(end):
            raise ValueError(f"{ref}: reversed flow interval")
        host = by_eni[eni]
        if status in {"NODATA", "SKIPDATA"}:
            kind = "gap" if status == "SKIPDATA" else "context"
            events.append(Event(when, host, ref, "VPC", status, kind))
        elif status == "OK" and action in {"ACCEPT", "REJECT"}:
            network(when, "VPC", ref, src, dst, action, f"dst port {port}, {eni}", host)
        else:
            raise ValueError(f"{ref}: unsupported action or logging status")

    for i, row in enumerate(data["firewall"], 1):
        e = row["event"]
        if e["event_type"] != "alert":
            raise ValueError("Use Network Firewall alert records only")
        act = e["alert"]["action"]
        if act not in ("allowed", "blocked"):
            raise ValueError("Unknown firewall verdict")
        network(utc(e["timestamp"]), "Firewall", f"F-{i}", e["src_ip"], e["dest_ip"],
                act.upper(), f'{row["firewall_name"]}, signature {e["alert"]["signature_id"]}')
    return sorted(events, key=lambda e: (e.time, e.ref)), len(data["alerts"]) - len(alerts)


def coverage(snapshot, assets, now):
    # A quiet endpoint is not necessarily disconnected. Check the manager snapshot.
    if snapshot["error"] != 0:
        raise ValueError("Manager returned an error")
    rows = snapshot["data"]["affected_items"]
    if snapshot["data"]["total_affected_items"] != len(rows):
        raise ValueError("Incomplete agent snapshot. Collect all pages first.")
    agents = unique(rows, "id")
    output = {}
    for k, asset in assets.items():
        name = asset["name"]
        agent = agents.get(k)
        if not agent:
            output[name] = "missing from snapshot"
            continue
        if agent["name"] != name:
            raise ValueError("Agent ID reused by another asset")
        if not agent.get("lastKeepAlive"):
            output[name] = "no heartbeat available"
            continue
        age = now - utc(agent["lastKeepAlive"])
        if age.total_seconds() < 0:
            raise ValueError("Heartbeat after the reporting cutoff")
        if agent["status"] == "active" and age <= STALE:
            output[name] = "healthy"
        else:
            output[name] = f'{agent["status"]}, last heartbeat {int(age.total_seconds() // 60)} min ago'
    return output


def triage(events, health):
    """One linked finding per network record. Preserve the independent source verdict."""
    cases, linked = [], set()

    def case(priority, host, title, refs, owner, action):
        cases.append(dict(priority=priority, asset=host, finding=title,
                          evidence=refs, owner=owner, next_step=action))

    for e in events:
        if e.kind == "gap":
            case("P2", e.host, "Flow log coverage gap", [e.ref], "Cloud operations",
                 "Check log delivery and recover missing records before ruling out activity.")
        if e.kind != "network" or not e.intel:
            continue
        refs = [e.ref, "MISP-" + e.intel]
        if e.action in ("BLOCKED", "REJECT"):
            case("P3", e.host, f"{e.action} traffic matching {e.peer}", refs, "SOC analyst",
                 "Verify the control and look for later accepted flows. This record alone shows no successful access.")
            continue
        related = [x.ref for x in events if x.kind == "fim" and x.host == e.host
                   and timedelta(0) <= e.time - x.time <= CORRELATION]
        linked.update(related)
        if related:
            case("P1", e.host, f"File change followed by {e.action} traffic matching {e.peer}",
                 related + refs, "Incident lead",
                 "Preserve records, verify the change ticket and review process and application logs. "
                 "Escalate for investigation. Timing alone does not establish compromise.")
        else:
            case("P2", e.host, f"{e.action} traffic matching {e.peer}", refs, "SOC analyst",
                 "Validate the indicator and check application logs. An allowed flow does not prove data transfer.")
    for e in events:
        if e.kind == "fim" and e.ref not in linked:
            case("P2", e.host, "Uncorrelated file change", [e.ref], "System owner",
                 "Check the file change against approved maintenance and review its impact.")
        elif e.kind == "alert":
            case("P2", e.host, e.detail, [e.ref], "SOC analyst",
                 "Check scope and approval with the owner. Verify activity from independent endpoint records.")
    for host, status in health.items():
        if status != "healthy":
            case("P2", host, "Agent health: " + status, ["agents.json / " + host], "Endpoint team",
                 "Verify the agent and log delivery. Record the blind interval and confirm recovery with fresh telemetry.")
    cases.sort(key=lambda a: (a["priority"], a["asset"], a["evidence"]))
    for i, item in enumerate(cases, 1):
        item["ticket"] = f"SOC-{i:03}"
        item["status"] = "Open"
    return cases


def analyze(data):
    inv = data["inventory"]
    now = utc(inv["as_of"])
    assets = unique(inv["assets"], "id")
    if len({a["name"] for a in assets.values()}) != len(assets):
        raise ValueError("Duplicate host names")
    health = coverage(data["agents"], assets, now)
    events, duplicates = normalize(data, assets, indicators(data["misp"]))
    if any(e.time > now for e in events):
        raise ValueError("Input events after the snapshot cutoff")
    windows = {}
    for days in [1, 7, 30]:
        selected = [e for e in events if now - days * DAY < e.time <= now]
        counts = Counter(e.source for e in selected)
        windows[f"{days}d"] = dict(records=len(selected), wazuh=counts["Wazuh"],
                                   firewall=counts["Firewall"], vpc=counts["VPC"],
                                   matches=sum(bool(e.intel) for e in selected))
    today = [e for e in events if now - DAY < e.time <= now]
    return dict(dataset=inv["dataset"], as_of=iso(now), duplicates=duplicates, health=health,
                windows=windows, cases=triage(today, health),
                timeline=[dict(asdict(e), time=iso(e.time)) for e in today])


def main():
    from reports import export, handover
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=ROOT, help="Folder with all six input files")
    parser.add_argument("--out", type=Path, help="Write reports here in addition to stdout")
    args = parser.parse_args()
    try:
        result = analyze(read_exports(args.input))
        if args.out:
            export(result, args.out)
        print(handover(result))
    except (OSError, ValueError, KeyError, TypeError, OverflowError) as exc:
        parser.error(f"Cannot build a reliable handover: {exc}")


if __name__ == "__main__":
    main()
