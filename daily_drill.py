"""Build a reproducible triage exercise from the lab's synthetic exports."""
import argparse
from copy import deepcopy
from datetime import date, datetime, timedelta, timezone
from random import Random

import shift


def scenarios(day):
    """Always cover escalation, timing, a different asset and a rejected flow."""
    rng = Random(day.toordinal())
    rows = [
        ("ACCEPT", "web-01", rng.randint(1, 599), "ip-dst"),
        ("ACCEPT", "web-01", rng.randint(601, 1200), "ip-dst"),
        ("ACCEPT", "win-01", rng.randint(1, 599), "ip-dst"),
        ("REJECT", "web-01", rng.randint(1, 599), "ip-dst"),
    ]
    extras = [
        ("ACCEPT", "web-01", 600, "ip-dst"),
        ("ACCEPT", "web-01", 0, "ip-dst"),
        ("ACCEPT", "web-01", -rng.randint(1, 300), "ip-dst"),
        ("ACCEPT", "web-01", rng.randint(1, 599), "ip-src"),
        ("REJECT", "win-01", rng.randint(1, 599), "ip-src"),
        ("ACCEPT", "win-01", rng.randint(1, 599), "disabled"),
    ]
    rows.extend(rng.sample(extras, rng.randint(0, len(extras))))
    rng.shuffle(rows)
    for row in rows:
        yield (*row, rng.choice([rng.randint(1, 14), 15, 16, rng.randint(17, 45)]))


def replay(base, verdict, host, seconds, scope, minutes):
    data = deepcopy(base)
    flow = data["flows"][0].split()
    end = datetime.fromtimestamp(int(flow[11]), timezone.utc)
    flow[12] = verdict
    data["flows"][0] = " ".join(flow)
    target = next(a for a in data["inventory"]["assets"] if a["name"] == host)
    for alert in data["alerts"]:
        if alert["id"] == "1797842820.001":  # Change both copies of the same event.
            alert["agent"] = {"id": str(target["id"]), "name": host}
            alert["timestamp"] = (end - timedelta(seconds=seconds)).isoformat()
    attrs = data["misp"]["Event"]["Attribute"]
    indicator = next(a for a in attrs if str(a["id"]) == "801")
    if scope == "disabled":
        indicator["to_ids"] = False
    else:
        indicator["type"] = scope
    agents = data["agents"]["data"]["affected_items"]
    agent = next(a for a in agents if a["name"] == "web-01")
    cutoff = shift.utc(data["inventory"]["as_of"])
    agent["lastKeepAlive"] = (cutoff - timedelta(minutes=minutes)).isoformat()
    result = shift.analyze(data)
    tickets = result["cases"]
    observed = [c["priority"] for c in tickets if "V-1" in c["evidence"]]
    coverage = [c["priority"] for c in tickets if "agents.json / web-01" in c["evidence"]]
    return observed, coverage


def answer(verdict, host, seconds, scope, minutes):
    # Independent expectations check the analyzer before publishing its answer key.
    if scope != "ip-dst":
        priority, reason = [], "No enabled destination indicator matches this outbound flow."
    elif verdict == "REJECT":
        priority, reason = ["P3"], "The network rejected the connection. Review the block."
    elif host != "web-01":
        priority, reason = ["P2"], "The file changed on a different host."
    elif seconds < 0:
        priority, reason = ["P2"], "The file changed after the flow ended."
    elif seconds > 600:
        priority, reason = ["P2"], "The file change falls outside the ten-minute window."
    else:
        priority, reason = ["P1"], "The same host changed within the inclusive ten-minute window."
    return priority, (["P2"] if minutes > 15 else []), reason


def render(day, base):
    questions, answers = [], []
    for i, row in enumerate(scenarios(day), 1):
        flow, host, offset, scope, age = row
        expected, health, reason = answer(*row)
        actual = replay(base, *row)
        if actual != (expected, health):
            raise ValueError(f"{day} case {i} {row}: got {actual}, expected {(expected, health)}")
        when = ("at flow end" if offset == 0 else
                f"{abs(offset)} s {'before' if offset > 0 else 'after'}")
        questions.append(f"| {i} | {flow} | {host} | {when} | {scope} | {age} min |")
        decision = expected[0] if expected else "No flow ticket"
        agent = "P2 for stale telemetry" if health else "Healthy"
        answers.append(f"| {i} | {decision} | {agent} | {reason} |")
    return "\n".join([
        f"# SOC triage drill · {day}", "",
        f"**{len(questions)} independent cases** · Synthetic records · [Lab guide](README.md)", "",
        "An outbound flow (V-1) from **web-01** ends at 08:49:20 UTC. For each row, decide "
        "which priority the flow deserves, if any. Does the active web-01 agent also need a coverage ticket? "
        "Ignore tickets from other evidence when scoring this exercise.", "",
        "The file time is relative to the flow end. Heartbeat age is measured at the 09:00 UTC cutoff. "
        "An enabled ip-dst indicator applies to outbound traffic. An ip-src indicator applies to inbound traffic.", "",
        "| Case | V-1 | File host | File time | Indicator | Last heartbeat |",
        "| ---: | --- | --- | --- | --- | ---: |", *questions, "",
        "<details>", "<summary>Reveal the verified decisions</summary>", "",
        "| Case | Flow | Agent | Reason |", "| ---: | --- | --- | --- |", *answers, "",
        "An active agent is stale after 15 minutes. P1 means investigate urgently. "
        "Timing alone cannot establish compromise. Check the change ticket and application logs.", "",
        "</details>", "",
        "Generated by GitHub Actions. The exercise date selects the variations. The original log dates stay fixed.", "",
        "Reproduce from this revision with Python 3.10 or newer.", "",
        "~~~sh", f"python3 daily_drill.py {day}", "python3 -m unittest -v", "~~~", "",
    ])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("day", type=date.fromisoformat, help="Exercise date in YYYY-MM-DD format")
    args = parser.parse_args()
    print(render(args.day, shift.read_exports(shift.ROOT)), end="")
