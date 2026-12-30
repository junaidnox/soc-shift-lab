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


def checked_cases(day, base):
    """Pair each synthetic observation with the verified lab decision."""
    for i, row in enumerate(scenarios(day), 1):
        flow, host, offset, scope, age = row
        expected, health, reason = answer(*row)
        actual = replay(base, *row)
        if actual != (expected, health):
            raise ValueError(f"{day} case {i} {row}: got {actual}, expected {(expected, health)}")
        when = ("at flow end" if offset == 0 else
                f"{abs(offset)} s {'before' if offset > 0 else 'after'}")
        yield i, flow, host, when, scope, age, expected, health, reason


def practice(day, base, number, ask=input):
    """Ask for a decision before revealing the key. No notes are saved or uploaded."""
    rows = list(checked_cases(day, base))
    if not 1 <= number <= len(rows):
        raise ValueError(f"Choose a case from 1 to {len(rows)} for {day}.")
    i, flow, host, when, scope, age, expected, health, reason = rows[number - 1]
    print(f"Synthetic case {i}/{len(rows)} · {day}")
    print(f"V-1 outbound from web-01 ends at 08:49:20 UTC. Verdict {flow}. Indicator {scope}.")
    print(f"File change on {host}, {when}. Active web-01 heartbeat age at 09:00 UTC is {age} min.")
    prompts = (
        "Flow priority (P1, P2, P3 or none) and supporting evidence",
        "Does the agent need a separate coverage ticket? Why?",
        "What remains uncertain, and which record would you check next?",
    )
    for prompt in prompts:
        while not ask(prompt + " > ").strip():
            print("Enter a response before revealing the key.")
    print("Lab key · " + (expected[0] if expected else "No flow ticket") + " · " + reason)
    print("Agent · " + ("P2 for a heartbeat older than 15 minutes." if health
                       else "Healthy at the 15-minute cutoff."))
    print("Compare your reasoning. A flow record alone cannot prove compromise.")


def render(day, base):
    questions, answers = [], []
    for i, flow, host, when, scope, age, expected, health, reason in checked_cases(day, base):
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
        "Generated by daily_drill.py. The exercise date selects the variations. The original log dates stay fixed.", "",
        "Reproduce from this revision with Python 3.10 or newer.", "",
        "~~~sh", f"python3 daily_drill.py {day}", "python3 -m unittest -v", "~~~", "",
    ])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    today = datetime.now(timezone(timedelta(hours=5))).date()
    parser.add_argument("day", type=date.fromisoformat, nargs="?", default=today,
                        help="Exercise date YYYY-MM-DD (default today in Pakistan)")
    parser.add_argument("--practice", type=int, metavar="CASE",
                        help="Try one numbered case before revealing the lab key")
    args = parser.parse_args()
    exports = shift.read_exports(shift.ROOT)
    if args.practice is None:
        print(render(args.day, exports), end="")
    else:
        try:
            practice(args.day, exports, args.practice)
        except ValueError as exc:
            parser.error(str(exc))
        except (EOFError, KeyboardInterrupt):
            parser.exit(1, "Practice stopped. No responses saved.\n")
