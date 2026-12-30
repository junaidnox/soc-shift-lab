# SOC Shift Lab

**Two machines appear in traffic records for the same flagged address. Which one needs escalation?**

This Python lab turns a set of synthetic security exports into a timeline and a queue for the next analyst. It runs offline, with no cloud account, API keys or packages to install.

![Synthetic replay with eight records, two indicator matches, three of four agents healthy and four open tickets](overview.svg)

[Read the handover](HANDOVER.md) · [Open the case queue](tickets.csv) · [Work the exercise](INVESTIGATION.md) · [See the tests](test_shift.py)

## The decision

At 08:47 UTC a monitored file changed on **web-01**. At 08:48, a firewall blocked a connection to a listed address from **api-02**. At 08:49, an AWS VPC flow for **web-01** showed ACCEPT for the same address. A summary grouped only by destination could hide the accepted flow behind the block.

The replay correlates events by **asset, direction and time**. It escalates web-01 for investigation, records the separate block on api-02 and opens a coverage ticket because that agent has stopped reporting. Neither connection proves what happened inside the application.

## Run it

Use Python 3.10 or later from the repository root.

~~~bash
python3 shift.py --out out
python3 -m unittest -v
~~~

On Windows, replace `python3` with `py -3`. The first command prints the shift summary and creates four reports in `out/`. The second runs the test suite, covering mismatched asset IDs, partial agent snapshots, rejected traffic, timestamp boundaries and conflicting duplicate alerts.

| Report | What to check |
|---|---|
| [HANDOVER.md](HANDOVER.md) | UTC timeline, evidence references, action owners and 1/7/30-day volumes |
| [tickets.csv](tickets.csv) | One P1 escalation, two P2 investigations and one P3 review |
| [summary.json](summary.json) | Machine-readable observations and the complete decision queue |
| [overview.svg](overview.svg) | Severity distribution and agent health, generated from the same result |

## Try a triage case offline

[The exercise generator](daily_drill.py) varies the host, file timing, network verdict, indicator and agent heartbeat. It produces 4–10 synthetic cases per date. The original logs stay unchanged.

~~~bash
python3 daily_drill.py --practice 1
python3 daily_drill.py 2026-12-30 --practice 5
python3 daily_drill.py 2026-12-30 > drill.md
~~~

The first command uses today's date in Pakistan. The second replays a specific case. The third writes the full exercise with a collapsible answer key.

Before the key appears in practice mode, explain your flow priority, decide whether the agent needs a separate ticket and name the record you would check next. Compare your reasoning with the lab rules. The program neither grades free text nor saves your responses.

For a case note, record the date, case number, decisive evidence, one conclusion the evidence cannot support and the next check. Keep the original decision if you revise it after seeing the key.

The generator and its [tests](test_daily_drill.py) were developed with AI assistance. The [optional workflow](.github/workflows/daily-soc-drill.yml) publishes exercises under the GitHub Actions bot account when enabled. Generating a case records no analyst activity.

## Lab design

| Evidence | Role in this exercise |
|---|---|
| [Wazuh alerts](alerts.jsonl) | File integrity monitoring (FIM), rule levels and duplicate detection |
| [Wazuh agent snapshot](agents.json) | Compare manager status and last heartbeat with the expected assets |
| [MISP event](misp.json) | Match enabled IP indicators in the correct direction and ignore deleted attributes |
| [VPC Flow Logs](vpc-flow.log) | Inspect ACCEPT and REJECT decisions against the network interfaces of two modelled EC2 hosts |
| [AWS Network Firewall](firewall.jsonl) | Check the firewall verdict independently of the VPC flow decision |
| [Asset inventory](inventory.json) | Two Ubuntu EC2 hosts, a monitored Kali Linux workstation and a quiet Windows endpoint |

The data is synthetic. The Kali workstation has a mock software-inventory alert mentioning Metasploit. It is a triage exercise about evidence quality. No tools are launched on endpoints. All observations come from files. No AWS, Wazuh or MISP deployment is claimed.

## How it works

1. [shift.py](shift.py) normalises times to UTC, rejects conflicting Wazuh alert IDs and verifies asset mappings.
2. Exact IP comparisons use MISP `ip-src` for inbound traffic and `ip-dst` for outbound traffic. An indicator match calls for review.
3. An accepted matching flow gets P1 if a monitored file changed on the same machine within the preceding ten minutes. A blocked or rejected match gets a separate P3 review. The correlation window is a lab choice.
4. The health check compares the inventory with the manager snapshot. Missing, disconnected or stale agents trigger a P2 ticket. Alert volume alone cannot establish agent health.
5. [reports.py](reports.py) writes the handover, tickets, machine-readable summary and chart. The UTC cutoff comes from the inventory so replay results stay reproducible.

See [the analyst exercise](INVESTIGATION.md) for the investigation, limitations, input contract and safe variations. All priorities and response steps are specific to this exercise.
