# Analyst exercise

The shift ends at 09:00 UTC on 21 December 2026. The IP addresses outside the private lab ranges are documentation examples. No internet lookup is necessary.

## Try it before reading the answer

1. Read the [asset inventory](inventory.json), [Wazuh alerts](alerts.jsonl) and [agent snapshot](agents.json). Which host is quiet and healthy? Which has a coverage gap?
2. Compare the [MISP event](misp.json) with the [VPC records](vpc-flow.log) and [firewall alert](firewall.jsonl). Identify the two records eligible for an IOC match and explain the excluded records.
3. For each decision, record the asset, UTC time, evidence IDs, known facts, uncertainty, owner and next step.
4. Produce a two-sentence briefing for a service owner. Keep the technical evidence in the case record.

<details>
<summary>Review the expected handover</summary>

### SOC-001 · web-01 · P1

Wazuh alert W-1797842820.001 records a change to the monitored configuration file at 08:47:00. Its second copy has the same ID and content. The first VPC row starts at 08:49:00 and ends at 08:49:20. The destination matches MISP attribute 801. The flow's end is **140 seconds** after the change.

Escalate to the incident lead. Request the approved change record and application activity for this interval. A change followed by a matching flow merits review. These records cannot identify the initiating process, establish intent or demonstrate data loss.

### SOC-002 · api-02 · P2

The last heartbeat was 08:32:00. At 09:00 the manager reports disconnected, leaving a 28-minute interval to investigate. Ask the endpoint team to confirm host status, check the agent and verify receipt of fresh telemetry. Record any interval that cannot be reconstructed. A network device can keep reporting while the endpoint agent is silent.

The Windows host has no alerts in this 24-hour sample. Its agent checked in at 08:59:55, so it passes the health check. A healthy heartbeat does not guarantee that every log source is complete.

### SOC-003 · kali-01 · P2

This fictional inventory label mentions Metasploit. It provides no evidence of execution or misuse. Confirm the authorised purpose of the workstation and request independent process records. Document the lab owner’s explanation and supporting evidence before closing the ticket.

### SOC-004 · api-02 · P3

F-1 records a blocked event on api-02 for MISP attribute 801. The destination is shared with SOC-001, but the assets and enforcement decisions differ. Review subsequent traffic for the same asset. Keep the separate monitoring gap open.

V-2 matches an attribute with detection disabled. V-3 uses an inbound-only indicator as a destination. V-4 involves a deleted attribute. None should count as a match.

### Briefing

> One server recorded a file change followed by allowed traffic to a flagged destination. We are checking the change approval and application activity while the endpoint team investigates a separate monitoring gap on a second server.

</details>

## Change one fact and predict the outcome

Run this from the repository root to change a copy in memory. The original evidence remains intact.

~~~python
from shift import ROOT, read_exports, analyze

data = read_exports(ROOT)
data["flows"][0] = data["flows"][0].replace("ACCEPT", "REJECT")
for case in analyze(data)["cases"]:
    print(case["priority"], case["asset"], case["finding"])
~~~

Expect zero P1 tickets. The isolated file change remains a P2 investigation and both blocked/rejected matches go to P3. The number of tickets rises even though the highest severity falls. This is why a raw ticket count can be misleading.

Next, restore the original inputs and disable attribute 801 by setting its boolean `to_ids` to false in a private copy. The two matches should disappear while the file change and agent gap remain visible. The tests cover both variations.

## Input contract and limits

For approved, anonymised exports, place the six inputs in a separate private directory. Run `python3 shift.py --input private --out out`. Keep raw logs and generated reports with sensitive data outside public repositories. The included data is deliberately small and is suitable for local exercises only.

- **Inventory** sets the cutoff, asset names, string agent IDs, IPs and EC2 network interfaces. The replay assumes unique names, IDs and addresses, one Wazuh manager and no address translation. Supply the entire agent snapshot at the cutoff. Last contact older than 15 minutes is stale under this exercise’s policy.
- **Wazuh** inputs use a 4.x-style JSON-lines subset. Each alert needs an ID, timestamp, agent ID/name, rule ID, level and description. A file change uses syscheck path and event. Other rule levels of seven and above generate P2 reviews. The supplied 100xxx rules are fictional. Agent status and lastKeepAlive come from data.affected_items.
- **MISP** uses one reviewed Event with Attribute entries. Only exact IP values with boolean to_ids set to true and no deletion are eligible. The analyst is responsible for the feed's age, confidence and sharing restrictions.
- **VPC** uses the default 14-field version 2 format, no header, one record per line. The flow end time is the correlation timestamp. A SKIPDATA record opens a logging-gap ticket. NODATA stays contextual. Only one endpoint may map to the inventory. Network Firewall accepts alert records with an allowed or blocked action.
- **Scope** is limited to a 24-hour queue and rolling record totals for 1, 7 and 30 days. Counts are based on the supplied events. Older records are sparse examples. Only Wazuh alerts are deduplicated. Ticket numbers are local to each report. Changes to inputs can renumber the queue. There is no live polling, automated containment or production ticketing service.

## Format references

- [Wazuh alert objects](https://wazuh.com/blog/how-to-integrate-external-software-using-integrator/) and [agent listing](https://documentation.wazuh.com/current/user-manual/agent/agent-management/list-agents.html)
- [MISP core format](https://www.misp-standard.org/rfc/misp-standard-core.html)
- [Amazon VPC flow log fields](https://docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html) and [AWS Network Firewall log contents](https://docs.aws.amazon.com/network-firewall/latest/developerguide/firewall-logging-contents.html)
