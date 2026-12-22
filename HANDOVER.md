# SOC shift handover

Synthetic training exercise • 2026-12-21T09:00:00Z • UTC

**4 open tickets** • 1 urgent • 2 investigate • 1 review

## Case queue

### SOC-001 · P1 · web-01

File change followed by ACCEPT traffic matching 203.0.113.44

**Evidence**  W-1797842820.001 / V-1 / MISP-801

**Incident lead**  Preserve records, verify the change ticket and review process and application logs. Escalate for investigation. Timing alone does not establish compromise.

### SOC-002 · P2 · api-02

Agent health: disconnected, last heartbeat 28 min ago

**Evidence**  agents.json / api-02

**Endpoint team**  Verify the agent and log delivery. Record the blind interval and confirm recovery with fresh telemetry.

### SOC-003 · P2 · kali-01

Rule 100101 (level 8): Training alert: Metasploit label in software inventory, execution unverified

**Evidence**  W-1797841500.001

**SOC analyst**  Check scope and approval with the owner. Verify activity from independent endpoint records.

### SOC-004 · P3 · api-02

BLOCKED traffic matching 203.0.113.44

**Evidence**  F-1 / MISP-801

**SOC analyst**  Verify the control and look for later accepted flows. This record alone shows no successful access.

## Coverage at cutoff

| Asset | Manager snapshot |
|---|---|
| api-02 | disconnected, last heartbeat 28 min ago |
| kali-01 | healthy |
| web-01 | healthy |
| win-01 | healthy |

## Last 24 hours

| UTC | Evidence | Asset | Observation |
|---|---|---|---|
| 2026-12-21T08:10:00Z | W-1797840600.001 | kali-01 | Rule 100102 (level 3): Training inventory sync completed |
| 2026-12-21T08:25:00Z | W-1797841500.001 | kali-01 | Rule 100101 (level 8): Training alert: Metasploit label in software inventory, execution unverified |
| 2026-12-21T08:42:06Z | V-3 | api-02 | REJECT 10.20.1.20 to 192.0.2.16 &#124; dst port 443, eni-00000000000000002 |
| 2026-12-21T08:47:00Z | W-1797842820.001 | web-01 | Rule 550 (level 7): Integrity checksum changed &#124; /opt/lab/config/app.conf |
| 2026-12-21T08:48:00Z | F-1 | api-02 | BLOCKED 10.20.1.20 to 203.0.113.44 &#124; lab-egress, signature 10001 &#124; MISP ip-dst attribute 801 |
| 2026-12-21T08:49:20Z | V-1 | web-01 | ACCEPT 10.20.1.10 to 203.0.113.44 &#124; dst port 443, eni-00000000000000001 &#124; MISP ip-dst attribute 801 |
| 2026-12-21T08:51:02Z | V-2 | web-01 | ACCEPT 10.20.1.10 to 192.0.2.15 &#124; dst port 443, eni-00000000000000001 |
| 2026-12-21T08:54:01Z | V-4 | web-01 | ACCEPT 10.20.1.10 to 198.51.100.74 &#124; dst port 443, eni-00000000000000001 |

## Rolling volumes

| Window | Wazuh | VPC | Firewall | Total | IOC matches |
|---|---:|---:|---:|---:|---:|
| 1d | 3 | 4 | 1 | 8 | 2 |
| 7d | 4 | 4 | 1 | 9 | 2 |
| 30d | 5 | 4 | 1 | 10 | 2 |

Duplicate Wazuh records removed across the input: 1.
Windows overlap. Totals count supplied records, including context. Only 24-hour events and the current agent snapshot drive this queue.
Network evidence IDs refer to non-empty input lines. An IOC match is a lead for review.
