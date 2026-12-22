"""Reproducible incident handover, ticket queue, JSON evidence and an SVG summary."""
import csv
import json
from collections import Counter
from html import escape


def md(text):
    return escape(str(text)).replace("|", "&#124;").replace("\n", " ").replace("\r", " ")


def csv_cell(value):
    s = str(value)
    return "'" + s if s.lstrip().startswith(("=", "+", "-", "@")) else s


def handover(r):
    counts = Counter(c["priority"] for c in r["cases"])
    out = ["# SOC shift handover", "", f'{md(r["dataset"])} • {r["as_of"]} • UTC', "",
           f'**{len(r["cases"])} open tickets** • {counts["P1"]} urgent • {counts["P2"]} investigate • {counts["P3"]} review',
           "", "## Case queue", ""]
    for case in r["cases"]:
        out.extend([f'### {case["ticket"]} · {case["priority"]} · {md(case["asset"])}', "",
                    md(case["finding"]), "",
                    "**Evidence**  " + " / ".join(map(md, case["evidence"])), "",
                    f'**{case["owner"]}**  {case["next_step"]}', ""])
    out += ["## Coverage at cutoff", "", "| Asset | Manager snapshot |", "|---|---|"]
    for host, state in sorted(r["health"].items()):
        out.append(f"| {md(host)} | {md(state)} |")
    out += ["", "## Last 24 hours", "", "| UTC | Evidence | Asset | Observation |", "|---|---|---|---|"]
    for e in r["timeline"]:
        out.append(f'| {e["time"]} | {md(e["ref"])} | {md(e["host"])} | {md(e["detail"])} |')
    out += ["", "## Rolling volumes", "",
            "| Window | Wazuh | VPC | Firewall | Total | IOC matches |", "|---|---:|---:|---:|---:|---:|"]
    for key, v in r["windows"].items():
        out.append(f'| {key} | {v["wazuh"]} | {v["vpc"]} | {v["firewall"]} | {v["records"]} | {v["matches"]} |')
    out += ["", f'Duplicate Wazuh records removed across the input: {r["duplicates"]}.',
            "Windows overlap. Totals count supplied records, including context. Only 24-hour events and the current agent snapshot drive this queue.",
            "Network evidence IDs refer to non-empty input lines. An IOC match is a lead for review.", ""]
    return "\n".join(out)


def overview(r):
    """A compact, script-free SVG chart. All values are drawn from the replay."""
    healthy = sum(v == "healthy" for v in r["health"].values())
    n = len(r["health"])
    counts = Counter(c["priority"] for c in r["cases"])
    v = r["windows"]["1d"]
    svg = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 990 282" width="990" height="282" role="img">',
           '<title>24-hour SOC shift summary and open ticket queue by priority</title>',
           '<rect width="990" height="282" rx="16" fill="#102534"/>',
           '<g font-family="DejaVu Sans, Arial, sans-serif" fill="#f2f8fb">']

    def label(x, y, text, size=16, color="#f2f8fb", anchor="start", weight=400):
        svg.append(f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}" '
                   f'font-weight="{weight}" fill="{color}">{escape(str(text))}</text>')

    label(32, 39, "SOC  /  SHIFT HANDOVER", 18, "#80ebca", weight=700)
    label(957, 39, r["as_of"] + "   /   24 H", 16, "#b9cfde", "end")
    svg.append('<path d="M32 59H958" stroke="#405967"/>')
    for x, (num, desc) in zip((32, 266, 499, 733),
                               [(v["records"], "Records reviewed"), (v["matches"], "IOC matches"),
                                (f"{healthy}/{n}", "Agents healthy"), (len(r["cases"]), "Open tickets")]):
        label(x, 121, num, 43, weight=700)
        label(x, 151, desc, 18, "#c0d6df")
    total = sum(counts.values())
    x = 32
    for i, (p, title, color) in enumerate([("P1", "Escalate", "#ff967e"),
                                           ("P2", "Investigate", "#f1cf74"),
                                           ("P3", "Review", "#80decb")]):
        width = 926 * counts[p] / max(total, 1)
        if width:
            svg.append(f'<rect x="{x:.2f}" y="183" width="{width:.2f}" height="13" fill="{color}"/>')
        label(32 + 315*i, 235, f"{p}   {title}   {counts[p]}", 18, color, weight=700)
        x += width
    svg += ["</g>", "</svg>"]
    return "\n".join(svg) + "\n"


def export(result, folder):
    folder.mkdir(parents=True, exist_ok=True)
    for name, data in [("HANDOVER.md", handover(result)), ("overview.svg", overview(result)),
                       ("summary.json", json.dumps(result, indent=2) + "\n")]:
        (folder / name).write_text(data, encoding="utf-8", newline="\n")
    fields = ["ticket", "priority", "status", "asset", "finding", "owner", "evidence", "next_step"]
    with (folder / "tickets.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fields, lineterminator="\n")
        writer.writeheader()
        for case in result["cases"]:
            row = dict(case, evidence=" / ".join(case["evidence"]))
            writer.writerow({k: csv_cell(row[k]) for k in fields})
