"""Export boot results as text, JSON, CSV or HTML."""
import csv
import html
import io
import json
from datetime import datetime

from .. import catalog


def _stage_dict(s):
    return {"id": s.sid, "name": s.name, "layer": s.layer, "status": s.status,
            "duration_ms": round(s.duration_ms, 3),
            "checks": [{"name": c.name, "status": c.status, "detail": c.detail} for c in s.checks]}


def result_dict(r):
    info = catalog.ATTACKS.get(r.attack, {})
    return {"attack": r.attack, "title": info.get("title", r.attack), "severity": info.get("severity", ""),
            "kind": info.get("kind", ""), "status": r.status, "halted_stage": r.halted_stage,
            "outcome": r.outcome, "warnings": r.warnings, "duration_ms": round(r.duration_ms, 3),
            "mitigation": info.get("mitigation", ""), "stages": [_stage_dict(s) for s in r.stages]}


def to_json(results):
    return json.dumps({"generated": datetime.now().isoformat(timespec="seconds"),
                       "results": [result_dict(r) for r in results]}, indent=2)


def to_csv(results):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["attack", "title", "severity", "kind", "status", "halted_stage", "outcome", "warnings", "duration_ms"])
    for r in results:
        d = result_dict(r)
        w.writerow([d["attack"], d["title"], d["severity"], d["kind"], d["status"], d["halted_stage"],
                    d["outcome"], d["warnings"], d["duration_ms"]])
    return buf.getvalue()


def to_text(results):
    lines = ["SECURE BOOT CHAIN SIMULATOR v5.0 - REPORT", "Generated: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S"), ""]
    for r in results:
        d = result_dict(r)
        lines.append(f"[{d['outcome'].upper():11s}] {d['title']} ({d['severity']}, {d['kind']})")
        lines.append(f"    boot {d['status']}" + (f" at {d['halted_stage']}" if d["halted_stage"] else ""))
        for s in r.stages:
            for c in s.checks:
                if c.status in ("fail", "warn"):
                    lines.append(f"    {s.sid} {c.status.upper()}: {c.name} - {c.detail}")
        lines.append("    " + d["mitigation"])
        lines.append("")
    done = sum(1 for r in results if r.outcome == "halted")
    lines.append(f"Summary: {len(results)} boots, {done} halted, "
                 f"{sum(1 for r in results if r.outcome == 'compromised')} compromised, "
                 f"{sum(1 for r in results if r.outcome == 'mitigated')} mitigated.")
    return "\n".join(lines) + "\n"


def to_html(results):
    rows = []
    for r in results:
        d = result_dict(r)
        rows.append("<tr><td>{}</td><td>{}</td><td>{}</td><td class='{}'>{}</td><td>{}</td></tr>".format(
            html.escape(d["title"]), html.escape(d["severity"]), html.escape(d["kind"]),
            html.escape(d["outcome"]), html.escape(d["outcome"]), html.escape(d["halted_stage"] or "-")))
    return ("<!DOCTYPE html><html><head><meta charset='utf-8'><title>Secure Boot Report</title>"
            "<style>body{font-family:Segoe UI,Arial,sans-serif;margin:2rem}table{border-collapse:collapse}"
            "th{background:#14304f;color:#fff}td,th{border:1px solid #ccd;padding:6px 10px}"
            ".halted{color:#0a7d33}.compromised{color:#b3261e;font-weight:bold}.mitigated{color:#0e6e8a}"
            ".clean{color:#0a7d33}</style></head><body><h1>Secure Boot Chain Simulator v5.0</h1>"
            "<p>Generated " + datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "</p><table><tr><th>Scenario</th>"
            "<th>Severity</th><th>Kind</th><th>Outcome</th><th>Halted at</th></tr>" + "".join(rows) +
            "</table></body></html>")


EXPORTERS = {"txt": to_text, "json": to_json, "csv": to_csv, "html": to_html}


def export(results, fmt):
    return EXPORTERS[fmt](results)
