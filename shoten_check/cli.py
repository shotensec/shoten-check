"""Command line: shoten-check <path> [--json] [--fail-on high|critical]."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .grading import SEVERITIES, grade_findings
from .scanner import Report, clean, load_rules, scan

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def result(report: Report) -> dict:
    """The documented JSON document. Contains no absolute path and no file content."""
    grade, score = grade_findings((f.rule_id, f.severity) for f in report.findings)
    layers = {rule["layer"]: dict.fromkeys(("total", *SEVERITIES), 0) for rule in load_rules()["rules"]}
    counts = dict.fromkeys(SEVERITIES, 0)
    for f in report.findings:
        counts[f.severity] += 1
        layers[f.layer]["total"] += 1
        layers[f.layer][f.severity] += 1
    return {
        "schema_version": 1,
        "tool": "shoten-check",
        "tool_version": __version__,
        "grade": grade,
        "score": score,
        "findings_total": len(report.findings),
        "severity_counts": counts,
        "layer_summary": layers,
        "rules_checked": report.rules_checked,
        "ai_files_found": report.ai_files,
        "files_examined": report.files_examined,
        "files_skipped": report.files_skipped,
        "complete": report.complete,
        "notes": report.notes,
        "findings": [f.as_dict() for f in report.findings],
    }


def render(doc: dict) -> str:
    out = []
    for f in doc["findings"]:
        out += [f"{f['location']}  {f['severity'].upper()}  {f['rule_id']}  {f['title']}", f"    {f['message']}", f"    fix: {f['fix']}"]
    if out:
        out.append("")
    out.append(f"Grade {doc['grade']}  ({doc['score']}/100)  {doc['findings_total']} finding(s)")
    for layer, n in doc["layer_summary"].items():
        out.append(f"  {layer}: {n['total']} ({n['critical']} critical, {n['high']} high, {n['medium']} medium, {n['low']} low)")
    out.append(f"{len(doc['rules_checked'])} rules, {doc['files_examined']} files read, {doc['ai_files_found']} agent file(s) found")
    if not doc["ai_files_found"]:
        out.append("No agent, skill or MCP files were found, so most rules had nothing to check.")
    out += [f"note: {clean(n, 200)}" for n in doc["notes"]]
    return "\n".join(out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="shoten-check", description="Offline check of AI agent, MCP and skill files in a repository.",
                                     epilog="Exit codes: 0 done, 1 a finding reached --fail-on, 2 the check could not run.")
    parser.add_argument("path", help="repository directory")
    parser.add_argument("--json", action="store_true", help="print one JSON document")
    parser.add_argument("--fail-on", choices=("high", "critical"), help="exit 1 when a finding has this severity or worse")
    parser.add_argument("--assume-tracked", action="store_true", help="treat every file as committed (for an exported tree without .git)")
    parser.add_argument("--version", action="version", version=f"shoten-check {__version__}")
    args = parser.parse_args(argv)
    try:
        doc = result(scan(args.path, tracked=args.assume_tracked))
    except OSError as exc:
        print(f"shoten-check: {clean(exc.strerror or exc, 200)}", file=sys.stderr)
        return EXIT_ERROR
    print(json.dumps(doc, indent=2) if args.json else render(doc))
    if args.fail_on:
        bad = SEVERITIES[:SEVERITIES.index(args.fail_on) + 1]
        if any(doc["severity_counts"][s] for s in bad):
            return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
