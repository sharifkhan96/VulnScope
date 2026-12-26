"""Command-line interface for VulnScope.

    vulnscope scan PATH [PATH ...] [--html out.html] [--json out.json]
                                   [--min-severity low|medium|high|critical]
                                   [--fail-on-findings]
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .engine import scan
from .findings import Severity
from .report import render_html


_SEV = {"info": Severity.INFO, "low": Severity.LOW, "medium": Severity.MEDIUM,
        "high": Severity.HIGH, "critical": Severity.CRITICAL}

_COLOR = {Severity.CRITICAL: "\033[41;97m", Severity.HIGH: "\033[91m",
          Severity.MEDIUM: "\033[93m", Severity.LOW: "\033[94m",
          Severity.INFO: "\033[90m"}
_RESET = "\033[0m"


def _supports_color() -> bool:
    return sys.stdout.isatty()


def _print_terminal(result, min_sev: Severity, use_color: bool) -> int:
    shown = 0
    for fr in result.files:
        if fr.error:
            print("  ! %s: parse error (%s)" % (fr.path, fr.error[:100]))
            continue
        fs = [f for f in fr.findings if f.severity >= min_sev]
        if not fs:
            continue
        print("\n%s" % fr.path)
        for f in fs:
            shown += 1
            tag = f.severity.label.upper()
            if use_color:
                tag = "%s%s%s" % (_COLOR[f.severity], tag, _RESET)
            print("  [%s] %s  %s:%d  (%s)" % (tag, f.cwe.cwe_id, f.rule, f.line, f.function))
            print("        %s" % f.message)
            for step in f.taint:
                print("          -> L%d  %s  // %s" % (step.line, step.code, step.note))
            if f.witness:
                print("        witness: %s" % f.witness)
    return shown


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="vulnscope", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version="vulnscope %s" % __version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="scan C source files or directories")
    sc.add_argument("paths", nargs="+", help="files or directories to scan")
    sc.add_argument("--html", metavar="FILE", help="write an interactive HTML report")
    sc.add_argument("--json", metavar="FILE", help="write findings as JSON")
    sc.add_argument("--min-severity", choices=list(_SEV), default="info",
                    help="hide findings below this severity in the terminal output")
    sc.add_argument("--title", default="VulnScope report", help="report title")
    sc.add_argument("--fail-on-findings", action="store_true",
                    help="exit non-zero if any finding at/above --min-severity is found")

    args = p.parse_args(argv)
    if args.cmd != "scan":
        p.error("unknown command")

    result = scan(args.paths)
    min_sev = _SEV[args.min_severity]

    n_findings = sum(1 for f in result.findings if f.severity >= min_sev)
    shown = _print_terminal(result, min_sev, _supports_color())

    print("\n%d finding(s) at/above %s across %d file(s) (%d parsed)."
          % (n_findings, args.min_severity, len(result.files), result.parsed_ok))

    if args.json:
        payload = {
            "tool": "vulnscope", "version": __version__,
            "files": [
                {"path": fr.path, "error": fr.error,
                 "findings": [f.to_dict() for f in fr.findings]}
                for fr in result.files
            ],
        }
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        print("Wrote JSON: %s" % args.json)

    if args.html:
        html = render_html(result, title=args.title)
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(html)
        print("Wrote HTML report: %s" % args.html)

    if args.fail_on_findings and n_findings:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
