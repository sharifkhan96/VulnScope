"""Scan driver: parse files, run every detector per function, collect findings."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from .analysis import build_function_ctx, iter_functions
from .cparse import parse_file, ParseError
from .detectors import ALL_DETECTORS
from .findings import Finding


@dataclass
class FileResult:
    path: str
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None
    source: str = ""


@dataclass
class ScanResult:
    files: list[FileResult] = field(default_factory=list)

    @property
    def findings(self) -> list[Finding]:
        out: list[Finding] = []
        for f in self.files:
            out.extend(f.findings)
        return out

    @property
    def parsed_ok(self) -> int:
        return sum(1 for f in self.files if f.error is None)


def scan_file(path: str) -> FileResult:
    try:
        unit = parse_file(path)
    except ParseError as exc:
        return FileResult(path=path, error=str(exc))

    result = FileResult(path=path, source=unit.source)
    for func in iter_functions(unit.ast):
        if func.decl.name is None:
            continue
        ctx = build_function_ctx(func)
        for detector in ALL_DETECTORS:
            for finding in detector(unit, ctx):
                result.findings.append(finding)

    # stable, useful ordering: severity desc, then file line
    result.findings.sort(key=lambda f: (-int(f.severity), f.line))
    return result


def _iter_c_files(root: str):
    if os.path.isfile(root):
        yield root
        return
    for dirpath, _dirs, files in os.walk(root):
        for name in sorted(files):
            if name.endswith((".c", ".h")):
                yield os.path.join(dirpath, name)


def scan(paths: list[str]) -> ScanResult:
    result = ScanResult()
    seen = set()
    for p in paths:
        for cfile in _iter_c_files(p):
            rp = os.path.abspath(cfile)
            if rp in seen:
                continue
            seen.add(rp)
            result.files.append(scan_file(cfile))
    return result
