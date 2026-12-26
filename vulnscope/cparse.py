"""Parse C translation units into pycparser ASTs.

VulnScope ships its own compact ``fake_libc_include`` so that ordinary C
source using ``#include <stdio.h>`` can be parsed without a configured
system include path. We preprocess with the system cpp/gcc when available
(pycparser consumes its ``# <line> "file"`` markers, so AST coordinates keep
the original line numbers) and fall back to a lightweight internal stripper
otherwise, tracking a line offset so reported lines stay accurate.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Optional

from pycparser import c_parser, c_ast

FAKE_INCLUDE = os.path.join(os.path.dirname(__file__), "fake_libc_include")


@dataclass
class ParsedUnit:
    path: str
    ast: c_ast.FileAST
    source: str
    lines: list[str]
    line_offset: int = 0  # subtract from coord.line to get the original line

    def node_line(self, node) -> int:
        if node is None or node.coord is None:
            return 0
        return max(0, node.coord.line - self.line_offset)

    def line(self, n: int) -> str:
        if 1 <= n <= len(self.lines):
            return self.lines[n - 1].strip()
        return ""


class ParseError(Exception):
    pass


def _find_cpp() -> Optional[str]:
    for cand in ("cpp", "gcc", "clang"):
        if shutil.which(cand):
            return cand
    return None


def _preprocess_with_cpp(path: str, cpp: str) -> str:
    args = [cpp]
    if cpp in ("gcc", "clang"):
        args.append("-E")
    args += ["-nostdinc", "-I", FAKE_INCLUDE, path]
    proc = subprocess.run(args, capture_output=True, text=True)
    if proc.returncode != 0:
        raise ParseError(proc.stderr.strip() or "preprocessor failed")
    return proc.stdout


# Keep GCC line markers (# 12 "file"); drop #pragma and any other directive
# pycparser's lexer cannot consume.
_LINE_MARKER = re.compile(r'^#\s+\d+')


def _clean_cpp_output(text: str) -> str:
    out = []
    for line in text.splitlines():
        s = line.lstrip()
        if s.startswith("#"):
            if _LINE_MARKER.match(s):
                out.append(line)      # keep line-control markers
            # drop #pragma / #ident / anything else
        else:
            out.append(line)
    return "\n".join(out)


_DIRECTIVE_RE = re.compile(r"^\s*#.*$", re.M)
_LINE_CONT = re.compile(r"\\\n")


def _read_fake(name: str) -> str:
    with open(os.path.join(FAKE_INCLUDE, name), encoding="utf-8") as fh:
        return fh.read()


def _preprocess_internal(source: str) -> tuple[str, int]:
    """Last-resort preprocessing when no cpp is available.

    Inlines our fake typedefs, expands object-like macros, strips other
    directives. Returns (text, line_offset) where line_offset is the number
    of header lines prepended, so callers can recover original line numbers.
    """
    typedefs = _DIRECTIVE_RE.sub("", _read_fake("_fake_typedefs.h"))
    defines = _read_fake("_fake_defines.h")
    macros = dict(re.findall(r"^\s*#\s*define\s+([A-Za-z_]\w*)\s+(.+)$", defines, re.M))

    body = _LINE_CONT.sub(" ", source)
    body = _DIRECTIVE_RE.sub("", body)
    for name, val in macros.items():
        body = re.sub(r"\b%s\b" % re.escape(name), "(%s)" % val.strip(), body)

    header = typedefs.strip("\n") + "\n"
    offset = header.count("\n")
    return header + body, offset


def parse_file(path: str) -> ParsedUnit:
    with open(path, encoding="utf-8", errors="replace") as fh:
        source = fh.read()
    lines = source.splitlines()
    parser = c_parser.CParser()

    cpp = _find_cpp()
    last_err: Optional[Exception] = None

    if cpp:
        try:
            pre = _clean_cpp_output(_preprocess_with_cpp(path, cpp))
            ast = parser.parse(pre, filename=path)
            return ParsedUnit(path, ast, source, lines, line_offset=0)
        except Exception as exc:
            last_err = exc

    # Internal fallback (also used if the cpp path raised).
    try:
        pre, offset = _preprocess_internal(source)
        ast = parser.parse(pre, filename=path)
        return ParsedUnit(path, ast, source, lines, line_offset=offset)
    except Exception as exc:
        raise ParseError("could not parse %s (%s)" % (path, last_err or exc)) from exc
