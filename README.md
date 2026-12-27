# VulnScope

[![CI](https://github.com/sharifkhan96/VulnScope/actions/workflows/ci.yml/badge.svg)](https://github.com/sharifkhan96/VulnScope/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)

**A teaching-grade static + symbolic analyzer for C memory-safety and injection bugs.**

VulnScope reads C source, runs a taint/dataflow pass to find common
memory-safety and injection bug classes (indexed by CWE), and — for each flag —
uses a focused symbolic layer to produce a *concrete bug-triggering witness*
(e.g. “input value 65535 wraps the size to 0”). It then emits an **interactive
HTML report** that explains each finding and shows how to fix it.

It is built to be three things at once: a usable tool, a portfolio piece, and a
seed for research into lightweight, education-oriented vulnerability detection.

---

## Motivation

VulnScope was motivated by the **Security Engineering** module of my MSc in Computer
Science at **King's College London**. I built it to explore the module's subject in
practice: how common C vulnerabilities arise, how a tool can find them, and how to explain
and fix them.

---

## What it detects

| Rule | CWE | Bug class |
|------|-----|-----------|
| `untrusted-env` | CWE-807 | Security decision on an attacker-set environment value (`HOME`, `~`, `$VAR`) |
| `toctou` | CWE-367 | Time-of-check/time-of-use races, `O_CREAT` without `O_EXCL`, delay-before-exec |
| `path-traversal` | CWE-22 | Unsanitised path reaching `open`/`exec` |
| `command-injection` | CWE-78 | Tainted data reaching a shell (`system`, `/bin/sh -c`) |
| `unbounded-copy` | CWE-120 | `strcpy`/`strcat`/`sprintf`/`gets`/unbounded `scanf`/`read` into fixed buffers |
| `integer-overflow` | CWE-190 | Narrow/unsigned arithmetic wrapping an allocation size |
| `off-by-one` | CWE-193 | `>` instead of `>=` against `sizeof` |
| `format-string` | CWE-134 | Non-literal, tainted `printf`-family format argument |
| `dangling-stack-pointer` | CWE-562 | Returning the address of a local (use-after-return) |
| `network-recv-overflow` | CWE-121 | Unclamped `recv`/`read` into a stack buffer |

On the bundled benchmark VulnScope detects the intended class in **10/10**
vulnerable samples and reports **0 findings** on the remediated counterparts.

---

## Install & run

```bash
cd vulnscope
pip install -e .                 # installs the `vulnscope` command (needs pycparser)
# optional, for Z3-backed witnesses instead of the closed-form solver:
pip install -e ".[solver]"

vulnscope scan path/to/code --html report.html
```

Or without installing:

```bash
python3 -m vulnscope scan corpus/vulnerable --html report.html --min-severity medium
```

### Common invocations

```bash
# scan the demo corpus and open the interactive report
python3 -m vulnscope scan corpus/vulnerable --html report.html

# machine-readable output for CI / further analysis
python3 -m vulnscope scan src/ --json findings.json --fail-on-findings --min-severity high

# a single file
python3 -m vulnscope scan game.c
```

`--fail-on-findings` exits non-zero, so VulnScope can gate a CI pipeline.

---

## How it works (one paragraph)

C source is preprocessed and parsed into an AST with
[`pycparser`](https://github.com/eliben/pycparser) — VulnScope ships its own
compact `fake_libc_include` so ordinary `#include <stdio.h>` code parses with no
system headers configured. An **intraprocedural taint engine** marks sources
(`argv`, `getenv`, network/stdin reads), propagates taint across assignments and
string/memory copies to a fixpoint, and tracks taint *origin* (argv vs
environment) so findings are classified precisely. Ten **detectors** query the
tainted state at dangerous sinks. A **symbolic-execution-lite** layer then solves
the triggering condition (buffer capacity, integer wrap, boundary length) to
emit a concrete witness, using **Z3** when installed and a closed-form solver
otherwise. Results render to a self-contained, offline **HTML report**.

See [`docs/DESIGN.md`](docs/DESIGN.md) for the full architecture and
[`docs/TAXONOMY.md`](docs/TAXONOMY.md) for the bug catalogue.

---

## Repository layout

```
vulnscope/
├── vulnscope/            # the package
│   ├── cparse.py         # pycparser wrapper + bundled fake libc headers
│   ├── analysis.py       # taint/dataflow engine (sources → fixpoint → sinks)
│   ├── detectors.py      # the ten vulnerability detectors
│   ├── symbolic.py       # witness generation (Z3 optional)
│   ├── findings.py       # Finding model + CWE knowledge base
│   ├── report.py         # interactive HTML report generator
│   └── cli.py            # command-line interface
├── corpus/
│   ├── vulnerable/       # 10 minimal reproductions (one bug class each)
│   ├── fixed/            # remediated counterparts (must be clean)
│   └── MANIFEST.json     # machine-readable benchmark index
├── docs/                 # DESIGN.md, TAXONOMY.md
└── tests/                # pytest: recall + false-positive guarantees
```

---

## Scope & honest limitations

VulnScope is a **teaching and research prototype**, not a production SAST tool.
It is intraprocedural and flow-insensitive (a deliberate over-approximation),
leans toward recall over precision, and models a curated set of libc sinks. It
reasons about source, not compiled binaries, so binary-only mitigations
(ASLR/NX/RELRO/canaries) are out of scope. These boundaries are exactly the
interesting research surface — see the “Research directions” section of
`docs/DESIGN.md`.

> The `corpus/` samples are original, minimal illustrations of standard CWE bug
> classes, written for this project as detector test cases.

## License

MIT.
