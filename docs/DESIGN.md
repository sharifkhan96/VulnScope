# VulnScope — Design

This document explains how VulnScope works and why it is built the way it is. It
is written for someone who knows C and the basics of program analysis (static
analysis and symbolic execution).

## 1. Goals

1. **Detect** common memory-safety and injection vulnerability classes in C source.
2. **Explain** each finding well enough to teach the bug, not just name it.
3. **Prove** exploitability-in-principle with a concrete *witness* input.
4. Stay small, dependency-light, and honest about its limits.

## 2. Pipeline

```
 C source ──▶ preprocess ──▶ pycparser AST ──▶ per-function taint engine
                                                     │
                                       ┌─────────────┴─────────────┐
                                       ▼                           ▼
                                 10 detectors  ───────────▶  symbolic witness
                                       │                           │
                                       └──────────┬────────────────┘
                                                  ▼
                                         Findings  ──▶  HTML / JSON / terminal
```

### 2.1 Parsing (`cparse.py`)

pycparser needs a preprocessed translation unit and known `typedef` names. Two
practical problems and their fixes:

- **No system headers.** The pip wheel of pycparser does not bundle its
  `fake_libc_include`, so VulnScope ships its own compact set under
  `vulnscope/fake_libc_include/`. Each header pulls in `_fake_typedefs.h`
  (coarse `size_t`, `FILE`, `uid_t`, `struct sockaddr_in`, …) and
  `_fake_defines.h` (`NULL`, `O_CREAT`, `AF_INET`, …). pycparser only needs the
  *typedef names* to parse, so prototypes are unnecessary.
- **Line numbers.** When a real `cpp`/`gcc` is present we keep its
  `# <line> "file"` markers, which pycparser consumes, so AST coordinates map to
  the original source lines. The pure-Python fallback prepends the fake typedefs
  and records a `line_offset` that `ParsedUnit.node_line()` subtracts, so line
  reporting stays correct either way.

### 2.2 Taint engine (`analysis.py`)

This is the course's **flow analysis** idea, kept deliberately simple:
intraprocedural and flow-insensitive, i.e. a sound over-approximation computed
as a fixpoint over a set of propagation edges.

- **Sources.** `argv`/`envp` (function parameters), `getenv`/`getpwuid`→`pw_dir`
  (environment), and buffers filled by `gets`/`fgets`/`read`/`recv`/`scanf`
  (stdin/file/network).
- **Propagation.** Assignments and declarations (`x = tainted`), and the libc
  copy family (`strcpy`, `strcat`, `memcpy`, `sprintf`, `snprintf`, …) which move
  taint from a source argument to a destination argument.
- **Fixpoint.** Edges `(dst, src_names, source_kind)` are iterated until the
  tainted set stabilises.
- **Origin tracking.** We compute three sets — full taint, *environment-only*,
  and *argv-only* — from the same edges with different seeds/source filters. This
  lets a detector ask “is this path argv-derived or just `HOME`-derived?”, which
  is what cleanly separates *path traversal* (CWE-22) from *untrusted
  environment* (CWE-807) on an otherwise identical `open()`.

`FunctionCtx` exposes `is_tainted(node)`, `is_env_only(node)`, `buffer_size(node)`
and the raw sets.

### 2.3 Detectors (`detectors.py`)

Each detector walks one function's AST with its `FunctionCtx` and yields
`Finding`s. They are independent and registered in `ALL_DETECTORS`. Design notes
worth calling out:

- **Precision choices.** `open()`/`fopen()` after `access()` is *not* treated as
  TOCTOU (it is overwhelmingly benign); only privileged/irreversible uses
  (`exec*`, `system`, `rename`, `chmod`, …) count. A `read`/`recv` length that
  mentions `sizeof(buf)` anywhere (including `sizeof(buf)-1`) is considered
  clamped. String-literal values are quote-stripped before matching (`"-c"`).
- **C literal handling.** Flags such as `O_CREAT|O_WRONLY` survive preprocessing
  as octal literals (`0100|1`); `const_int`/`_fold_int` parse C octal/hex/binary
  and fold `| & + - << *` so the `O_CREAT`-without-`O_EXCL` check works on the
  numeric value.

### 2.4 Symbolic layer (`symbolic.py`)

The symbolic-execution lecture's promise is *a concrete input that triggers the
bug*. VulnScope does a focused version for the conditions it can model exactly:

- **Overflow:** smallest input length `> capacity`.
- **Integer wrap:** solve `(v + k) mod 2^bits == 0, v > 0` for the input value
  `v`. This is a genuine constraint solve; on the integer-overflow sample it returns
  `v = 65535` (the classic 16-bit unsigned wrap).
- **Off-by-one:** the exact boundary length that slips a `>` guard.

If `z3-solver` is installed the constraints are discharged by **Z3** and the
report says so; otherwise an equivalent closed-form solver runs, so the tool is
fully functional without the optional dependency.

### 2.5 Reporting (`report.py`)

A single self-contained HTML file: findings are embedded as JSON and rendered by
vanilla JS (no network, no build step). It provides a severity dashboard,
severity/CWE/file/text filters, and per-finding cards with the CWE explanation,
the dataflow trace, the symbolic witness, a highlighted source snippet, and the
recommended fix. JSON output is available for CI and downstream tooling.

## 3. Evaluation

`corpus/` is a ten-case micro-benchmark (`MANIFEST.json` is the machine-readable
index). `tests/` asserts the two numbers that matter for a detector:

- **Recall:** the intended class is found in every vulnerable sample (10/10).
- **False positives:** zero findings on the remediated samples.

This is a small, curated set; it demonstrates behaviour, it does not claim
generalisation. Extending the corpus (and measuring on third-party code such as
the Juliet C/C++ test suite) is the obvious next step.

## 4. Research directions

The prototype's limits are its research surface:

1. **Interprocedural + flow-sensitive taint** with a proper call graph, to catch
   bugs that span functions and to cut over-approximation.
2. **Real symbolic execution** over a lowered IR (path exploration + Z3 on
   branch constraints) to generate *full* triggering inputs, not just the sink
   condition — and to prune infeasible paths.
3. **Benchmarking** against SARD/Juliet and comparison with `cppcheck`,
   `clang-analyzer`, Infer, measuring precision/recall per CWE.
4. **Education study:** does witness-first, CWE-linked reporting improve
   student understanding versus a plain warning list? The report is built to
   support such an A/B.
5. **Fix suggestions / autofix** from the CWE catalogue, and SARIF output for IDE
   and GitHub Code Scanning integration.
```
