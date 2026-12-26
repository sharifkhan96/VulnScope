"""The vulnerability detectors.

Each detector walks one function's AST (with its precomputed taint state) and
yields ``Finding`` objects. Detectors are intentionally independent so the set
is easy to extend; ``ALL_DETECTORS`` is the registry the engine runs.
"""

from __future__ import annotations

from typing import Iterator, Optional

from pycparser import c_ast

from .analysis import (
    FunctionCtx, call_name, call_args, base_name, const_int, is_string_literal,
    expr_taint_deps, SOURCE_RETURN, NETWORK_READS,
)
from .cparse import ParsedUnit
from .findings import Finding, Severity, TaintStep
from . import symbolic


# ----------------------------------------------------------------------
# shared helpers
# ----------------------------------------------------------------------

def _calls(node, name_or_set) -> Iterator[c_ast.FuncCall]:
    names = {name_or_set} if isinstance(name_or_set, str) else set(name_or_set)

    class V(c_ast.NodeVisitor):
        def __init__(self):
            self.hits = []

        def visit_FuncCall(self, n):
            if call_name(n) in names:
                self.hits.append(n)
            self.generic_visit(n)

    v = V()
    v.visit(node)
    return iter(v.hits)


def _has_call(node, name_or_set) -> bool:
    for _ in _calls(node, name_or_set):
        return True
    return False


def _fold_int(node) -> Optional[int]:
    """Constant-fold integer expressions including | & + - << (post-cpp flags)."""
    v = const_int(node)
    if v is not None:
        return v
    if isinstance(node, c_ast.BinaryOp):
        a, b = _fold_int(node.left), _fold_int(node.right)
        if a is None or b is None:
            return None
        return {"|": a | b, "&": a & b, "+": a + b, "-": a - b,
                "<<": a << b, ">>": a >> b, "*": a * b}.get(node.op)
    if isinstance(node, c_ast.Cast):
        return _fold_int(node.expr)
    return None


def _sizeof_of(node) -> Optional[str]:
    """If node is sizeof(X) / sizeof X, return base name of X."""
    if isinstance(node, c_ast.UnaryOp) and node.op == "sizeof":
        return base_name(node.expr)
    return None


def _trace(unit: ParsedUnit, ctx: FunctionCtx, sink_node, sink_note: str,
           sink_names: Optional[set] = None) -> list[TaintStep]:
    """Build a source -> sink dataflow trace for the report."""
    intros = _introductions(unit, ctx)
    names = sink_names
    if names is None:
        names, _ = expr_taint_deps(sink_node)
    steps: list[TaintStep] = []
    seen_lines = set()
    for nm in sorted(names & set(intros)):
        step = intros[nm]
        if step.line not in seen_lines:
            steps.append(step)
            seen_lines.add(step.line)
    steps.sort(key=lambda s: s.line)
    sink_line = unit.node_line(sink_node)
    steps.append(TaintStep(line=sink_line, code=unit.line(sink_line), note=sink_note))
    return steps


def _introductions(unit: ParsedUnit, ctx: FunctionCtx) -> dict[str, TaintStep]:
    intros: dict[str, TaintStep] = {}

    def record(name, line, note):
        if name and name not in intros:
            intros[name] = TaintStep(line=line, code=unit.line(line), note=note)

    # argv/envp enter as program arguments at the function signature.
    sig_line = unit.node_line(ctx.node)
    for p in ("argv", "envp"):
        if p in ctx.tainted:
            record(p, sig_line, "program argument '%s' is attacker-controlled" % p)

    class V(c_ast.NodeVisitor):
        def visit_Decl(self, n):
            if n.name and n.init is not None:
                _note_src(n.name, n.init, unit.node_line(n))
            self.generic_visit(n)

        def visit_Assignment(self, n):
            _note_src(base_name(n.lvalue), n.rvalue, unit.node_line(n))
            self.generic_visit(n)

        def visit_FuncCall(self, n):
            name = call_name(n)
            args = call_args(n)
            if name in ("getenv", "secure_getenv") and args:
                pass  # captured at the enclosing assignment
            if name in ("read", "recv", "recvfrom", "fgets", "gets") and args:
                idx = 0 if name in ("fgets", "gets") else 1
                if idx < len(args):
                    record(base_name(args[idx]), unit.node_line(n),
                           "buffer filled by %s() from external input" % name)
            self.generic_visit(n)

    def _note_src(dst, src, line):
        nms, has_src = expr_taint_deps(src)
        if has_src:
            label = "getenv"
            if "getpwuid" in _ids(src) or "getpwnam" in _ids(src):
                label = "getpwuid()->pw_dir (HOME)"
            record(dst, line, "tainted by %s" % label)
        elif "argv" in nms or "envp" in nms:
            record(dst, line, "derived from program arguments")

    V().visit(ctx.node)
    return intros


def _ids(node) -> set:
    nms, _ = expr_taint_deps(node)
    return nms


# ----------------------------------------------------------------------
# detectors
# ----------------------------------------------------------------------

def detect_unbounded_copy(unit, ctx) -> Iterator[Finding]:
    UNBOUNDED = {"strcpy", "strcat", "sprintf", "stpcpy", "gets"}
    for call in _calls(ctx.node, UNBOUNDED | {"scanf", "sscanf", "fscanf", "read"}):
        name = call_name(call)
        args = call_args(call)
        line = unit.node_line(call)

        if name == "gets" and args:
            dst = base_name(args[0])
            size = ctx.buffer_size(args[0])
            yield Finding(
                rule="unbounded-copy", file=unit.path, line=line, column=_col(call),
                function=ctx.name, severity=Severity.HIGH,
                sink_code=unit.line(line),
                message="gets() reads unbounded input into '%s'" % (dst or "buffer"),
                taint=_trace(unit, ctx, call, "gets() writes with no length limit",
                             {dst} if dst else set()),
                witness=str(symbolic.overflow_witness(size, dst or "the buffer")),
                confidence="high", evidence=["gets() has no safe use"],
            )
            continue

        if name in ("strcpy", "strcat", "stpcpy") and len(args) >= 2:
            if ctx.is_tainted(args[1]):
                dst, src = base_name(args[0]), base_name(args[1])
                size = ctx.buffer_size(args[0])
                yield Finding(
                    rule="unbounded-copy", file=unit.path, line=line, column=_col(call),
                    function=ctx.name, severity=Severity.HIGH, sink_code=unit.line(line),
                    message="%s() copies tainted '%s' into fixed-size '%s'"
                            % (name, src or "input", dst or "buffer"),
                    taint=_trace(unit, ctx, args[1],
                                 "%s() copies into '%s' with no bound" % (name, dst)),
                    witness=str(symbolic.overflow_witness(size, dst or "the buffer")),
                    confidence="high",
                )
            continue

        if name == "sprintf" and len(args) >= 2:
            if any(ctx.is_tainted(a) for a in args[1:]):
                dst = base_name(args[0])
                size = ctx.buffer_size(args[0])
                yield Finding(
                    rule="unbounded-copy", file=unit.path, line=line, column=_col(call),
                    function=ctx.name, severity=Severity.HIGH, sink_code=unit.line(line),
                    message="sprintf() writes tainted data into fixed-size '%s'" % (dst or "buffer"),
                    taint=_trace(unit, ctx, call, "sprintf() has no output bound"),
                    witness=str(symbolic.overflow_witness(size, dst or "the buffer")),
                    confidence="high",
                )
            continue

        if name in ("scanf", "sscanf", "fscanf") and args:
            fmt = args[1] if name != "scanf" else args[0]
            if is_string_literal(fmt) and "%s" in fmt.value and not _has_width(fmt.value):
                # unbounded %s
                yield Finding(
                    rule="unbounded-copy", file=unit.path, line=line, column=_col(call),
                    function=ctx.name, severity=Severity.MEDIUM, sink_code=unit.line(line),
                    message="%s() uses an unbounded %%s conversion" % name,
                    taint=_trace(unit, ctx, call, "%s %%s has no field width" % name, set()),
                    witness=str(symbolic.overflow_witness(None, "the destination")),
                    confidence="medium",
                )
            continue

        if name == "read" and len(args) >= 3:
            buf, length = args[1], args[2]
            size = ctx.buffer_size(buf)
            if size is not None and _unclamped(length, buf, size):
                yield Finding(
                    rule="unbounded-copy", file=unit.path, line=line, column=_col(call),
                    function=ctx.name, severity=Severity.HIGH, sink_code=unit.line(line),
                    message="read() length is not clamped to sizeof('%s')" % (base_name(buf) or "buffer"),
                    taint=_trace(unit, ctx, call, "read() length exceeds buffer capacity", set()),
                    witness=str(symbolic.overflow_witness(size, base_name(buf) or "the buffer")),
                    confidence="medium",
                )


def detect_network_overflow(unit, ctx) -> Iterator[Finding]:
    for call in _calls(ctx.node, {"recv", "recvfrom"}):
        args = call_args(call)
        if len(args) < 3:
            continue
        buf, length = args[1], args[2]
        size = ctx.buffer_size(buf)
        line = unit.node_line(call)
        if size is not None and _unclamped(length, buf, size):
            yield Finding(
                rule="network-recv-overflow", file=unit.path, line=line, column=_col(call),
                function=ctx.name, severity=Severity.HIGH, sink_code=unit.line(line),
                message="%s() reads into stack buffer '%s' without clamping to its size"
                        % (call_name(call), base_name(buf) or "buffer"),
                taint=_trace(unit, ctx, call, "network data overflows the stack buffer", set()),
                witness=str(symbolic.overflow_witness(size, base_name(buf) or "the buffer")),
                confidence="high", evidence=["remote attacker controls the read length/content"],
            )


def detect_format_string(unit, ctx) -> Iterator[Finding]:
    FMT_INDEX = {"printf": 0, "vprintf": 0, "fprintf": 1, "vfprintf": 1,
                 "dprintf": 1, "syslog": 1, "vsyslog": 1, "snprintf": 2,
                 "vsnprintf": 2, "sprintf": 1, "vsprintf": 1, "fwprintf": 1,
                 "wprintf": 0}
    for call in _calls(ctx.node, set(FMT_INDEX)):
        name = call_name(call)
        args = call_args(call)
        idx = FMT_INDEX[name]
        if idx >= len(args):
            continue
        fmt = args[idx]
        if is_string_literal(fmt):
            continue  # literal format is safe
        line = unit.node_line(call)
        tainted = ctx.is_tainted(fmt)
        sev = Severity.HIGH if tainted else Severity.MEDIUM
        yield Finding(
            rule="format-string", file=unit.path, line=line, column=_col(call),
            function=ctx.name, severity=sev, sink_code=unit.line(line),
            message="%s() uses a non-literal%s format argument"
                    % (name, " attacker-controlled" if tainted else ""),
            taint=_trace(unit, ctx, fmt, "value used as the format string of %s()" % name),
            witness="a format string of \"%x%x%x%n\" leaks stack words then writes "
                    "attacker-chosen memory via %n" if tainted else None,
            confidence="high" if tainted else "low",
        )


def detect_command_injection(unit, ctx) -> Iterator[Finding]:
    for call in _calls(ctx.node, {"system", "popen"}):
        args = call_args(call)
        if not args:
            continue
        arg = args[0]
        line = unit.node_line(call)
        if ctx.is_tainted(arg):
            yield Finding(
                rule="command-injection", file=unit.path, line=line, column=_col(call),
                function=ctx.name, severity=Severity.HIGH, sink_code=unit.line(line),
                message="%s() runs a command string containing tainted data" % call_name(call),
                taint=_trace(unit, ctx, arg, "tainted data reaches the shell"),
                witness="payload $(\" + '/usr/local/bin/pwn3d' + \") runs via command "
                        "substitution even if ; | & are blocked",
                confidence="high",
            )

    # execl("/bin/sh", ..., "-c", <tainted>, ...)
    for call in _calls(ctx.node, {"execl", "execlp", "execle", "execv", "execvp"}):
        args = call_args(call)
        strs = [_sval(a) for a in args if is_string_literal(a)]
        joined = " ".join(strs)
        if ("/bin/sh" in joined or "/bin/bash" in joined or joined.strip().endswith("sh")) \
                and ("-c" in strs):
            if any(ctx.is_tainted(a) for a in args):
                line = unit.node_line(call)
                yield Finding(
                    rule="command-injection", file=unit.path, line=line, column=_col(call),
                    function=ctx.name, severity=Severity.HIGH, sink_code=unit.line(line),
                    message="%s() invokes a shell ('-c') with tainted input" % call_name(call),
                    taint=_trace(unit, ctx, call, "tainted argument re-parsed by the shell"),
                    witness="command substitution $(...) bypasses metacharacter blocklists",
                    confidence="high",
                )


def detect_path_traversal(unit, ctx) -> Iterator[Finding]:
    PATH_ARG = {"open": 0, "open64": 0, "openat": 1, "fopen": 0, "freopen": 2,
                "execv": 0, "execve": 0, "execvp": 0, "creat": 0}
    canonicalises = _has_call(ctx.node, {"realpath", "canonicalize_file_name"})
    for call in _calls(ctx.node, set(PATH_ARG)):
        name = call_name(call)
        args = call_args(call)
        idx = PATH_ARG[name]
        if idx >= len(args):
            continue
        path = args[idx]
        if not ctx.is_tainted(path):
            continue
        # A path derived purely from the environment (HOME/getpwuid) is really
        # an untrusted-environment issue; let that detector own it.
        if ctx.is_env_only(path):
            continue
        line = unit.node_line(call)
        sev = Severity.MEDIUM if canonicalises else Severity.HIGH
        yield Finding(
            rule="path-traversal", file=unit.path, line=line, column=_col(call),
            function=ctx.name, severity=sev, sink_code=unit.line(line),
            message="%s() opens a path built from tainted input%s"
                    % (name, " (realpath present but verify its result)" if canonicalises else ""),
            taint=_trace(unit, ctx, path, "tainted path reaches %s()" % name),
            witness="argv value '../../../../../usr/local/bin/pwn3d' escapes the base "
                    "directory" if not canonicalises else None,
            confidence="medium" if canonicalises else "high",
        )


def detect_toctou(unit, ctx) -> Iterator[Finding]:
    emitted = set()

    def emit(call, msg, note, sev=Severity.MEDIUM, witness=None):
        line = unit.node_line(call)
        if line in emitted:
            return None
        emitted.add(line)
        return Finding(
            rule="toctou", file=unit.path, line=line, column=_col(call),
            function=ctx.name, severity=sev, sink_code=unit.line(line),
            message=msg, taint=_trace(unit, ctx, call, note, set()),
            witness=witness, confidence="medium",
        )

    # O_CREAT without O_EXCL
    for call in _calls(ctx.node, {"open", "open64", "openat", "creat"}):
        args = call_args(call)
        flags = args[1] if call_name(call) != "openat" else (args[2] if len(args) > 2 else None)
        if flags is not None:
            val = _fold_int(flags)
            if val is not None and (val & 0o100) and not (val & 0o200):
                f = emit(call, "open() creates a file with O_CREAT but no O_EXCL",
                         "a predictable path can be pre-created / symlinked by an attacker",
                         witness="pre-create or symlink the target path before this open()")
                if f:
                    yield f

    # access()/stat() check followed by a privileged use
    # Only privileged/irreversible uses count: open()/fopen() after access() is
    # overwhelmingly a benign pattern and would flood results with false hits.
    checks = list(_calls(ctx.node, {"access", "stat", "lstat", "eaccess", "faccessat"}))
    uses = list(_calls(ctx.node, {"execl", "execlp", "execv", "execve", "execvp",
                                   "system", "popen", "rename", "unlink", "chmod", "chown"}))
    if checks and uses:
        use = uses[-1]
        f = emit(use, "check-then-use race: a validated path is used later without re-checking",
                 "swap the file between the access()/stat() check and this use",
                 witness="win the race by replacing the file in the check-to-use window")
        if f:
            yield f

    # a delay before a privileged exec
    if _has_call(ctx.node, {"sleep", "usleep", "nanosleep"}):
        for call in _calls(ctx.node, {"execl", "execlp", "execv", "execve", "execvp"}):
            f = emit(call, "privileged exec runs after a timed delay (exploitable window)",
                     "replace the target file during the sleep() window",
                     sev=Severity.HIGH,
                     witness="mv a malicious file over the path during the fixed delay")
            if f:
                yield f


def detect_integer_overflow(unit, ctx) -> Iterator[Finding]:
    narrow = _narrow_int_vars(ctx.node)
    if not narrow:
        return
    for call in _calls(ctx.node, {"alloca", "malloc", "calloc", "realloc", "valloc"}):
        args = call_args(call)
        if not args:
            continue
        size_arg = args[0] if call_name(call) != "realloc" else (args[1] if len(args) > 1 else args[0])
        used = _ids(size_arg) & narrow
        if used:
            line = unit.node_line(call)
            bits = 16  # short / unsigned short; narrowest common wrap in the samples
            yield Finding(
                rule="integer-overflow", file=unit.path, line=line, column=_col(call),
                function=ctx.name, severity=Severity.HIGH, sink_code=unit.line(line),
                message="%s() size derives from narrow int(s) %s that can wrap"
                        % (call_name(call), ", ".join(sorted(used))),
                taint=_trace(unit, ctx, size_arg, "wrapped size passed to %s()" % call_name(call), set()),
                witness=str(symbolic.wrap_witness(bits, 1, "the allocation size")),
                confidence="medium",
                evidence=["narrow-typed variables: %s" % ", ".join(sorted(narrow))],
            )


def detect_off_by_one(unit, ctx) -> Iterator[Finding]:
    class V(c_ast.NodeVisitor):
        def __init__(self):
            self.hits = []

        def visit_BinaryOp(self, n):
            if n.op == ">":
                for a, b in ((n.left, n.right), (n.right, n.left)):
                    sz = _sizeof_of(b)
                    left_is_len = (isinstance(a, c_ast.FuncCall) and call_name(a) == "strlen")
                    if sz is not None and left_is_len:
                        self.hits.append((n, sz))
                        break
            self.generic_visit(n)

    v = V()
    v.visit(ctx.node)
    for node, buf in v.hits:
        line = unit.node_line(node)
        size = ctx.buffers.get(buf)
        yield Finding(
            rule="off-by-one", file=unit.path, line=line, column=_col(node),
            function=ctx.name, severity=Severity.MEDIUM, sink_code=unit.line(line),
            message="length guard uses '>' against sizeof('%s') (off-by-one; should be '>=')" % buf,
            taint=_trace(unit, ctx, node, "a boundary-length input passes this check", set()),
            witness=str(symbolic.off_by_one_witness(size, "'%s'" % buf)) if size else
                    "an input of exactly sizeof('%s') bytes slips through the '>' check" % buf,
            confidence="high",
        )


def detect_untrusted_env(unit, ctx) -> Iterator[Finding]:
    # system()/popen() with a literal that the shell expands via the environment
    for call in _calls(ctx.node, {"system", "popen"}):
        args = call_args(call)
        for a in args:
            if is_string_literal(a) and ("~" in a.value or "$" in a.value):
                line = unit.node_line(call)
                yield Finding(
                    rule="untrusted-env", file=unit.path, line=line, column=_col(call),
                    function=ctx.name, severity=Severity.MEDIUM, sink_code=unit.line(line),
                    message="%s() passes a path the shell expands from the environment (~ / $VAR)"
                            % call_name(call),
                    taint=_trace(unit, ctx, call, "HOME/env value chosen by the caller resolves the path", set()),
                    witness="set HOME=/attacker/controlled so ~ resolves to a file you control",
                    confidence="high",
                )
                break

    # getenv/getpwuid-derived value reaching a security-sensitive sink
    for call in _calls(ctx.node, {"system", "popen", "open", "fopen", "execl",
                                   "execlp", "execv", "execve", "execvp"}):
        args = call_args(call)
        for a in args:
            _, has_src = expr_taint_deps(a)
            refs = _ids(a)
            env_derived = has_src or bool(refs & ctx.env_tainted)
            if env_derived:
                line = unit.node_line(call)
                yield Finding(
                    rule="untrusted-env", file=unit.path, line=line, column=_col(call),
                    function=ctx.name, severity=Severity.MEDIUM, sink_code=unit.line(line),
                    message="%s() uses an environment-derived value in a security decision" % call_name(call),
                    taint=_trace(unit, ctx, a, "getenv/HOME value reaches %s()" % call_name(call)),
                    witness="control the environment variable to steer which file/binary is used",
                    confidence="medium",
                )
                break


def detect_dangling_stack_pointer(unit, ctx) -> Iterator[Finding]:
    local_arrays = set(ctx.buffers)
    aliases = set()

    class Alias(c_ast.NodeVisitor):
        def visit_Decl(self, n):
            if n.name and n.init is not None:
                tgt = base_name(_deref_addr(n.init))
                if tgt in local_arrays:
                    aliases.add(n.name)
            self.generic_visit(n)

        def visit_Assignment(self, n):
            tgt = base_name(_deref_addr(n.rvalue))
            if tgt in local_arrays:
                aliases.add(base_name(n.lvalue))
            self.generic_visit(n)

    Alias().visit(ctx.node)

    class Ret(c_ast.NodeVisitor):
        def __init__(self):
            self.hits = []

        def visit_Return(self, n):
            if n.expr is not None:
                tgt = base_name(_deref_addr(n.expr))
                if tgt in local_arrays or tgt in aliases:
                    self.hits.append((n, tgt))
            self.generic_visit(n)

    r = Ret()
    r.visit(ctx.node)
    for node, tgt in r.hits:
        line = unit.node_line(node)
        yield Finding(
            rule="dangling-stack-pointer", file=unit.path, line=line, column=_col(node),
            function=ctx.name, severity=Severity.HIGH, sink_code=unit.line(line),
            message="returns the address of local '%s' (use-after-return)" % tgt,
            taint=_trace(unit, ctx, node, "caller dereferences this dead stack memory", set()),
            witness="the returned pointer aliases reused stack space the attacker later fills",
            confidence="high",
        )


# ----------------------------------------------------------------------
# small utilities
# ----------------------------------------------------------------------

def _col(node) -> int:
    return node.coord.column if node and node.coord else 0


def _sval(node) -> str:
    """String-literal text with pycparser's surrounding quotes stripped."""
    v = node.value
    if len(v) >= 2 and v[0] in "\"'" and v[-1] == v[0]:
        return v[1:-1]
    return v


def _has_width(fmt: str) -> bool:
    # crude: "%10s" has a width, "%s" does not
    import re
    return bool(re.search(r"%\d+s", fmt))


def _unclamped(length_node, buf_node, size: int) -> bool:
    # read(fd, buf, sizeof(buf)) or sizeof(buf)-1 etc. is clamped.
    if _refers_sizeof_of(length_node, base_name(buf_node)):
        return False
    val = _fold_int(length_node)
    if val is not None:
        return val > size
    return True  # non-constant, non-sizeof length -> treat as unclamped


def _refers_sizeof_of(node, bufname: Optional[str]) -> bool:
    """True if `sizeof(bufname)` appears anywhere in the expression."""
    if bufname is None:
        return False
    found = [False]

    class V(c_ast.NodeVisitor):
        def visit_UnaryOp(self, n):
            if n.op == "sizeof" and base_name(n.expr) == bufname:
                found[0] = True
            self.generic_visit(n)

    V().visit(node)
    return found[0]


def _deref_addr(node):
    if isinstance(node, c_ast.UnaryOp) and node.op == "&":
        return node.expr
    return node


def _narrow_int_vars(func) -> set:
    names = set()

    class V(c_ast.NodeVisitor):
        def visit_Decl(self, n):
            if n.name and isinstance(n.type, c_ast.TypeDecl):
                t = n.type.type
                if isinstance(t, c_ast.IdentifierType):
                    ids = set(t.names)
                    if ("short" in ids) or (ids <= {"char", "signed", "unsigned"} and "char" in ids):
                        names.add(n.name)
            self.generic_visit(n)

    V().visit(func)
    return names


ALL_DETECTORS = [
    detect_unbounded_copy,
    detect_network_overflow,
    detect_format_string,
    detect_command_injection,
    detect_path_traversal,
    detect_toctou,
    detect_integer_overflow,
    detect_off_by_one,
    detect_untrusted_env,
    detect_dangling_stack_pointer,
]
