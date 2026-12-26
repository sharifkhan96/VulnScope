"""AST helpers and the intraprocedural taint engine.

This implements the flow-analysis idea from the course's static-analysis
lecture: we mark *sources* of attacker-influenced data (argv, getenv, network
reads, stdin), propagate taint across assignments and string/memory copies to
a fixpoint, and let detectors ask whether the argument reaching a dangerous
*sink* is tainted. The analysis is intraprocedural and flow-insensitive
(a sound, deliberately simple over-approximation).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from pycparser import c_ast


# --- function names that introduce / move taint -------------------------

# Calls whose *return value* is attacker-influenced.
SOURCE_RETURN = {"getenv", "secure_getenv", "getlogin"}

# Calls that write attacker-influenced data into a buffer argument (by index).
SOURCE_INTO_ARG = {
    "gets": [0],
    "fgets": [0],
    "read": [1],
    "recv": [1],
    "recvfrom": [1],
    "fread": [0],
    "scanf": "rest1",     # all args from index 1
    "fscanf": "rest2",    # all args from index 2
    "sscanf": "rest2",
}

# Network-facing read functions (for the remote-overflow detector).
NETWORK_READS = {"recv", "recvfrom", "read"}

# Calls that copy data from a source arg into a destination arg (dst, src).
COPY_FUNCS = {
    "strcpy": (0, [1]),
    "strncpy": (0, [1]),
    "strcat": (0, [1]),
    "strncat": (0, [1]),
    "stpcpy": (0, [1]),
    "memcpy": (0, [1]),
    "memmove": (0, [1]),
    "sprintf": (0, "rest2"),   # dst, fmt, then args from 2
    "snprintf": (0, "rest3"),  # dst, size, fmt, then args from 3
}

# Unbounded copy sinks (no length argument caps the write).
UNBOUNDED_COPY = {"strcpy", "strcat", "sprintf", "stpcpy", "gets"}


def call_name(node: c_ast.Node) -> Optional[str]:
    if isinstance(node, c_ast.FuncCall) and isinstance(node.name, c_ast.ID):
        return node.name.name
    return None


def call_args(node: c_ast.FuncCall) -> list[c_ast.Node]:
    if node.args is None:
        return []
    return list(node.args.exprs)


def is_string_literal(node: c_ast.Node) -> bool:
    return isinstance(node, c_ast.Constant) and node.type == "string"


def const_int(node: c_ast.Node) -> Optional[int]:
    if isinstance(node, c_ast.Constant) and node.type == "int":
        txt = node.value.strip().rstrip("uUlL")
        neg = txt.startswith("-")
        if neg:
            txt = txt[1:]
        try:
            low = txt.lower()
            if low.startswith("0x"):
                val = int(txt, 16)
            elif low.startswith("0b"):
                val = int(txt, 2)
            elif txt.startswith("0") and len(txt) > 1 and all(c in "01234567" for c in txt):
                val = int(txt, 8)            # C octal literal, e.g. 0100
            else:
                val = int(txt, 10)
        except ValueError:
            return None
        return -val if neg else val
    if isinstance(node, c_ast.UnaryOp) and node.op == "-":
        v = const_int(node.expr)
        return -v if v is not None else None
    return None


def base_name(node: c_ast.Node) -> Optional[str]:
    """Reduce an lvalue/expression to its underlying identifier name."""
    if isinstance(node, c_ast.ID):
        return node.name
    if isinstance(node, c_ast.ArrayRef):
        return base_name(node.name)
    if isinstance(node, c_ast.StructRef):
        return base_name(node.name)
    if isinstance(node, c_ast.UnaryOp) and node.op in ("*", "&"):
        return base_name(node.expr)
    if isinstance(node, c_ast.Cast):
        return base_name(node.expr)
    return None


class _RefCollector(c_ast.NodeVisitor):
    def __init__(self):
        self.names: set[str] = set()
        self.has_source = False

    def visit_ID(self, n):
        self.names.add(n.name)

    def visit_FuncCall(self, n):
        name = call_name(n)
        if name in SOURCE_RETURN:
            self.has_source = True
        if name == "getpwuid" or name == "getpwnam":
            # getpwuid(getuid())->pw_dir and friends are environment-derived.
            self.has_source = True
        # taint flows through calls: a(tainted) -> tainted
        self.generic_visit(n)


def expr_taint_deps(node: c_ast.Node) -> tuple[set[str], bool]:
    c = _RefCollector()
    if node is not None:
        c.visit(node)
    return c.names, c.has_source


@dataclass
class FunctionCtx:
    name: str
    node: c_ast.FuncDef
    params: set[str] = field(default_factory=set)
    buffers: dict[str, Optional[int]] = field(default_factory=dict)  # name -> size
    tainted: set[str] = field(default_factory=set)
    env_tainted: set[str] = field(default_factory=set)   # from getenv / HOME only
    arg_tainted: set[str] = field(default_factory=set)   # from argv only

    def is_tainted(self, node: c_ast.Node) -> bool:
        names, has_source = expr_taint_deps(node)
        return has_source or bool(names & self.tainted)

    def is_env_only(self, node: c_ast.Node) -> bool:
        """True if the value is environment-derived but not argv-derived."""
        name = base_name(node)
        if name is None:
            return False
        return name in self.env_tainted and name not in self.arg_tainted

    def buffer_size(self, node: c_ast.Node) -> Optional[int]:
        name = base_name(node)
        if name is None:
            return None
        return self.buffers.get(name)


class _BufferCollector(c_ast.NodeVisitor):
    """Collect fixed-size array declarations: name -> element count."""

    def __init__(self):
        self.buffers: dict[str, Optional[int]] = {}

    def visit_Decl(self, n):
        if n.name and isinstance(n.type, c_ast.ArrayDecl):
            self.buffers[n.name] = const_int(n.type.dim) if n.type.dim is not None else None
        self.generic_visit(n)


class _Effect:
    """A taint-propagation edge. kind marks a direct source: 'env' (getenv/
    HOME), 'input' (stdin/network read), or None (pure propagation)."""
    __slots__ = ("dst", "names", "kind")

    def __init__(self, dst, names, kind):
        self.dst = dst
        self.names = names
        self.kind = kind

    @property
    def is_source(self) -> bool:
        return self.kind is not None


class _EffectCollector(c_ast.NodeVisitor):
    def __init__(self):
        self.effects: list[_Effect] = []

    def _add(self, dst: Optional[str], src_node: c_ast.Node):
        if dst is None:
            return
        names, has_src = expr_taint_deps(src_node)
        self.effects.append(_Effect(dst, names, "env" if has_src else None))

    def visit_Decl(self, n):
        if n.name and n.init is not None:
            self._add(n.name, n.init)
        self.generic_visit(n)

    def visit_Assignment(self, n):
        self._add(base_name(n.lvalue), n.rvalue)
        self.generic_visit(n)

    def visit_FuncCall(self, n):
        name = call_name(n)
        args = call_args(n)

        # input-into-buffer sources (stdin / files / network)
        spec = SOURCE_INTO_ARG.get(name)
        if spec is not None:
            idxs = _resolve_indices(spec, args)
            for i in idxs:
                if 0 <= i < len(args):
                    self.effects.append(_Effect(base_name(args[i]), set(), "input"))

        # copy/propagation functions: dst <- src args
        cp = COPY_FUNCS.get(name)
        if cp is not None:
            dst_i, src_spec = cp
            if dst_i < len(args):
                dst = base_name(args[dst_i])
                union_names: set[str] = set()
                any_src = False
                for i in _resolve_indices(src_spec, args):
                    if 0 <= i < len(args):
                        nm, src = expr_taint_deps(args[i])
                        union_names |= nm
                        any_src = any_src or src
                self.effects.append(_Effect(dst, union_names, "env" if any_src else None))

        self.generic_visit(n)


def _fixpoint(effects: list[_Effect], seed: set[str], source_kinds: set) -> set[str]:
    tainted = set(seed)
    changed = True
    rounds = 0
    while changed and rounds < 2000:
        changed = False
        rounds += 1
        for e in effects:
            if e.dst in tainted:
                continue
            if (e.kind in source_kinds) or (e.names & tainted):
                tainted.add(e.dst)
                changed = True
    return tainted


def _resolve_indices(spec, args) -> list[int]:
    if isinstance(spec, list):
        return spec
    if spec == "rest1":
        return list(range(1, len(args)))
    if spec == "rest2":
        return list(range(2, len(args)))
    if spec == "rest3":
        return list(range(3, len(args)))
    return []


def build_function_ctx(func: c_ast.FuncDef) -> FunctionCtx:
    name = func.decl.name
    ctx = FunctionCtx(name=name, node=func)

    # parameters
    decl = func.decl.type
    if isinstance(decl, c_ast.FuncDecl) and decl.args is not None:
        for p in decl.args.params:
            if isinstance(p, c_ast.Decl) and p.name:
                ctx.params.add(p.name)

    bc = _BufferCollector()
    bc.visit(func)
    ctx.buffers = bc.buffers

    # seed taint
    seed: set[str] = set()
    if name == "main":
        for p in ("argv", "envp"):
            if p in ctx.params:
                seed.add(p)
    else:
        # In a helper, char*/char** parameters may carry caller-controlled data.
        decl = func.decl.type
        if isinstance(decl, c_ast.FuncDecl) and decl.args is not None:
            for p in decl.args.params:
                if isinstance(p, c_ast.Decl) and p.name and _is_char_pointer(p.type):
                    seed.add(p.name)
    ec = _EffectCollector()
    ec.visit(func)

    # full taint: everything attacker-influenced (argv/env/char-params + env + input)
    ctx.tainted = _fixpoint(ec.effects, seed, {"env", "input"})
    # env-only taint: getenv / HOME, plus the envp argument
    env_seed = {"envp"} if "envp" in ctx.params else set()
    ctx.env_tainted = _fixpoint(ec.effects, env_seed, {"env"})
    # argv-only taint
    arg_seed = {"argv"} if "argv" in ctx.params else set()
    ctx.arg_tainted = _fixpoint(ec.effects, arg_seed, set())
    return ctx


def _is_char_pointer(t) -> bool:
    # char* or char**
    if isinstance(t, c_ast.PtrDecl):
        inner = t.type
        if isinstance(inner, c_ast.TypeDecl) and isinstance(inner.type, c_ast.IdentifierType):
            return "char" in inner.type.names
        if isinstance(inner, c_ast.PtrDecl):
            return _is_char_pointer(inner)
    return False


def iter_functions(ast: c_ast.FileAST):
    for ext in ast.ext:
        if isinstance(ext, c_ast.FuncDef):
            yield ext
