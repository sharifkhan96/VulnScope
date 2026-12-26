"""Finding model, severity levels, and the CWE knowledge base.

Every detector emits ``Finding`` objects. The CWE catalogue below ties each
VulnScope rule to a public CWE id, a plain-English explanation, and the concrete
mitigation, so the HTML report can teach as well as flag.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import IntEnum
from typing import Optional


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.capitalize()


@dataclass(frozen=True)
class CWE:
    rule: str          # VulnScope internal rule id, e.g. "unbounded-copy"
    cwe_id: str        # e.g. "CWE-120"
    title: str
    base_severity: Severity
    what: str          # what the bug is
    why: str           # why it is dangerous
    fix: str           # how to remediate


# --- CWE catalogue -------------------------------------------------------
# One entry per rule the detectors can raise. Keyed by rule id.

CATALOGUE: dict[str, CWE] = {
    "unbounded-copy": CWE(
        rule="unbounded-copy",
        cwe_id="CWE-120",
        title="Unbounded copy into a fixed-size buffer",
        base_severity=Severity.HIGH,
        what="Attacker-influenced data is copied into a fixed-size buffer with "
             "a function that performs no length check (gets/strcpy/strcat/sprintf/scanf \"%s\").",
        why="Writing past the end of the buffer corrupts adjacent memory: other "
            "locals, saved registers, the return address, or adjacent globals. "
            "This is the canonical path to control-flow hijacking and shellcode.",
        fix="Use bounded variants (fgets, strncpy/strlcpy, snprintf) and always "
            "pass the true destination size; never use gets.",
    ),
    "format-string": CWE(
        rule="format-string",
        cwe_id="CWE-134",
        title="Externally-controlled format string",
        base_severity=Severity.HIGH,
        what="A non-literal, attacker-influenced value is passed as the format "
             "argument of a printf-family function.",
        why="An attacker who controls the format string can leak stack memory "
            "with %x/%s and gain an arbitrary write primitive with %n, enabling "
            "GOT/return-address overwrite and code execution.",
        fix="Never pass user data as the format string. Use a fixed literal: "
            "printf(\"%s\", user) instead of printf(user).",
    ),
    "command-injection": CWE(
        rule="command-injection",
        cwe_id="CWE-78",
        title="OS command injection via the shell",
        base_severity=Severity.HIGH,
        what="Attacker-influenced data is concatenated into a command string that "
             "is handed to a shell (system/popen or execl(\"/bin/sh\",\"-c\",...)).",
        why="The shell re-parses metacharacters, so an attacker can run arbitrary "
            "commands. Character blocklists are routinely bypassed (e.g. $(...), "
            "newlines), so they are not a fix.",
        fix="Avoid the shell: use execv/execvp with an argument vector, never a "
            "shell string. If a shell is unavoidable, use a strict allowlist.",
    ),
    "path-traversal": CWE(
        rule="path-traversal",
        cwe_id="CWE-22",
        title="Path traversal in a filesystem path",
        base_severity=Severity.HIGH,
        what="A path passed to open/fopen/execv is built from attacker input "
             "without canonicalisation, so '../' sequences escape the intended directory.",
        why="An attacker can read, write or execute files outside the intended "
            "base directory, up to the whole filesystem.",
        fix="Canonicalise with realpath() and verify the result is still inside "
            "the allowed base directory; reject '..' components.",
    ),
    "toctou": CWE(
        rule="toctou",
        cwe_id="CWE-367",
        title="TOCTOU race (time-of-check to time-of-use)",
        base_severity=Severity.MEDIUM,
        what="A file is checked or created and then later used, with a window in "
             "between during which an attacker can swap the file (e.g. access() then "
             "open(), or O_CREAT without O_EXCL, or a sleep before execl).",
        why="Running in a privileged (setuid/setgid) program, the attacker replaces "
            "the file during the window so the privileged use operates on their content.",
        fix="Operate on file descriptors, not paths: open once with O_CREAT|O_EXCL "
            "and use fstat/openat; never re-resolve a path you already validated.",
    ),
    "integer-overflow": CWE(
        rule="integer-overflow",
        cwe_id="CWE-190",
        title="Integer overflow/wraparound feeding a size",
        base_severity=Severity.HIGH,
        what="An arithmetic result on a narrow or unsigned type (e.g. unsigned short "
             "len+1) wraps around and is then used as an allocation size or bound.",
        why="A wrapped size defeats a bounds check: alloca(0)/malloc(small) hands "
            "back a tiny or zero buffer while the code believes it is large, leading "
            "to out-of-bounds writes.",
        fix="Validate ranges before arithmetic, use wide types (size_t), and check "
            "for overflow (e.g. __builtin_add_overflow) before using a computed size.",
    ),
    "off-by-one": CWE(
        rule="off-by-one",
        cwe_id="CWE-193",
        title="Off-by-one length check",
        base_severity=Severity.MEDIUM,
        what="A length guard uses > instead of >=, so an input of exactly the buffer "
             "size passes — but the NUL terminator then writes one byte past the end.",
        why="A single-byte overflow of a NUL terminator across adjacent buffers "
            "removes string terminators and can cascade into a large overflow.",
        fix="Guard with >= against sizeof, and account for the terminating NUL "
            "(need size+1 bytes for a size-length string).",
    ),
    "untrusted-env": CWE(
        rule="untrusted-env",
        cwe_id="CWE-807",
        title="Security decision relies on an untrusted environment value",
        base_severity=Severity.MEDIUM,
        what="A value the caller controls (an environment variable such as HOME/PATH/"
             "IFS, or getenv result) drives a security-sensitive path or command.",
        why="In a setuid/setgid program the caller sets the environment, so they "
            "control which file is read or which binary runs (e.g. ~ expands via HOME).",
        fix="Do not trust the environment in privileged programs: sanitise/clear it, "
            "use absolute paths, and never let getenv results reach a shell.",
    ),
    "dangling-stack-pointer": CWE(
        rule="dangling-stack-pointer",
        cwe_id="CWE-562",
        title="Return of a stack address (use-after-return)",
        base_severity=Severity.HIGH,
        what="A function returns the address of one of its own local variables; the "
             "caller then dereferences that now-dead stack memory.",
        why="The dangling pointer aliases reused stack space, so later writes and the "
            "value read back are attacker-influenced — a route to overflow and hijack.",
        fix="Never return the address of a local. Return heap memory the caller frees, "
            "or have the caller pass in the destination buffer.",
    ),
    "network-recv-overflow": CWE(
        rule="network-recv-overflow",
        cwe_id="CWE-121",
        title="Unbounded network read into a stack buffer",
        base_severity=Severity.HIGH,
        what="Data from a socket (recv/read on a network fd) is read into a fixed "
             "stack buffer with a length that is not clamped to the buffer size.",
        why="A remote attacker overflows the stack buffer, overwriting the saved "
            "return address for remote code execution.",
        fix="Clamp the read length to sizeof(buffer) and treat all network input as "
            "hostile and unbounded.",
    ),
    "dangerous-function": CWE(
        rule="dangerous-function",
        cwe_id="CWE-676",
        title="Use of an inherently dangerous function",
        base_severity=Severity.LOW,
        what="A function with no safe usage pattern (gets) or a frequently-misused "
             "one is called.",
        why="These functions are a standing liability and a strong signal of a "
            "nearby memory-safety bug.",
        fix="Replace with a bounded, length-aware alternative.",
    ),
}


@dataclass
class TaintStep:
    """One hop in a source -> ... -> sink dataflow trace."""
    line: int
    code: str
    note: str


@dataclass
class Finding:
    rule: str
    file: str
    line: int
    column: int
    function: str                 # enclosing function name
    severity: Severity
    sink_code: str                # the offending source line (trimmed)
    message: str                  # one-line summary specific to this hit
    taint: list[TaintStep] = field(default_factory=list)
    witness: Optional[str] = None  # symbolic-execution witness, if any
    confidence: str = "medium"     # low | medium | high
    evidence: list[str] = field(default_factory=list)

    @property
    def cwe(self) -> CWE:
        return CATALOGUE[self.rule]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = int(self.severity)
        d["severity_label"] = self.severity.label
        c = self.cwe
        d["cwe"] = {
            "id": c.cwe_id,
            "title": c.title,
            "what": c.what,
            "why": c.why,
            "fix": c.fix,
        }
        return d
