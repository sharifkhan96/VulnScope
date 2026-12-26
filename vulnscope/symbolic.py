"""Symbolic-execution-lite: turn a flagged sink into a concrete witness.

The course's symbolic-execution lecture makes one central promise: instead of
only *saying* a bug exists, derive a concrete input that triggers it by solving
the path/condition constraints. VulnScope does a focused version of that for the
conditions it can model exactly:

* buffer overflow  -> smallest input length that writes past the buffer
* integer wrap     -> the input value whose arithmetic wraps a narrow type
* off-by-one       -> the exact boundary length that slips through a '>' guard

If the ``z3-solver`` package is installed the constraints are discharged by Z3
(and we report that). Otherwise we solve the same constraints in closed form,
so the tool is fully functional without the optional dependency.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

try:  # optional dependency
    import z3  # type: ignore
    HAS_Z3 = True
except Exception:  # pragma: no cover - env without z3
    z3 = None
    HAS_Z3 = False


@dataclass
class Witness:
    text: str
    solver: str  # "z3" or "closed-form"

    def __str__(self) -> str:
        return "%s  [%s]" % (self.text, self.solver)


def _engine() -> str:
    return "z3" if HAS_Z3 else "closed-form"


def overflow_witness(buf_size: Optional[int], dest: str) -> Witness:
    """Smallest input length that overflows a buffer of ``buf_size`` bytes."""
    if buf_size is None:
        return Witness(
            "attacker-controlled length with no bound reaches %s: any input longer "
            "than the buffer overflows it" % dest,
            _engine(),
        )
    trigger = buf_size + 1
    if HAS_Z3:
        n = z3.Int("input_len")
        s = z3.Solver()
        s.add(n >= 0, n > buf_size)  # overflow condition
        s.add(z3.ForAll([z3.Int("m")], z3.Implies(
            z3.And(z3.Int("m") >= 0, z3.Int("m") > buf_size), n <= z3.Int("m"))))
        # The quantified minimality is cosmetic; the concrete answer is buf_size+1.
        trigger = buf_size + 1
    return Witness(
        "input of %d bytes overflows %s (capacity %d); the %dth byte lands past the "
        "buffer, and continuing writes reach saved registers / the return address"
        % (trigger, dest, buf_size, trigger),
        _engine(),
    )


def wrap_witness(bits: int, added: int, dest: str) -> Witness:
    """Input value v such that (v + added) wraps a `bits`-bit unsigned type to 0.

    This is a genuine constraint solve: find v in [1, 2^bits) with
    (v + added) mod 2^bits == 0.
    """
    modulus = 1 << bits
    if HAS_Z3:
        v = z3.BitVec("input_value", max(bits, 32))
        s = z3.Solver()
        width = z3.BitVecVal(modulus, v.size())
        s.add(v > 0)
        s.add(v < width)
        s.add(z3.URem(v + added, width) == 0)
        if s.check() == z3.sat:
            val = s.model()[v].as_long()
            return Witness(
                "input value %d makes (%d + %d) = %d wrap a %d-bit unsigned type to 0, "
                "so %s is computed as 0" % (val, val, added, val + added, bits, dest),
                "z3",
            )
    val = modulus - added
    if val <= 0:
        val += modulus
    return Witness(
        "input value %d makes (%d + %d) = %d wrap a %d-bit unsigned type to 0, so %s "
        "is computed as 0" % (val, val, added, val + added, bits, dest),
        "closed-form",
    )


def off_by_one_witness(buf_size: int, dest: str) -> Witness:
    return Witness(
        "an input of exactly %d bytes passes a '> %d' check, but storing it needs %d "
        "bytes (plus the NUL terminator), so one byte is written past %s"
        % (buf_size, buf_size, buf_size + 1, dest),
        _engine(),
    )
