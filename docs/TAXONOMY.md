# VulnScope — Vulnerability Taxonomy

The bug classes VulnScope detects, each mapped to its CWE. This file is generated from the tool's own CWE catalogue (`vulnscope/findings.py`), so it stays in step with what the detectors actually report.

## CWE-22 — Path traversal in a filesystem path

- **Rule id:** `path-traversal`  ·  **Base severity:** High

**What it is.** A path passed to open/fopen/execv is built from attacker input without canonicalisation, so '../' sequences escape the intended directory.

**Why it matters.** An attacker can read, write or execute files outside the intended base directory, up to the whole filesystem.

**How to fix.** Canonicalise with realpath() and verify the result is still inside the allowed base directory; reject '..' components.

## CWE-78 — OS command injection via the shell

- **Rule id:** `command-injection`  ·  **Base severity:** High

**What it is.** Attacker-influenced data is concatenated into a command string that is handed to a shell (system/popen or execl("/bin/sh","-c",...)).

**Why it matters.** The shell re-parses metacharacters, so an attacker can run arbitrary commands. Character blocklists are routinely bypassed (e.g. $(...), newlines), so they are not a fix.

**How to fix.** Avoid the shell: use execv/execvp with an argument vector, never a shell string. If a shell is unavoidable, use a strict allowlist.

## CWE-120 — Unbounded copy into a fixed-size buffer

- **Rule id:** `unbounded-copy`  ·  **Base severity:** High

**What it is.** Attacker-influenced data is copied into a fixed-size buffer with a function that performs no length check (gets/strcpy/strcat/sprintf/scanf "%s").

**Why it matters.** Writing past the end of the buffer corrupts adjacent memory: other locals, saved registers, the return address, or adjacent globals. This is the canonical path to control-flow hijacking and shellcode.

**How to fix.** Use bounded variants (fgets, strncpy/strlcpy, snprintf) and always pass the true destination size; never use gets.

## CWE-121 — Unbounded network read into a stack buffer

- **Rule id:** `network-recv-overflow`  ·  **Base severity:** High

**What it is.** Data from a socket (recv/read on a network fd) is read into a fixed stack buffer with a length that is not clamped to the buffer size.

**Why it matters.** A remote attacker overflows the stack buffer, overwriting the saved return address for remote code execution.

**How to fix.** Clamp the read length to sizeof(buffer) and treat all network input as hostile and unbounded.

## CWE-134 — Externally-controlled format string

- **Rule id:** `format-string`  ·  **Base severity:** High

**What it is.** A non-literal, attacker-influenced value is passed as the format argument of a printf-family function.

**Why it matters.** An attacker who controls the format string can leak stack memory with %x/%s and gain an arbitrary write primitive with %n, enabling GOT/return-address overwrite and code execution.

**How to fix.** Never pass user data as the format string. Use a fixed literal: printf("%s", user) instead of printf(user).

## CWE-190 — Integer overflow/wraparound feeding a size

- **Rule id:** `integer-overflow`  ·  **Base severity:** High

**What it is.** An arithmetic result on a narrow or unsigned type (e.g. unsigned short len+1) wraps around and is then used as an allocation size or bound.

**Why it matters.** A wrapped size defeats a bounds check: alloca(0)/malloc(small) hands back a tiny or zero buffer while the code believes it is large, leading to out-of-bounds writes.

**How to fix.** Validate ranges before arithmetic, use wide types (size_t), and check for overflow (e.g. __builtin_add_overflow) before using a computed size.

## CWE-193 — Off-by-one length check

- **Rule id:** `off-by-one`  ·  **Base severity:** Medium

**What it is.** A length guard uses > instead of >=, so an input of exactly the buffer size passes — but the NUL terminator then writes one byte past the end.

**Why it matters.** A single-byte overflow of a NUL terminator across adjacent buffers removes string terminators and can cascade into a large overflow.

**How to fix.** Guard with >= against sizeof, and account for the terminating NUL (need size+1 bytes for a size-length string).

## CWE-367 — TOCTOU race (time-of-check to time-of-use)

- **Rule id:** `toctou`  ·  **Base severity:** Medium

**What it is.** A file is checked or created and then later used, with a window in between during which an attacker can swap the file (e.g. access() then open(), or O_CREAT without O_EXCL, or a sleep before execl).

**Why it matters.** Running in a privileged (setuid/setgid) program, the attacker replaces the file during the window so the privileged use operates on their content.

**How to fix.** Operate on file descriptors, not paths: open once with O_CREAT|O_EXCL and use fstat/openat; never re-resolve a path you already validated.

## CWE-562 — Return of a stack address (use-after-return)

- **Rule id:** `dangling-stack-pointer`  ·  **Base severity:** High

**What it is.** A function returns the address of one of its own local variables; the caller then dereferences that now-dead stack memory.

**Why it matters.** The dangling pointer aliases reused stack space, so later writes and the value read back are attacker-influenced — a route to overflow and hijack.

**How to fix.** Never return the address of a local. Return heap memory the caller frees, or have the caller pass in the destination buffer.

## CWE-676 — Use of an inherently dangerous function

- **Rule id:** `dangerous-function`  ·  **Base severity:** Low

**What it is.** A function with no safe usage pattern (gets) or a frequently-misused one is called.

**Why it matters.** These functions are a standing liability and a strong signal of a nearby memory-safety bug.

**How to fix.** Replace with a bounded, length-aware alternative.

## CWE-807 — Security decision relies on an untrusted environment value

- **Rule id:** `untrusted-env`  ·  **Base severity:** Medium

**What it is.** A value the caller controls (an environment variable such as HOME/PATH/IFS, or getenv result) drives a security-sensitive path or command.

**Why it matters.** In a setuid/setgid program the caller sets the environment, so they control which file is read or which binary runs (e.g. ~ expands via HOME).

**How to fix.** Do not trust the environment in privileged programs: sanitise/clear it, use absolute paths, and never let getenv results reach a shell.
