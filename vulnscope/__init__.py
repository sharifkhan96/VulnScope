"""VulnScope - a teaching-grade static + symbolic analyzer for C memory-safety
and injection vulnerabilities, organised around a CWE bug taxonomy.
"""

__version__ = "0.1.0"

from .engine import scan, scan_file, ScanResult, FileResult  # noqa: F401
from .findings import Finding, Severity, CATALOGUE  # noqa: F401
