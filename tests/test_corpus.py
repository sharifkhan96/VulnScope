"""Behavioural tests: the analyzer must flag the right class on each vulnerable
sample and stay silent on the fixed counterparts."""

import os
import pytest

from vulnscope.engine import scan, scan_file

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VULN = os.path.join(ROOT, "corpus", "vulnerable")
FIXED = os.path.join(ROOT, "corpus", "fixed")

# sample number -> the rule we must detect
EXPECTED = {
    1: "untrusted-env",
    2: "toctou",
    3: "path-traversal",
    4: "command-injection",
    5: "unbounded-copy",
    6: "integer-overflow",
    7: "off-by-one",
    8: "format-string",
    9: "dangling-stack-pointer",
    10: "network-recv-overflow",
}


def _num(path):
    return int(os.path.basename(path)[:2])


@pytest.mark.parametrize("num,rule", sorted(EXPECTED.items()))
def test_vulnerable_sample_detected(num, rule):
    files = [f for f in sorted(os.listdir(VULN)) if f.endswith(".c") and _num(f) == num]
    assert files, "missing sample %02d" % num
    fr = scan_file(os.path.join(VULN, files[0]))
    assert fr.error is None, "parse error: %s" % fr.error
    rules = {f.rule for f in fr.findings}
    assert rule in rules, "expected %s in %s" % (rule, rules)


def test_fixed_samples_are_clean():
    result = scan([FIXED])
    offenders = {os.path.basename(f.path): [x.rule for x in f.findings]
                 for f in result.files if f.findings}
    assert not offenders, "false positives on fixed corpus: %s" % offenders


def test_all_samples_parse():
    result = scan([VULN, FIXED])
    errors = {os.path.basename(f.path): f.error for f in result.files if f.error}
    assert not errors, "parse failures: %s" % errors


def test_findings_carry_witness_and_cwe():
    fr = scan_file(os.path.join(VULN, "06_integer_overflow.c"))
    f = next(x for x in fr.findings if x.rule == "integer-overflow")
    assert f.witness and "wrap" in f.witness
    assert f.cwe.cwe_id == "CWE-190"


def test_json_and_html_render():
    from vulnscope.report import render_html, build_data
    result = scan([VULN])
    data = build_data(result, "t")
    assert data["summary"]["total"] > 10
    html = render_html(result, "t")
    assert "<!DOCTYPE html>" in html
    assert "__DATA__" not in html  # placeholder replaced
