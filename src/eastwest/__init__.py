"""eastwest - east-west segmentation over-permissiveness auditor.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("EW001", 'any-to-any allow', "critical", 'source and destination are both 0.0.0.0/0'),
    Rule("EW002", 'management port exposed', "high", 'an any-to-any rule opens a management port'),
    Rule("EW003", 'wide CIDR crossing zones', "medium", 'source or destination prefix is shorter than 16 bits'),
    Rule("EW004", 'no default deny', "high", 'policy never declares a default deny rule'),
)
RULE_BY_ID = {r.id: r for r in RULES}


MANAGEMENT_PORTS = {"22", "3389", "445", "5985", "5986"}


def _prefix(cidr: str) -> int:
    if "/" not in cidr:
        return 32
    try:
        value = int(cidr.split("/", 1)[1])
        return value if 0 <= value <= 32 else 32
    except (ValueError, TypeError):
        return 32


def _tokens(rule: str) -> list:
    return rule.replace("->", " ").replace(":", " ").split()


def audit_text(text: str, source: str = "policy.txt") -> Report:
    findings = []
    has_default_deny = False
    scanned = 0
    for idx, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        scanned += 1
        if "default deny" in line.lower() or "deny any" in line.lower():
            has_default_deny = True
        if not line.lower().startswith("allow"):
            continue
        parts = _tokens(line)
        src = parts[1] if len(parts) > 1 else ""
        dst = parts[2] if len(parts) > 2 else ""
        ports = parts[3:] if len(parts) > 3 else []
        wide_src = src == "0.0.0.0/0"
        wide_dst = dst == "0.0.0.0/0"
        if wide_src and wide_dst:
            findings.append(make(RULE_BY_ID, source, idx, "EW001",
                                 f"allow {src} -> {dst} :{','.join(ports)}"))
        if (wide_src or wide_dst) and (MANAGEMENT_PORTS.intersection(ports) or "any" in ports):
            findings.append(make(RULE_BY_ID, source, idx, "EW002",
                                 f"ports={','.join(ports)} src={src} dst={dst}"))
        if src and dst and (_prefix(src) < 16 or _prefix(dst) < 16):
            findings.append(make(RULE_BY_ID, source, idx, "EW003",
                                 f"src={src}/{_prefix(src)} dst={dst}/{_prefix(dst)}"))
    if scanned and not has_default_deny:
        findings.append(make(RULE_BY_ID, source, 1, "EW004", "no default deny rule found"))
    return build_report(findings, scanned=scanned)


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
