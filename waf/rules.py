"""
WAF 룰 엔진
─────────────────────────────────
패턴 기반 탐지: SQL Injection, XSS, Path Traversal, Command Injection
"""

import re
from dataclasses import dataclass, field
from typing import List, Optional
from .normalizer import normalize

@dataclass
class WAFRule:
    name: str
    pattern: str
    category: str
    severity: str  # low / medium / high / critical

RULES: List[WAFRule] = [
    # ── SQL Injection ──────────────────────────────────────────────────────
    WAFRule("SQLi-OR-Always-True",   r"(?i)('|\")?\s*(or|and)\s+('|\")?\d+('|\")?\s*=\s*('|\")?\d+", "sqli", "critical"),
    WAFRule("SQLi-Union-Select",     r"(?i)union\s+(all\s+)?select", "sqli", "critical"),
    WAFRule("SQLi-Comment",          r"(?i)(--|#|\/\*|\*\/)", "sqli", "high"),
    WAFRule("SQLi-Tautology",        r"(?i)'\s*or\s*'", "sqli", "high"),
    WAFRule("SQLi-Drop-Table",       r"(?i)(drop|truncate|alter)\s+table", "sqli", "critical"),
    WAFRule("SQLi-Sleep",            r"(?i)(sleep|benchmark|waitfor\s+delay)\s*\(", "sqli", "high"),
    WAFRule("SQLi-Stacked",          r"(?i);\s*(select|insert|update|delete|drop)", "sqli", "high"),
    WAFRule("SQLi-Blind-Boolean",    r"(?i)(and|or)\s+\d+=\d+", "sqli", "medium"),
    WAFRule("SQLi-Quote-Single",     r"'", "sqli", "low"),

    # ── XSS ───────────────────────────────────────────────────────────────
    WAFRule("XSS-Script-Tag",        r"(?i)<\s*script[^>]*>", "xss", "critical"),
    WAFRule("XSS-Event-Handler",     r"(?i)\bon\w+\s*=", "xss", "high"),
    WAFRule("XSS-Javascript-URI",    r"(?i)javascript\s*:", "xss", "high"),
    WAFRule("XSS-Data-URI",          r"(?i)data\s*:[^,]*base64", "xss", "high"),
    WAFRule("XSS-Img-Onerror",       r"(?i)<\s*img[^>]+onerror", "xss", "high"),
    WAFRule("XSS-SVG-Onload",        r"(?i)<\s*svg[^>]*onload", "xss", "high"),
    WAFRule("XSS-Alert",             r"(?i)alert\s*\(", "xss", "medium"),
    WAFRule("XSS-Document-Cookie",   r"(?i)document\s*\.\s*cookie", "xss", "high"),
    WAFRule("XSS-Iframe",            r"(?i)<\s*iframe", "xss", "medium"),

    # ── Path Traversal ────────────────────────────────────────────────────
    WAFRule("Path-Traversal-Dot",    r"\.\./|\.\.\\", "path_traversal", "high"),
    WAFRule("Path-Traversal-Encode", r"%2e%2e[%2f%5c]", "path_traversal", "high"),
    WAFRule("Path-Traversal-etc",    r"(?i)/etc/(passwd|shadow|hosts)", "path_traversal", "critical"),

    # ── Command Injection ─────────────────────────────────────────────────
    WAFRule("CMDi-Shell-Pipe",       r"[|;&`$]", "cmdi", "high"),
    WAFRule("CMDi-Shell-Command",    r"(?i)\b(cat|ls|whoami|id|uname|wget|curl|nc|bash|sh)\b", "cmdi", "medium"),
    WAFRule("CMDi-Subshell",         r"\$\(|`[^`]+`", "cmdi", "high"),
]

class WAFEngine:
    def __init__(self, rules: Optional[List[WAFRule]] = None):
        self.rules = rules or RULES
        self._compiled = [(r, re.compile(r.pattern)) for r in self.rules]

    def check(self, payload: str) -> dict:
        normalized = normalize(payload)
        """
        Returns:
            {
                "blocked": bool,
                "reason": str,
                "rule": str,
                "category": str,
                "severity": str,
                "matches": list[str]
            }
        """
        if not normalized:
            return {"blocked": False, "reason": "", "rule": "NONE", "category": "", "severity": "", "matches": []}

        matched_rules = []
        for rule, pattern in self._compiled:
            m = pattern.search(normalized)
            if m:
                matched_rules.append((rule, m.group(0)))

        if not matched_rules:
            return {"blocked": False, "reason": "", "rule": "NONE", "category": "", "severity": "", "matches": []}

        # severity 우선순위
        sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        matched_rules.sort(key=lambda x: sev_order.get(x[0].severity, 0), reverse=True)
        top_rule, top_match = matched_rules[0]

        return {
            "blocked": True,
            "reason": f"[{top_rule.category.upper()}] {top_rule.name} 패턴 탐지",
            "rule": top_rule.name,
            "category": top_rule.category,
            "severity": top_rule.severity,
            "matches": [m for _, m in matched_rules],
        }

    def add_rule(self, rule: WAFRule):
        self.rules.append(rule)
        self._compiled.append((rule, re.compile(rule.pattern)))
