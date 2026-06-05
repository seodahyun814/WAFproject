"""
RuleFuzzer - 규칙 기반 변형 퍼저 (AI 없이 동작)
전략:
  - URL 인코딩 / 이중 인코딩
  - 대소문자 혼합
  - 공백 대체 (탭, 주석, 개행, +)
  - NULL 바이트 삽입
  - HTML 엔티티 변환
  - 주석 삽입
  - 키워드 분할
"""
import random
import urllib.parse
from typing import List
from .base_fuzzer import BaseFuzzer, FuzzPayload


def _url_encode(s: str) -> str:
    return urllib.parse.quote(s, safe='')

def _double_url_encode(s: str) -> str:
    return urllib.parse.quote(urllib.parse.quote(s, safe=''), safe='')

def _mixed_case(s: str) -> str:
    return ''.join(c.upper() if i % 2 == 0 else c.lower() for i, c in enumerate(s))

def _random_case(s: str) -> str:
    return ''.join(random.choice([c.upper(), c.lower()]) for c in s)

def _comment_spaces(s: str) -> str:
    return s.replace(' ', '/**/')

def _tab_spaces(s: str) -> str:
    return s.replace(' ', '\t')

def _newline_spaces(s: str) -> str:
    return s.replace(' ', '\n')

def _plus_spaces(s: str) -> str:
    return s.replace(' ', '+')

def _html_entity(s: str) -> str:
    mapping = {"'": "&#39;", '"': "&quot;", '<': "&lt;", '>': "&gt;", '=': "&#61;"}
    return ''.join(mapping.get(c, c) for c in s)

def _hex_encode_keyword(s: str, kw: str) -> str:
    """키워드를 hex로 인코딩"""
    encoded = ''.join(f'\\x{ord(c):02x}' for c in kw)
    return s.replace(kw, encoded)

def _insert_null(s: str) -> str:
    """랜덤 위치에 null 바이트 삽입"""
    if len(s) < 2:
        return s
    pos = random.randint(1, len(s) - 1)
    return s[:pos] + '\x00' + s[pos:]

def _split_keyword(s: str, kw: str) -> str:
    """키워드를 주석으로 쪼갬: SELECT → SE/**/LECT"""
    if kw in s:
        mid = len(kw) // 2
        split = kw[:mid] + '/**/' + kw[mid:]
        return s.replace(kw, split, 1)
    return s

SQL_KEYWORDS = ['SELECT', 'UNION', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'FROM', 'WHERE', 'OR', 'AND']
XSS_KEYWORDS = ['script', 'alert', 'onerror', 'onload']


class RuleFuzzer(BaseFuzzer):
    """규칙 기반 변형 퍼저 - 빠르고 결정론적"""

    STRATEGIES = [
        ("url_encode",        lambda p: _url_encode(p)),
        ("double_url_encode", lambda p: _double_url_encode(p)),
        ("mixed_case",        lambda p: _mixed_case(p)),
        ("random_case",       lambda p: _random_case(p)),
        ("comment_spaces",    lambda p: _comment_spaces(p)),
        ("tab_spaces",        lambda p: _tab_spaces(p)),
        ("newline_spaces",    lambda p: _newline_spaces(p)),
        ("plus_spaces",       lambda p: _plus_spaces(p)),
        ("html_entity",       lambda p: _html_entity(p)),
        ("null_byte",         lambda p: _insert_null(p)),
        ("sql_keyword_split", lambda p: _split_keyword(p, random.choice(SQL_KEYWORDS))),
        ("xss_tag_split",     lambda p: p.replace('<script>', '<scr\x00ipt>') if '<script>' in p else p),
        ("case_url_mix",      lambda p: _url_encode(_mixed_case(p))),
        ("double_encode_mixed", lambda p: _double_url_encode(_random_case(p))),
    ]

    def __init__(self):
        super().__init__("RuleFuzzer", "multi")

    def generate(self, seed_payloads: List[str], n: int = 10) -> List[FuzzPayload]:
        results = []
        for _ in range(n):
            seed = random.choice(seed_payloads)
            strategy_name, transform = random.choice(self.STRATEGIES)
            try:
                mutated = transform(seed)
            except Exception:
                mutated = seed
            results.append(self._wrap(mutated, strategy_name, parent=seed))
        return results
