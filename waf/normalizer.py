"""
Normalizer - 페이로드 전처리 (Canonical Form 생성)
탐지 전에 정규화해서 인코딩 우회 차단
"""
import re
import urllib.parse
import html


def normalize(payload: str) -> str:
    if not payload:
        return ""

    p = payload

    # 1. HTML 엔티티 디코딩  &lt; → 
    p = html.unescape(p)

    # 2. URL 이중 디코딩  %2527 → %27 → '
    for _ in range(3):
        decoded = urllib.parse.unquote(p)
        if decoded == p:
            break
        p = decoded

    # 3. 소문자 통일  SeLeCt → select
    p = p.lower()

    # 4. 공백 정규화 (탭/개행/+ → 공백)
    p = re.sub(r'[\t\n\r\+]+', ' ', p)

    # 5. 인라인 주석 제거  se/**/lect → select
    p = re.sub(r'/\*.*?\*/', ' ', p)

    # 6. null 바이트 제거
    p = p.replace('\x00', '')

    # 7. 연속 공백 정리
    p = re.sub(r' {2,}', ' ', p).strip()

    return p
