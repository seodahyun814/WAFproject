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

    # 1~2. HTML 엔티티 디코딩 + null/제어문자 제거 + URL 디코딩을
    #      "변화 없을 때까지" 교대 반복한다.
    #   - 고정 3회였던 과거 버전은 4중 이상 인코딩 우회를 통과시켰다.
    #   - null 바이트를 %인코딩 중간에 끼워 토큰을 쪼개는 우회
    #     (%2<NUL>fetc → %2f → /)를 막으려면, null 제거를 디코딩 "사이"에
    #     넣어 매 라운드 다시 디코딩되게 해야 한다.
    #   - DoS 방지용 상한 20회는 정상 입력엔 영향 없다.
    for _ in range(20):
        before = p
        p = html.unescape(p)
        p = p.replace('\x00', '')          # null이 인코딩을 쪼개는 것 방지
        p = urllib.parse.unquote(p)
        if p == before:
            break

    # 3. 소문자 통일  SeLeCt → select
    p = p.lower()

    # 4. 공백 정규화 (탭/개행/+ → 공백)
    p = re.sub(r'[\t\n\r\+]+', ' ', p)

    # 5. 인라인 주석 제거  se/**/lect → select
    p = re.sub(r'/\*.*?\*/', ' ', p)

    # 6. 남은 null 바이트 제거 (안전망)
    p = p.replace('\x00', '')

    # 7. 연속 공백 정리
    p = re.sub(r' {2,}', ' ', p).strip()

    return p


def compact(payload: str) -> str:
    """normalize() 결과에서 공백을 전부 제거한 형태.
    공백/탭을 단어 중간에 끼워 키워드를 쪼개는 우회(`c at` → `cat`,
    `/etc /p asswd` → `/etc/passwd`)를 복원해 룰 매칭을 가능하게 한다."""
    return re.sub(r'\s+', '', normalize(payload))
