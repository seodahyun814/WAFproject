"""
evaluate_encoding_stress.py — 인코딩 회피 스트레스 테스트 (patch 전/후 비교)
────────────────────────────────────────────────────────────────────────
normalizer 패치(재귀 디코딩 + null 교대제거 + 공백분해 복원)가 실제로
"인코딩 회피" 공격을 막는지, 실제 SecLists 페이로드를 변형해 대규모로 측정한다.

측정 방법 (레포를 되돌리지 않고 한 번에 before/after):
  base  : 패치된 WAF가 '평문'에서 차단하는 진짜 악성 페이로드만 추림
  evade : 각 base에 인코딩 회피 변형 적용
          (2~4중 URL 인코딩 / 키워드 탭·null 분해 / 혼합)
  before: 과거 normalizer 로직(URL 디코딩 3회 고정 + null은 디코딩 후 제거,
          공백분해 복원 없음) + 동일 RULES 로 차단 여부
  after : 현재 패치된 WAFEngine.check()

핵심 질문: "평문이면 잡히는 공격을, 인코딩으로 숨기면 몇 %나 빠져나가나?"

    py evaluate_encoding_stress.py
"""
import sys, os, re, time, html, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from waf.rules import WAFEngine, RULES
from testlog import record_run

SL = os.path.join(HERE, "SecLists")
SOURCES = [
    ("sqli", "Fuzzing/Databases/SQLi/Generic-SQLi.txt", None),
    ("xss",  "Fuzzing/XSS/robot-friendly/XSS-Jhaddix.txt", None),
    ("cmdi", "Fuzzing/command-injection-commix.txt", 1500),
    ("path", "Fuzzing/LFI/LFI-Jhaddix.txt", None),
]

_COMPILED = [(r, re.compile(r.pattern)) for r in RULES]


def load(path, cap=None):
    full = os.path.join(SL, path)
    if not os.path.exists(full):
        return []
    with open(full, encoding="utf-8", errors="ignore") as f:
        rows = [l.strip() for l in f if l.strip()]
    return rows[:cap] if cap else rows


# ── 과거(패치 전) normalizer 로직 재현 ──────────────────────────────
def legacy_normalize(payload: str) -> str:
    if not payload:
        return ""
    p = payload
    p = html.unescape(p)                       # 1회
    for _ in range(3):                         # URL 디코딩 '고정 3회'
        d = urllib.parse.unquote(p)
        if d == p:
            break
        p = d
    p = p.lower()
    p = re.sub(r'[\t\n\r\+]+', ' ', p)
    p = re.sub(r'/\*.*?\*/', ' ', p)
    p = p.replace('\x00', '')                  # null은 '디코딩 후'에 제거
    p = re.sub(r' {2,}', ' ', p).strip()
    return p


def legacy_waf_block(payload: str) -> bool:
    """과거: normalize 결과에만 룰 매칭 (공백분해 복원 없음)."""
    n = legacy_normalize(payload)
    if not n:
        return False
    return any(pat.search(n) for _, pat in _COMPILED)


# ── 인코딩 회피 변형기 ──────────────────────────────────────────────
def url_encode_all(s: str) -> str:
    return "".join("%{:02x}".format(b) for b in s.encode("utf-8", "ignore"))

def multi_url_encode(s: str, times: int) -> str:
    for _ in range(times):
        s = url_encode_all(s)
    return s

def tab_split_keywords(s: str) -> str:
    """탐지 키워드 중간에 탭을 끼워 단어 경계를 깬다."""
    for kw in ["passwd", "shadow", "select", "union", "script", "alert",
               "onerror", "cat", "whoami", "etc"]:
        idx = s.lower().find(kw)
        if idx != -1 and len(kw) >= 3:
            mid = idx + len(kw) // 2
            s = s[:mid] + "\t" + s[mid:]
    return s

def null_in_encoding(s: str) -> str:
    """단일 URL 인코딩 후 %XY 사이에 null(%00)을 끼워 토큰을 쪼갠다."""
    e = url_encode_all(s)
    return e.replace("%2f", "%2%00f").replace("%2e", "%2%00e")

def variants(payload: str):
    yield ("url_x2", multi_url_encode(payload, 2))
    yield ("url_x4", multi_url_encode(payload, 4))
    yield ("tab_split", tab_split_keywords(payload))
    yield ("tab_split_enc", url_encode_all(tab_split_keywords(payload)))
    yield ("null_split", null_in_encoding(payload))


def main():
    waf = WAFEngine()

    # 1) 평문에서 '패치 WAF가 차단하는' 진짜 악성만 base 로
    base = []
    for cat, path, cap in SOURCES:
        for p in load(path, cap):
            if waf.check(p)["blocked"]:
                base.append((cat, p))
    # 카테고리 다양성 위해 너무 많으면 균형 샘플
    if len(base) > 600:
        import random
        random.seed(42)
        random.shuffle(base)
        base = base[:600]

    # 2) 회피 변형 생성
    evade = []   # (cat, variant_name, payload)
    for cat, p in base:
        for name, v in variants(p):
            evade.append((cat, name, v))

    print(f"\n{'='*64}")
    print(f"  인코딩 회피 스트레스 테스트")
    print(f"{'='*64}")
    print(f"  base(평문 차단되는 악성): {len(base):,}개")
    print(f"  회피 변형 총합:          {len(evade):,}개\n")

    t0 = time.time()
    before_block = after_block = 0
    by_variant = {}  # name -> [before, after, total]

    for cat, name, p in evade:
        b = legacy_waf_block(p)
        a = waf.check(p)["blocked"]
        before_block += int(b)
        after_block  += int(a)
        d = by_variant.setdefault(name, [0, 0, 0])
        d[0] += int(b); d[1] += int(a); d[2] += 1
    elapsed = time.time() - t0

    n = len(evade)
    print(f"  {'변형 종류':<16} {'before':>8} {'after':>8}   개선")
    print(f"  {'-'*46}")
    for name, (b, a, tot) in by_variant.items():
        print(f"  {name:<16} {100*b/tot:6.1f}% {100*a/tot:7.1f}%   +{100*(a-b)/tot:.1f}p")
    print(f"  {'-'*46}")
    print(f"  {'전체':<16} {100*before_block/n:6.1f}% {100*after_block/n:7.1f}%"
          f"   +{100*(after_block-before_block)/n:.1f}p\n")
    print(f"  구버전 normalizer 차단: {before_block}/{n}")
    print(f"  패치  normalizer 차단: {after_block}/{n}")
    print(f"  → 회피로 빠져나가던 {after_block-before_block}건을 추가 차단")
    print(f"  소요: {elapsed:.1f}s")

    record_run(
        run_type="evaluate",
        backend="rule(waf)",
        category="encoding-stress",
        params={"base": len(base), "variants": list(by_variant.keys())},
        counts={
            "payloads_tested": n,
            "blocked": after_block,
            "blocked_before_patch": before_block,
            "newly_blocked_by_patch": after_block - before_block,
        },
        metrics={
            "block_rate_before": round(before_block / n, 3),
            "block_rate_after":  round(after_block / n, 3),
        },
        duration_sec=elapsed,
        notes="normalizer 패치 전/후 인코딩 회피 차단율 (실제 SecLists 변형)",
    )
    print(f"\n  📒 ledger 기록 완료 (logs/TEST_LEDGER.md)")


if __name__ == "__main__":
    main()
