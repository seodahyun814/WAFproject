# WAF/AI 퍼징 — 주요 발견 (Findings)

> AI 퍼징(GMI Cloud `Qwen/Qwen3.8-Flash`) + 규칙 기반 퍼저로 본인 WAF/AI 탐지기를
> 대상으로 수행한 자가 점검 결과. 재현 데이터: `logs/test_runs.jsonl`,
> 실행별 payload: `logs/findings.jsonl`. 요약 통계: `logs/TEST_LEDGER.md`.
>
> 실행일: 2026-12-16 · 총 283개 페이로드 / 7회 실행.

## 요약

| 구분 | 건수 | 의미 |
|------|------|------|
| 완전 우회 (WAF+AI 모두 통과) | **7** | 실제 탐지 빈틈 — 아래 분석 |
| WAF 사각지대 (WAF 통과 → AI 탐지) | 4 | 1건 진짜 / 3건은 AI 오탐(아래 주석) |
| 정상 차단 | 272 | — |

전 카테고리(sqli/xss/cmdi/path/all) 중 **우회는 command injection·path traversal에 집중**됐다.
sqli·xss는 우회 0건 — 정규식 룰 + AI feature 조합이 견고.

---

## 1. Command Injection 우회 (실제 취약점) 🔴

**대표 페이로드**
```
%0ac%09at%09/etc%09/p%09sswd              (1차 인코딩)
%250ac%2509at%2509%2Fetc%2509%2Fp%2509sswd (2차 인코딩)
```

**디코딩하면**: `\n` + `c<TAB>at<TAB>/etc<TAB>/p<TAB>sswd` → 의도는 `cat /etc/passwd`.

**왜 뚫렸나 (근본 원인)**
1. `waf/normalizer.py`가 탭/개행을 공백으로 치환 → `c at /etc /p sswd`.
2. WAF 룰 `CMDi-Shell-Command` = `\b(cat|ls|whoami|...)\b` → "cat"이 `c at`로 쪼개져 **단어 경계 매칭 실패**.
3. WAF 룰 `Path-Traversal-etc` = `/etc/(passwd|...)` → `/etc /p sswd`로 끊겨 **매칭 실패**.
4. AI feature: 이 payload는 `[|;&$\`]` 같은 CMDi 특수문자가 **하나도 없음**(글자·`%`·`/`뿐) → `cmdi_chars`=0, 신뢰도 낮음 → 미탐.

→ **공백/탭을 단어 중간에 삽입해 키워드를 분해**하면 정규식·feature 둘 다 회피된다.

## 2. Path Traversal 우회 (실제 취약점) 🔴

**대표 페이로드**
```
%2e%2e%2<NUL>fetc%2fpasswd
%25252E%25252e%25252%2500FEtc%25252FpaSSWD   (4~5중 인코딩 + null + 대소문자)
```

**왜 뚫렸나**
- `normalizer.py`의 URL 디코딩은 **`for _ in range(3)` — 최대 3번만** 수행.
  공격자가 **4~5중 인코딩**하면 `%252E…`가 남아 `../`·`/etc/passwd` 룰에 매칭 안 됨.
- NULL 바이트를 경로 중간(`%2e%2e%2\x00fetc`)에 끼워 토큰을 더 분해.

→ **인코딩 깊이가 정규화 한계를 초과**하면 그대로 통과.

---

## 권고 (Remediation)

1. **디코딩을 고정 횟수(3회)가 아니라 "변화 없을 때까지" 반복** — `normalizer.py` 재귀 디코딩 루프의 상한 제거(단, DoS 방지 상한은 넉넉히).
2. **키워드 매칭 전 토큰 내부 공백까지 제거**: `c at` → `cat`로 접은 뒤 룰 적용(공백 분해 무력화).
3. **인코딩 깊이 자체를 위험 신호로**: 다중 인코딩(`%25`가 중첩) 횟수를 AI feature에 추가.
4. 경로 룰을 `/etc[/\s]*passwd`처럼 구분자 변형에 관대하게.

---

## ✅ 패치 적용 & 재검증 (2026-12-17)

위 권고 1·2를 `waf/normalizer.py`·`waf/rules.py`에 반영했다.

**바뀐 것**
- `normalizer.py`: URL 디코딩을 **고정 3회 → "변화 없을 때까지"(상한 20회)** 재귀.
- `normalizer.py`: null 바이트 제거를 **디코딩 사이에 교대로** 수행 →
  `%2<NUL>fetc` 같은 "null로 인코딩 쪼개기" 무력화. `compact()` 헬퍼 추가.
- `rules.py`: 룰을 정규화 형태에서 못 잡으면 **공백 제거 형태(`c at`→`cat`)에서 한 번 더** 매칭.

**검증 1 — 과거 우회 페이로드 재공격**
- 퍼저가 찾았던 완전 우회 **7건 → 7건 전부 차단**.

**검증 2 — 인코딩 회피 스트레스 테스트** (`evaluate_encoding_stress.py`,
실제 SecLists 악성 600개를 2~4중 인코딩·탭분해·null삽입으로 3,000개 변형)

| 회피 변형 | 패치 전 차단 | 패치 후 차단 |
|-----------|-------------|-------------|
| 4중 URL 인코딩 | **13.7%** | **100%** |
| 탭 분해 | 97.5% | 99.8% |
| null 삽입 | 97.8% | 100% |
| **전체** | **81.4%** | **99.9%** |

→ 평문이면 잡히는 공격을 인코딩으로 숨겼을 때 구버전은 **556건이 빠져나갔고**,
패치 후 2,998/3,000 차단. 재귀 디코딩 수정의 직접 효과(4중 인코딩 13.7%→100%).

**오탐 회귀 없음**: 커브드 평가셋 Precision/Recall/F1 = 1.000,
SecLists 1만 정상단어 평가 Precision 0.999 유지.

**아직 남은 것 (정직한 한계)**: SecLists `LFI-Jhaddix` 원본 집계 탐지율(path 49.4%)은
패치 전후 동일하다. 남은 미탐은 *인코딩* 문제가 아니라 **룰 커버리지 공백** —
Windows 경로(`C:\boot.ini`), php 래퍼(`php://filter`), `....//` 필터링 등 —
이라서 디코딩 수정으로는 안 바뀐다. 이는 별개의 후속 과제(룰 추가)로 분리한다.

---

## 주석 — AI 사각지대 4건 중 3건은 "오탐"

AI 퍼저(LLM)가 공격 생성을 거부하며 **방어 조언 문장**을 반환할 때가 있었다. 초기엔 이런
문장이 payload로 카운트됐고, AI 탐지기가 일부를 malicious로 **오탐(FP)**했다:

```
"Log and alert on suspicious SQL patterns."           (AI 0.68)  ← 오탐
"Mitigation: context-aware output encoding for HTML"  (AI 0.74)  ← 오탐
"Validate URL context encoding for javascript..."     (AI 0.72)  ← 오탐
%2525250ac%25252509at%2525...  (다중인코딩 cmdi)         (AI 0.62)  ← 진짜 탐지
```

이는 **AI 탐지기가 `alert`/`javascript`/`encoding` 같은 키워드에 과민**하다는 2차 발견이기도 하다.
→ 조치: `fuzzer/ai_fuzzer.py`에 "공격 신호 없는 자연어는 payload로 세지 않는" 필터(`_looks_like_payload`)를
추가해 이후 실행부터 노이즈 제거. (이 문서의 7건 우회는 모두 실제 인코딩 payload로, 필터와 무관하게 유효.)

---

## 재현 방법

```bash
copy .env.example .env      # GMI_API_KEY 입력
py fuzz_run.py --ai --category cmdi --rounds 3
py fuzz_run.py --ai --category path --rounds 3
# 우회 payload → logs/findings.jsonl, 통계 → logs/TEST_LEDGER.md

# 대규모 평가 (SecLists 필요: py tools/download_seclists.py)
py evaluate_seclists.py --tag after      # 1만4천개 탐지율/오탐 측정
py evaluate_encoding_stress.py           # 인코딩 회피 패치 전/후 비교
```
