# WAF Test Lab

Flask + sklearn 기반 WAF/AI 탐지 데모 프로젝트

```
[Client Browser]
     ↓ HTTP 요청
[Flask Server - app.py]
     ↓
[WAF Rule Engine - waf/rules.py]   ← 패턴 기반 탐지 (SQLi, XSS, CMDi, Path Traversal)
     ↓
[AI Detector - model/detector.py]  ← sklearn RandomForest, feature 기반 탐지
     ↓
[PASS / BLOCK + Log]
     ↑
[대시보드 - templates/index.html]  ← 실시간 로그 스트림 + 통계 차트
```

## 설치 및 실행

```bash
pip install -r requirements.txt
python run.py          # (Windows는 py run.py)
# → http://localhost:5000
```

## AI 퍼저 — GMI Cloud 연결

AI 퍼저는 **GMI Cloud(OpenAI 호환 API)** 를 사용한다.

```bash
# 1) https://console.gmicloud.ai 에서 API 키 발급
# 2) 환경변수 템플릿 복사 후 값 채우기
copy .env.example .env     # (bash: cp .env.example .env)
#    GMI_API_KEY / GMI_MODEL 입력 (모델 슬러그는 콘솔에서 확인)
# 3) 연결 테스트
py ai_fuzzer.py
# 4) AI 퍼징 실행
py fuzz_run.py --ai --category sqli --rounds 3
```

| 환경변수 | 기본값 | 설명 |
|----------|--------|------|
| `GMI_API_KEY` | (없음, 필수) | GMI Cloud 콘솔 발급 키 |
| `GMI_BASE_URL` | `https://api.gmi-serving.com/v1` | OpenAI 호환 엔드포인트 |
| `GMI_MODEL` | `deepseek-ai/DeepSeek-V3` | 사용할 모델 슬러그 |

키가 없으면 AI 퍼저는 자동 비활성화되고 규칙 기반 퍼저만 동작한다.

## 테스트 기록 (포트폴리오용)

모든 테스트 실행은 `testlog.py`가 자동으로 기록한다.

| 파일 | 내용 |
|------|------|
| `logs/test_runs.jsonl` | 실행 1회 = 1줄, 원본 기록 (append-only) |
| `logs/TEST_LEDGER.md` | 누적 통계 + 실행별 표 (매 실행 재생성) |
| `logs/findings.jsonl` | 실제 우회/사각지대 payload (append-only, 사라지지 않음) |
| `logs/FINDINGS.md` | 주요 취약점 분석 + 근본원인 + 권고 (사람이 읽는 리포트) |

`evaluate.py`, `fuzz_run.py` 를 돌리면 실행 종류·백엔드·테스트한 페이로드 수·
차단/우회/사각지대 건수·Precision/Recall/F1·소요시간·git commit이 남는다.
현재까지 요약만 보려면: `py testlog.py`

## 구조

```
waf_project/
├── app.py                  # Flask 라우터 (login, GET/POST /posts, logs)
├── run.py                  # 실행 스크립트 (의존성 체크 + 모델 warm-up)
├── requirements.txt
├── waf/
│   └── rules.py            # WAFEngine - 정규식 룰 30개+
├── model/
│   └── detector.py         # AIDetector - 13개 feature + RandomForest
├── templates/
│   └── index.html          # 대시보드 (Chart.js 차트, 실시간 로그)
└── logs/
    └── requests.jsonl      # 요청 로그 (자동 생성)
```

## API 엔드포인트

| Method | Path | 설명 |
|--------|------|------|
| POST | `/api/login` | 로그인 (username, password) |
| GET | `/api/posts?q=` | 게시글 조회 (검색 쿼리 포함) |
| POST | `/api/posts` | 게시글 작성 (title, content) |
| GET | `/api/logs` | 요청 로그 + 통계 조회 |
| DELETE | `/api/logs/clear` | 로그 초기화 |

## WAF 룰 카테고리

- **SQLi** - OR tautology, UNION SELECT, 주석, Time-based, Stacked queries
- **XSS** - script 태그, 이벤트 핸들러, javascript URI, document.cookie
- **CMDi** - 파이프, 백틱, 서브쉘, 쉘 명령어
- **Path Traversal** - `../`, URL 인코딩, `/etc/passwd`

## AI 탐지 Feature (13개)

| Feature | 설명 |
|---------|------|
| length | 페이로드 길이 |
| special_ratio | 특수문자 비율 |
| entropy | 문자 엔트로피 |
| sql_keywords | SQL 키워드 수 |
| xss_patterns | XSS 패턴 수 |
| cmdi_chars | CMD 인젝션 문자 수 |
| path_traversal | 경로 탐색 패턴 수 |
| comments | 주석 수 (`--`, `#`) |
| quotes | 따옴표 수 |
| boolean_condition | Boolean 조건 여부 |
| html_tag | HTML 태그 여부 |
| equals_count | `=` 개수 |
| url_encoding | `%` 인코딩 수 |

## 테스트 페이로드

### SQL Injection
```
' OR '1'='1
' OR 1=1--
UNION SELECT username,password FROM users--
1 AND SLEEP(5)--
```

### XSS
```
<script>alert(document.cookie)</script>
<img src=x onerror=alert(1)>
<svg onload=alert(1)>
javascript:alert(1)
```

### Command Injection
```
| cat /etc/passwd
; ls -la
$(whoami)
```

## 대규모 평가 & 우회 패치

실제 공격 사전(SecLists)과 정상 단어 1만 개로 대규모 평가하고,
AI 퍼저가 찾은 인코딩 우회를 `normalizer`에서 막았다. 상세: `logs/FINDINGS.md`.

```bash
py tools/download_seclists.py        # 평가 데이터 받기 (SecLists/ 는 gitignore)
py evaluate_seclists.py --tag after  # 악성4.5천+정상1만 = 14,499개 탐지율/오탐
py evaluate_encoding_stress.py       # 인코딩 회피 차단율 패치 전/후 비교
```

- 인코딩 회피 스트레스(실제 SecLists 변형 3,000개): 차단율 **81.4% → 99.9%**
  (4중 URL 인코딩 13.7% → 100%), 오탐 회귀 없음.
- 퍼저가 찾은 완전 우회 7건 → 패치 후 7건 전부 차단.

## 진행 상황 / 다음 단계

- [x] 학습 데이터 확장 (SecLists 연동 — `model/detector.py`)
- [x] 모델 저장/로드 (`joblib`)
- [x] Bypass 페이로드 실험 (AI 퍼저 + 인코딩 회피 스트레스셋)
- [x] 탐지 성능 측정 (Precision / Recall / F1 — `evaluate.py`, `evaluate_seclists.py`)
- [x] 인코딩 우회 근본원인 분석 & 패치 (`waf/normalizer.py`)
- [ ] 룰 커버리지 확장 (Windows 경로 / php 래퍼 / `....//` — LFI 미탐 보완)
- [ ] 정책 기반 화이트리스트 추가
