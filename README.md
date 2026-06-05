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
python run.py
# → http://localhost:5000
```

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

## 다음 단계 (BOB 프로젝트 확장)

- [ ] 학습 데이터 확장 (OWASP dataset, SecLists)
- [ ] 모델 저장/로드 (`joblib`)
- [ ] Bypass 페이로드 실험 (인코딩 우회, 대소문자 변환)
- [ ] 탐지 성능 측정 (Precision / Recall / F1)
- [ ] 정책 기반 화이트리스트 추가
