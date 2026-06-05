"""
AI 탐지 모듈
─────────────────────────────────
sklearn + joblib 저장/로드
- 최초 실행: 학습 후 model/saved/waf_model.joblib 저장
- 이후 실행: 저장된 모델 바로 로드 (재학습 없음)
- force_retrain=True 또는 .retrain() 으로 강제 재학습
"""
import sys
import re, math, os
import urllib.parse
import numpy as np
import joblib
import datetime
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from waf.normalizer import normalize

current_time = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

MODEL_DIR  = os.path.join(os.path.dirname(__file__), "saved")
MODEL_PATH = os.path.join(MODEL_DIR, "waf_model.joblib")

LOG_FILE_PATH = os.path.join(os.path.dirname(__file__), f"detector_logs_{current_time}.csv")

print(f"[+] 이번 실행의 로그는 {LOG_FILE_PATH}에 쌓이고, 모델은 {MODEL_PATH}로 저장됩니다.")

def load_seclist(path):
    # 파일이 실제로 존재할 때만 로드하도록 예외 처리 추가
    if not os.path.exists(path):
        print(f"[Warning] SecLists 파일을 찾을 수 없습니다: {path}")
        return []
    with open(path, encoding="utf-8", errors="ignore") as f:
        return [line.strip() for line in f if line.strip()]

def find_existing_path(candidates):
    return next((p for p in candidates if os.path.exists(p)), None)

# ── 학습 데이터 ────────────────────────────────
EXISTING_MALICIOUS = [
    "' OR '1'='1", "' OR 1=1--", "admin'--", "\" OR \"\"=\"",
    "1; DROP TABLE users--", "UNION SELECT username, password FROM users",
    "1 UNION ALL SELECT NULL,NULL,NULL--", "<script>alert('XSS')</script>",
    "<img src=x onerror=alert(1)>", "javascript:alert(document.cookie)",
    "<svg onload=alert(1)>", "'; EXEC xp_cmdshell('whoami')--",
    "../../etc/passwd", "%2e%2e%2fetc%2fpasswd", "| cat /etc/shadow",
    "; ls -la", "$(whoami)", "`id`", "1 AND SLEEP(5)",
    "1 WAITFOR DELAY '0:0:5'",
    "' AND 1=CONVERT(int,(SELECT TOP 1 name FROM sysobjects))--",
    "<iframe src=javascript:alert(1)>", "onmouseover=alert(1)",
    "data:text/html,<script>alert(1)</script>", "document.cookie",
    "SeLeCt UsErNaMe FrOm UsErS", "unION sELect NULL,NULL--",
    "admin' OR '1'='1' --", "WAITFOR DELAY '0:0:5'",
    "%24%28whoami%29","%24%28WhOaMi%29","%24%28wHOami%29","%24%28WHoami%29",
    "%24%28wHoAMi%29","%60id%60","%60iD%60","%2560id%2560","%2560iD%2560",
    "%2560ID%2560","%252560iD%252560","%252560Id%252560","%252560ID%252560"
    "%25252560ID%25252560", "net user",
]
BENIGN = [
    "hello world", "admin", "password123", "search for cats",
    "My name is John", "2025-05-01", "user@example.com",
    "Flask is a web framework", "how does WAF work?", "test123",
    "normal query string", "SELECT is a word I know", "script writing tips",
    "alert me when done", "union of states", "or maybe not",
    "first OR second option", "image.png", "http://example.com",
    "the drop in temperature", "1 + 1 = 2", "python developer",
    "security research", "blue team engineer", "cybersecurity student",
]

sqli_path = find_existing_path([
    "SecLists/Fuzzing/Databases/SQLi/Generic-SQLi.txt",
    "SecLists/Fuzzing/SQLi/Generic-SQLi.txt"
])

xss_path = find_existing_path([
    "SecLists/Fuzzing/XSS/robot-friendly/XSS-Jhaddix.txt",
    "SecLists/Fuzzing/XSS/human-friendly/XSS-Jhaddix.txt",
    "SecLists/Fuzzing/XSS/XSS-Jhaddix.txt"
])

if not sqli_path:
    print("[Warning] SQLi payload file not found")

if not xss_path:
    print("[Warning] XSS payload file not found")

seclist_data = (
    (load_seclist(sqli_path) if sqli_path else []) +
    (load_seclist(xss_path) if xss_path else [])
)[:500]

MALICIOUS = EXISTING_MALICIOUS + seclist_data

print(f"[+] 최종 학습용 악성 데이터 개수: {len(MALICIOUS)}개")

# ── Feature 추출기 ──────────────────────────────
class FeatureExtractor:
    WIN_CMD_PAT = re.compile(r"\bnet\s+user\b")
    SQL_KW   = re.compile(r"(?i)\b(select|union|insert|update|delete|drop|alter|exec|execute|sleep|benchmark|waitfor)\b")
    XSS_PAT  = re.compile(r"(?i)(<script|onerror|onload|onmouseover|javascript:|data:text/html|alert\s*\(|document\.cookie)")
    CMDI_PAT = re.compile(r"[|;&`$]|\$\(|`[^`]+`")
    PATH_PAT = re.compile(r"\.\./|%2e%2e")
    COMMENT  = re.compile(r"(--|#|/\*|\*/)")
    QUOTE    = re.compile(r"['\"]")

    def _recursive_decode(self, payload: str) -> str:
        """입력값을 완전히 디코딩하고 소문자로 통일하는 정규화 함수"""
        prev_payload = ""
        # 재귀적 URL 디코딩 (더 이상 디코딩되지 않을 때까지)
        while payload != prev_payload:
            prev_payload = payload
            payload = urllib.parse.unquote(payload)
        return payload

    def extract(self, payload: str) -> list:
        p_raw = payload or ""
        n = max(len(p_raw), 1)
        p_decoded = self._recursive_decode(p_raw)
        p = p_decoded.lower()
        specials = len(re.findall(r"[^a-zA-Z0-9\s]", p))
        has_cmd_chars = int(bool(re.search(r"[`$]", p)))
        has_cmd_pattern = int(bool(re.search(r"\$\(.+\)|`.+`", p)))
        has_win_cmd = int(bool(self.WIN_CMD_PAT.search(p)))
        has_cmd_keyword = int(bool(re.search(r"\b(id|whoami|ls|cat)\b",p)))
        final_cmd_keyword = int(has_win_cmd or has_cmd_keyword)
        return [
            len(p_raw), specials/n, self._entropy(p_raw),
            len(self.SQL_KW.findall(p)), len(self.XSS_PAT.findall(p)),
            len(self.CMDI_PAT.findall(p)), len(self.PATH_PAT.findall(p)),
            len(self.COMMENT.findall(p)), len(self.QUOTE.findall(p)),
            int(bool(re.search(r"or\s+\d+=\d+", p))),
            int(bool(re.search(r"<[a-z]+", p))),
            p_raw.count("="), p_raw.count("%"),
            has_cmd_chars, has_cmd_pattern, has_cmd_keyword,final_cmd_keyword,
        ]

    @staticmethod
    def _entropy(s):
        if not s: return 0.0
        freq = {}
        for c in s: freq[c] = freq.get(c,0)+1
        n = len(s)
        return -sum((v/n)*math.log2(v/n) for v in freq.values())

    @property
    def feature_names(self):
        return ["length","special_ratio","entropy","sql_keywords","xss_patterns",
                "cmdi_chars","path_traversal","comments","quotes",
                "boolean_condition","html_tag","equals_count","url_encoding"]

# ── AI 탐지 클래스 ──────────────────────────────
class AIDetector:
    def __init__(self, model_type="rf", force_retrain=False):
        self.fe = FeatureExtractor()
        self.model_type = model_type
        self.model = self._load_or_train(force_retrain)

    def _load_or_train(self, force_retrain=False):
        os.makedirs(MODEL_DIR, exist_ok=True)
        if not force_retrain and os.path.exists(MODEL_PATH):
            # ✅ 저장된 모델 로드 (재학습 없음)
            print(f"[AI] 모델 로드: {MODEL_PATH}")
            return joblib.load(MODEL_PATH)
        # 🔄 학습 후 저장
        print("[AI] 모델 학습 중...")
        model = self._train()
        joblib.dump(model, MODEL_PATH)
        print(f"[AI] 모델 저장 완료 → {MODEL_PATH}")
        return model

    def _train(self):
        X = [self.fe.extract(s) for s in MALICIOUS+BENIGN]
        y = [1]*len(MALICIOUS) + [0]*len(BENIGN)
        inner = (LogisticRegression(max_iter=500) if self.model_type=="lr"
                 else RandomForestClassifier(n_estimators=100, random_state=42))
        clf = Pipeline([("sc", StandardScaler()), ("clf", inner)])
        clf.fit(np.array(X, dtype=float), y)
        return clf

    def retrain(self):
        """새 데이터 추가 후 강제 재학습 + 저장"""
        self.model = self._load_or_train(force_retrain=True)

    def predict(self, payload: str) -> dict:
        payload = normalize(payload)
        if not payload:
            return {"blocked": False, "confidence": 0.0, "label": "benign"}
        feat = np.array([self.fe.extract(payload)], dtype=float)
        prob = self.model.predict_proba(feat)[0]
        conf = float(prob[1])
        blocked = conf >= 0.6
        return {"blocked": blocked, "confidence": round(conf,3),
                "label": "malicious" if blocked else "benign"}

    def get_feature_names(self):
        return self.fe.feature_names
