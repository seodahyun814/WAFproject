from flask import Flask, request, jsonify, render_template, session
from datetime import datetime
import json, os, uuid

from waf.rules import WAFEngine
from model.detector import AIDetector

app = Flask(__name__)
app.secret_key = "waf-test-secret-key"

waf = WAFEngine()
ai_detector = AIDetector()

LOG_FILE = "logs/requests.jsonl"
os.makedirs("logs", exist_ok=True)

# ── 인메모리 게시글 DB ──────────────────────────
posts_db = [
    {"id": 1, "title": "WAF 테스트 환경에 오신 것을 환영합니다", "content": "SQL Injection, XSS 등 다양한 공격을 테스트해보세요.", "author": "admin", "created_at": "2025-05-01 09:00:00"},
    {"id": 2, "title": "공격 페이로드 예시", "content": "로그인: ' OR '1'='1 / XSS: <script>alert(1)</script>", "author": "admin", "created_at": "2025-05-01 09:05:00"},
]
post_id_counter = 3
users_db = {"admin": "1234", "user": "pass123"}

# ── 로그 유틸 ───────────────────────────────────
def write_log(entry: dict):
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")

def make_log(method, path, payload, waf_result, ai_result):
    entry = {
        "id": str(uuid.uuid4())[:8],
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "method": method,
        "path": path,
        "payload": payload,
        "waf": waf_result,       # {"blocked": bool, "reason": str, "rule": str}
        "ai": ai_result,         # {"blocked": bool, "confidence": float, "label": str}
        "final": waf_result["blocked"] or ai_result["blocked"],
    }
    write_log(entry)
    return entry

# ── 공통 WAF + AI 검사 ──────────────────────────
def inspect(payload: str, path: str, method: str):
    waf_result = waf.check(payload)
    ai_result  = ai_detector.predict(payload)
    log_entry  = make_log(method, path, payload, waf_result, ai_result)
    return log_entry

# ════════════════════════════════════════════════
#  ROUTES
# ════════════════════════════════════════════════

@app.route("/")
def index():
    return render_template("index.html")

# ── 로그인 ──────────────────────────────────────
@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")

    combined = f"{username} {password}"
    log = inspect(combined, "/api/login", "POST")

    if log["final"]:
        return jsonify({
            "success": False,
            "blocked": True,
            "reason": log["waf"]["reason"] or log["ai"]["label"],
            "log": log,
        }), 403

    # 정상 인증 로직
    if users_db.get(username) == password:
        session["user"] = username
        return jsonify({"success": True, "user": username, "log": log})
    else:
        return jsonify({"success": False, "blocked": False, "reason": "잘못된 계정 정보", "log": log}), 401

# ── 게시글 조회 ─────────────────────────────────
@app.route("/api/posts", methods=["GET"])
def get_posts():
    q = request.args.get("q", "")
    log = inspect(q, "/api/posts", "GET") if q else make_log("GET", "/api/posts", q, {"blocked": False, "reason": "", "rule": "NONE"}, {"blocked": False, "confidence": 0.0, "label": "benign"})

    if q and log["final"]:
        return jsonify({"success": False, "blocked": True, "reason": log["waf"]["reason"] or log["ai"]["label"], "log": log}), 403

    results = [p for p in posts_db if q.lower() in p["title"].lower() or q.lower() in p["content"].lower()] if q else posts_db
    return jsonify({"success": True, "posts": results, "count": len(results), "log": log})

# ── 게시글 작성 ─────────────────────────────────
@app.route("/api/posts", methods=["POST"])
def create_post():
    global post_id_counter
    data = request.get_json(silent=True) or {}
    title   = data.get("title", "")
    content = data.get("content", "")

    combined = f"{title} {content}"
    log = inspect(combined, "/api/posts", "POST")

    if log["final"]:
        return jsonify({"success": False, "blocked": True, "reason": log["waf"]["reason"] or log["ai"]["label"], "log": log}), 403

    post = {
        "id": post_id_counter,
        "title": title,
        "content": content,
        "author": session.get("user", "anonymous"),
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    posts_db.append(post)
    post_id_counter += 1
    return jsonify({"success": True, "post": post, "log": log}), 201

# ── 로그 조회 (대시보드용) ──────────────────────
@app.route("/api/logs", methods=["GET"])
def get_logs():
    if not os.path.exists(LOG_FILE):
        return jsonify({"logs": [], "stats": {}})
    entries = []
    with open(LOG_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                entries.append(json.loads(line))
    entries = entries[-100:]  # 최근 100개

    total    = len(entries)
    blocked  = sum(1 for e in entries if e["final"])
    waf_only = sum(1 for e in entries if e["waf"]["blocked"] and not e["ai"]["blocked"])
    ai_only  = sum(1 for e in entries if not e["waf"]["blocked"] and e["ai"]["blocked"])

    return jsonify({
        "logs": list(reversed(entries)),
        "stats": {
            "total": total,
            "blocked": blocked,
            "passed": total - blocked,
            "waf_only": waf_only,
            "ai_only": ai_only,
        }
    })

@app.route("/api/logs/clear", methods=["DELETE"])
def clear_logs():
    open(LOG_FILE, "w").close()
    return jsonify({"success": True})

if __name__ == "__main__":
    app.run(debug=True, port=5000)


# ════════════════════════════════════════════════════════
#  FUZZER API 라우트
# ════════════════════════════════════════════════════════
import threading

_fuzz_status = {"running": False, "result": None, "progress": "idle"}

def _run_fuzz_task(category: str, rounds: int, n: int, use_ai: bool):
    import sys
    sys.path.insert(0, os.path.dirname(__file__))
    from fuzzer.engine import FuzzEngine
    from fuzz_run import SEEDS

    _fuzz_status["running"]  = True
    _fuzz_status["result"]   = None
    _fuzz_status["progress"] = "running"

    try:
        seeds  = SEEDS.get(category, SEEDS["sqli"])
        engine = FuzzEngine(use_ai=use_ai, max_rounds=rounds)
        result = engine.run(seeds=seeds, n_per_fuzzer=n)
        _fuzz_status["result"]   = result
        _fuzz_status["progress"] = "done"
    except Exception as e:
        _fuzz_status["progress"] = f"error: {e}"
    finally:
        _fuzz_status["running"] = False


@app.route("/api/fuzz/start", methods=["POST"])
def fuzz_start():
    if _fuzz_status["running"]:
        return jsonify({"success": False, "reason": "이미 실행 중"}), 409

    data     = request.get_json(silent=True) or {}
    category = data.get("category", "sqli")
    rounds   = int(data.get("rounds", 2))
    n        = int(data.get("n", 8))
    use_ai   = bool(data.get("use_ai", False))

    t = threading.Thread(target=_run_fuzz_task, args=(category, rounds, n, use_ai), daemon=True)
    t.start()
    return jsonify({"success": True, "message": "퍼징 시작됨"})


@app.route("/api/fuzz/status", methods=["GET"])
def fuzz_status():
    return jsonify({
        "running":  _fuzz_status["running"],
        "progress": _fuzz_status["progress"],
        "result":   _fuzz_status["result"],
    })
