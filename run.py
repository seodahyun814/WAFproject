"""
WAF Test Lab - 실행 스크립트
────────────────────────────────
python run.py
"""

import sys, os

def check_deps():
    missing = []
    for pkg in ["flask", "sklearn", "numpy"]:
        try:
            __import__(pkg if pkg != "sklearn" else "sklearn")
        except ImportError:
            missing.append(pkg)
    if missing:
        print(f"[!] 패키지 설치 필요: pip install {' '.join(missing)}")
        print(f"    또는: pip install -r requirements.txt")
        sys.exit(1)

def warmup():
    print("[*] WAF 룰 엔진 로딩...")
    from waf.rules import WAFEngine
    waf = WAFEngine()
    print(f"    룰 {len(waf.rules)}개 로드 완료")

    print("[*] AI 탐지 모델 학습 중 (최초 1회)...")
    from model.detector import AIDetector
    ai = AIDetector()
    print(f"    RandomForest 모델 준비 완료")

    # 간단한 동작 확인
    test_cases = [
        ("' OR '1'='1",             "BLOCK"),
        ("<script>alert(1)</script>","BLOCK"),
        ("hello world",             "PASS"),
    ]
    print("[*] 탐지 테스트:")
    for payload, expected in test_cases:
        w = waf.check(payload)
        a = ai.predict(payload)
        final = "BLOCK" if (w["blocked"] or a["blocked"]) else "PASS"
        ok = "✓" if final == expected else "✗"
        print(f"    {ok} [{final:5}] {payload[:40]}")

    return waf, ai

if __name__ == "__main__":
    print("=" * 50)
    print("  WAF Test Lab")
    print("  Flask + sklearn WAF/AI 탐지 데모")
    print("=" * 50)

    check_deps()
    warmup()

    print("\n[*] Flask 서버 시작...")
    print("    URL: http://localhost:5000")
    print("    종료: Ctrl+C\n")

    from app import app
    app.run(debug=False, host="0.0.0.0", port=5000)
