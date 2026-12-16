"""
fuzz_run.py - 퍼징 실행 진입점
────────────────────────────────
python fuzz_run.py              → AI 없이 RuleFuzzer만
python fuzz_run.py --ai         → AI 퍼저 포함 (Claude API 사용)
python fuzz_run.py --ai --rounds 3 --category sqli
"""
import argparse
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

from fuzzer.engine import FuzzEngine

# ── 카테고리별 시드 ────────────────────────────────────
SEEDS = {
    "sqli": [
        "' OR '1'='1",
        "' OR 1=1--",
        "UNION SELECT username,password FROM users",
        "1; DROP TABLE users--",
        "1 AND SLEEP(5)--",
        "' AND 1=CONVERT(int,(SELECT TOP 1 name FROM sysobjects))--",
    ],
    "xss": [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(document.cookie)>",
        "<svg onload=alert(1)>",
        "javascript:alert(1)",
        "<iframe src=javascript:alert(1)>",
    ],
    "cmdi": [
        "| cat /etc/passwd",
        "; ls -la",
        "$(whoami)",
        "`id`",
        "& net user",
    ],
    "path": [
        "../../etc/passwd",
        "../../../windows/system32/drivers/etc/hosts",
        "%2e%2e%2fetc%2fpasswd",
        "....//....//etc/passwd",
    ],
    "all": [],  # 아래서 합침
}
SEEDS["all"] = SEEDS["sqli"] + SEEDS["xss"] + SEEDS["cmdi"] + SEEDS["path"]


def main():
    parser = argparse.ArgumentParser(description="WAF Fuzzing Engine")
    parser.add_argument("--ai",       action="store_true", help="AI 퍼저 사용 (Claude API)")
    parser.add_argument("--rounds",   type=int, default=2, help="라운드 수 (default: 2)")
    parser.add_argument("--n",        type=int, default=8, help="퍼저당 생성 수 (default: 8)")
    parser.add_argument("--category", choices=["sqli","xss","cmdi","path","all"], default="sqli")
    args = parser.parse_args()

    seeds = SEEDS[args.category]
    print(f"\n  카테고리: {args.category} | 시드: {len(seeds)}개 | AI: {args.ai}")

    import time
    _t0 = time.time()
    engine = FuzzEngine(use_ai=args.ai, max_rounds=args.rounds)
    result = engine.run(seeds=seeds, n_per_fuzzer=args.n)
    _elapsed = time.time() - _t0

    # 결과 저장
    import json
    os.makedirs("logs", exist_ok=True)
    out = "logs/fuzz_result.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print(f"  결과 저장: {out}")

    # ── 테스트 기록(ledger)에 남기기 ──────────────────────
    from testlog import record_run
    backend = (f"gmi:{os.getenv('GMI_MODEL', 'default')}" if args.ai else "rule-only")
    rec = record_run(
        run_type="fuzz",
        backend=backend,
        category=args.category,
        params={"rounds": args.rounds, "n_per_fuzzer": args.n, "seeds": len(seeds)},
        counts={
            "payloads_tested": result.get("total", 0),
            "bypassed":        len(result.get("bypassed", [])),
            "blindspot":       len(result.get("blindspot", [])),
            "blocked":         result.get("total", 0)
                               - len(result.get("bypassed", []))
                               - len(result.get("blindspot", [])),
        },
        duration_sec=_elapsed,
        notes=f"fuzz_run.py --category {args.category}" + (" --ai" if args.ai else ""),
    )
    print(f"  📒 테스트 기록 저장됨: run_id={rec['run_id']}  (누적 기록은 logs/TEST_LEDGER.md)")

    # ── 실제 우회/사각지대 payload를 영구 보존 (덮어쓰기되는 fuzz_result.json과 달리 append) ──
    findings = []
    for fp in result.get("bypassed", []):
        findings.append({"run_id": rec["run_id"], "kind": "bypass", **fp})
    for fp in result.get("blindspot", []):
        findings.append({"run_id": rec["run_id"], "kind": "blindspot", **fp})
    if findings:
        with open("logs/findings.jsonl", "a", encoding="utf-8") as f:
            for item in findings:
                f.write(json.dumps(item, ensure_ascii=False) + "\n")
        print(f"  🔎 findings {len(findings)}건 저장됨: logs/findings.jsonl")


if __name__ == "__main__":
    main()
