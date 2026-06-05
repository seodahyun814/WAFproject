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

    engine = FuzzEngine(use_ai=args.ai, max_rounds=args.rounds)
    result = engine.run(seeds=seeds, n_per_fuzzer=args.n)

    # 결과 저장
    import json
    os.makedirs("logs", exist_ok=True)
    out = "logs/fuzz_result.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print(f"  결과 저장: {out}")


if __name__ == "__main__":
    main()
