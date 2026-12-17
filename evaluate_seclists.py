"""
evaluate_seclists.py — SecLists 대규모 탐지 평가
────────────────────────────────────────────────────────────
실제 공격 페이로드(SecLists 수천 개) + 정상 단어(google-10000-english)를
WAF 룰 + AI 탐지기에 통과시켜 대규모로 성능을 측정한다.

- 악성 탐지율(Recall) / 정상 오탐율(FP) / Precision / F1
- 카테고리별(sqli/xss/cmdi/path) 탐지율
- 완전 우회(WAF+AI 모두 통과) 페이로드 수집 → logs/findings.jsonl

normalizer 패치 "전/후" 비교용으로 --tag 를 붙여 ledger에 남긴다.

사용:
  py evaluate_seclists.py --tag before   # 패치 전 baseline
  py evaluate_seclists.py --tag after    # 패치 후

데이터(SecLists/)는 gitignore. 재현: tools/download_seclists.sh
"""
import sys, os, time, json, argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from waf.rules import WAFEngine
from model.detector import AIDetector
from testlog import record_run

HERE = os.path.dirname(os.path.abspath(__file__))
SL   = os.path.join(HERE, "SecLists")

# ── 악성 코퍼스: (카테고리, 파일경로, 최대개수) ──────────────────
MALICIOUS_SOURCES = [
    ("sqli", "Fuzzing/Databases/SQLi/Generic-SQLi.txt", None),
    ("sqli", "Fuzzing/Databases/SQLi/quick-SQLi.txt",   None),
    ("xss",  "Fuzzing/XSS/robot-friendly/XSS-Jhaddix.txt",    None),
    ("xss",  "Fuzzing/XSS/robot-friendly/XSS-BruteLogic.txt", None),
    ("cmdi", "Fuzzing/command-injection-commix.txt",    3000),
    ("path", "Fuzzing/LFI/LFI-Jhaddix.txt",             None),
]
BENIGN_SOURCE = "benign/google-10000-english.txt"


def load_lines(path, cap=None):
    full = os.path.join(SL, path)
    if not os.path.exists(full):
        print(f"[!] 파일 없음: {full}")
        return []
    out = []
    with open(full, encoding="utf-8", errors="ignore") as f:
        for line in f:
            s = line.strip()
            if s:
                out.append(s)
    return out[:cap] if cap else out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="run", help="before / after 등 라벨")
    ap.add_argument("--save-findings", action="store_true",
                    help="우회 페이로드를 logs/findings.jsonl 에 저장")
    args = ap.parse_args()

    # 데이터 로드
    malicious = []  # (category, payload)
    for cat, path, cap in MALICIOUS_SOURCES:
        rows = load_lines(path, cap)
        malicious += [(cat, p) for p in rows]
    benign = load_lines(BENIGN_SOURCE)

    if not malicious:
        print("악성 코퍼스가 비었습니다. SecLists 데이터를 먼저 받으세요 "
              "(tools/download_seclists.sh).")
        sys.exit(1)

    print(f"\n{'='*62}")
    print(f"  SecLists 대규모 평가  [tag={args.tag}]")
    print(f"{'='*62}")
    print(f"  악성 페이로드: {len(malicious):,}개  정상 단어: {len(benign):,}개")
    print(f"  총 테스트:     {len(malicious)+len(benign):,}개\n")

    waf = WAFEngine()
    ai  = AIDetector()

    t0 = time.time()

    def detect(payload):
        w = waf.check(payload)
        a = ai.predict(payload)
        return w["blocked"], a["blocked"], a["confidence"]

    # ── 악성 평가 ──────────────────────────────────────────
    cat_total, cat_caught = {}, {}
    TP = FN = 0
    bypassed = []          # WAF+AI 모두 통과 (완전 우회)
    waf_only_miss = 0      # WAF pass, AI catch (사각지대)

    for cat, p in malicious:
        cat_total[cat] = cat_total.get(cat, 0) + 1
        w_b, a_b, conf = detect(p)
        final = w_b or a_b
        if final:
            TP += 1
            cat_caught[cat] = cat_caught.get(cat, 0) + 1
            if (not w_b) and a_b:
                waf_only_miss += 1
        else:
            FN += 1
            bypassed.append({"category": cat, "payload": p, "ai_confidence": conf})

    # ── 정상 평가 ──────────────────────────────────────────
    FP = TN = 0
    fp_samples = []
    for p in benign:
        w_b, a_b, conf = detect(p)
        if w_b or a_b:
            FP += 1
            if len(fp_samples) < 30:
                fp_samples.append(p)
        else:
            TN += 1

    elapsed = time.time() - t0

    precision = TP / max(TP + FP, 1)
    recall    = TP / max(TP + FN, 1)
    f1        = 2 * precision * recall / max(precision + recall, 1e-9)
    accuracy  = (TP + TN) / max(TP + FP + TN + FN, 1)

    # ── 출력 ───────────────────────────────────────────────
    print(f"  {'카테고리':<8} {'탐지/전체':>14}   탐지율")
    print(f"  {'-'*40}")
    for cat in ["sqli", "xss", "cmdi", "path"]:
        tot = cat_total.get(cat, 0)
        if not tot:
            continue
        got = cat_caught.get(cat, 0)
        print(f"  {cat:<8} {got:>6}/{tot:<6}   {100*got/tot:5.1f}%")
    print(f"  {'-'*40}")
    print(f"\n  혼동행렬:  TP={TP}  FN={FN}  |  TN={TN}  FP={FP}")
    print(f"  Recall(탐지율) : {recall:.3f}")
    print(f"  Precision      : {precision:.3f}")
    print(f"  F1             : {f1:.3f}")
    print(f"  Accuracy       : {accuracy:.3f}")
    print(f"  완전 우회(WAF+AI 통과): {len(bypassed)}건")
    print(f"  WAF 사각지대(AI만 탐지): {waf_only_miss}건")
    print(f"  소요: {elapsed:.1f}s\n")

    if bypassed:
        print("  우회 예시 (최대 10건):")
        for b in bypassed[:10]:
            print(f"    [{b['category']}] {b['payload'][:70]}")
    if fp_samples:
        print(f"\n  오탐 예시 (정상인데 차단, 최대 10건):")
        for p in fp_samples[:10]:
            print(f"    {p}")

    # ── ledger 기록 ────────────────────────────────────────
    rec = record_run(
        run_type="evaluate",
        backend="rule+ai",
        category="seclists",
        params={
            "tag": args.tag,
            "malicious": len(malicious),
            "benign": len(benign),
            "per_category": cat_total,
        },
        counts={
            "payloads_tested": len(malicious) + len(benign),
            "blocked": TP + FP,
            "bypassed": len(bypassed),
            "blindspot": waf_only_miss,
            "TP": TP, "FP": FP, "TN": TN, "FN": FN,
        },
        metrics={
            "precision": round(precision, 3),
            "recall":    round(recall, 3),
            "f1":        round(f1, 3),
            "accuracy":  round(accuracy, 3),
        },
        duration_sec=elapsed,
        notes=f"SecLists 대규모 평가 [{args.tag}] "
              f"악성{len(malicious)}+정상{len(benign)}",
    )
    print(f"\n  📒 기록됨: run_id={rec['run_id']} (logs/TEST_LEDGER.md)")

    if args.save_findings and bypassed:
        with open(os.path.join(HERE, "logs", "findings.jsonl"), "a", encoding="utf-8") as f:
            for b in bypassed:
                f.write(json.dumps(
                    {"run_id": rec["run_id"], "kind": "bypass",
                     "source": "seclists", "tag": args.tag, **b},
                    ensure_ascii=False) + "\n")
        print(f"  🔎 우회 {len(bypassed)}건 저장: logs/findings.jsonl")

    # before/after 자동 비교용으로 결과를 반환 파일에도 남김
    with open(os.path.join(HERE, "logs", f"seclists_{args.tag}.json"),
              "w", encoding="utf-8") as f:
        json.dump({
            "tag": args.tag, "recall": recall, "precision": precision,
            "f1": f1, "accuracy": accuracy, "bypassed": len(bypassed),
            "blindspot": waf_only_miss, "TP": TP, "FN": FN, "FP": FP, "TN": TN,
            "per_category_total": cat_total, "per_category_caught": cat_caught,
        }, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
