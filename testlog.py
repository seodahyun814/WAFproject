"""
testlog.py — 테스트 실행 기록(ledger)
────────────────────────────────────────────────────────────
WAF/AI 탐지·퍼징 테스트를 돌릴 때마다 한 줄씩 기록을 남긴다.
포트폴리오에 "얼마나 테스트했는지" 증거로 쓰기 위한 모듈.

남는 파일:
  logs/test_runs.jsonl   ← 원본 기록 (실행 1회 = 1줄, append-only)
  logs/TEST_LEDGER.md    ← 사람이 읽는 요약 (누적 통계 + 실행별 표, 매번 재생성)

사용:
  from testlog import record_run
  record_run(run_type="evaluate", backend="rule+ai", category="mixed",
             params={...}, counts={...}, metrics={...}, duration_sec=1.2)
"""
import json
import os
import uuid
import subprocess
import datetime

_HERE        = os.path.dirname(os.path.abspath(__file__))
LOG_DIR      = os.path.join(_HERE, "logs")
LEDGER_JSONL = os.path.join(LOG_DIR, "test_runs.jsonl")
LEDGER_MD    = os.path.join(LOG_DIR, "TEST_LEDGER.md")


def _git_commit() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=_HERE, text=True, stderr=subprocess.DEVNULL
        ).strip() or "n/a"
    except Exception:
        return "n/a"


def record_run(run_type, backend, category,
               params=None, counts=None, metrics=None,
               duration_sec=None, notes=""):
    """테스트 실행 1건을 기록하고, 요약 Markdown을 갱신한다."""
    os.makedirs(LOG_DIR, exist_ok=True)
    now = datetime.datetime.now()
    rec = {
        "run_id":       now.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4],
        "timestamp":    now.isoformat(timespec="seconds"),
        "type":         run_type,                 # "evaluate" | "fuzz"
        "backend":      backend,                  # "rule-only" | "rule+ai" | "gmi:<model>" ...
        "category":     category,                 # sqli / xss / cmdi / path / all / mixed
        "params":       params  or {},            # {rounds, n, ...}
        "counts":       counts  or {},            # {payloads_tested, blocked, bypassed, ...}
        "metrics":      metrics or {},            # {precision, recall, f1, accuracy}
        "duration_sec": round(duration_sec, 2) if duration_sec is not None else None,
        "git_commit":   _git_commit(),
        "notes":        notes,
    }
    with open(LEDGER_JSONL, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    rebuild_markdown()
    return rec


def load_all():
    if not os.path.exists(LEDGER_JSONL):
        return []
    out = []
    with open(LEDGER_JSONL, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return out


def _fmt_metrics(m):
    if not m:
        return "—"
    keys = [("precision", "P"), ("recall", "R"), ("f1", "F1"), ("accuracy", "Acc")]
    parts = [f"{short}={m[k]:.3f}" for k, short in keys if k in m and m[k] is not None]
    return " ".join(parts) if parts else "—"


def rebuild_markdown():
    """logs/TEST_LEDGER.md 를 전체 기록 기준으로 다시 만든다."""
    runs = load_all()
    os.makedirs(LOG_DIR, exist_ok=True)

    total_runs     = len(runs)
    total_payloads = sum(r["counts"].get("payloads_tested", 0) for r in runs)
    total_time     = sum(r["duration_sec"] or 0 for r in runs)
    n_eval         = sum(1 for r in runs if r["type"] == "evaluate")
    n_fuzz         = sum(1 for r in runs if r["type"] == "fuzz")
    total_bypassed = sum(r["counts"].get("bypassed", 0) for r in runs)
    total_blind    = sum(r["counts"].get("blindspot", 0) for r in runs)
    backends       = sorted({r["backend"] for r in runs})
    first_ts       = runs[0]["timestamp"] if runs else "—"
    last_ts        = runs[-1]["timestamp"] if runs else "—"

    lines = []
    lines.append("# WAF/AI 테스트 기록 (Test Ledger)")
    lines.append("")
    lines.append("> `testlog.py`가 테스트 실행마다 자동으로 갱신합니다. 원본: `logs/test_runs.jsonl`")
    lines.append("")
    lines.append("## 누적 통계")
    lines.append("")
    lines.append("| 항목 | 값 |")
    lines.append("|------|-----|")
    lines.append(f"| 총 테스트 실행 횟수 | **{total_runs}** 회 |")
    lines.append(f"| 총 페이로드 테스트 수 | **{total_payloads:,}** 개 |")
    lines.append(f"| 성능평가(evaluate) 실행 | {n_eval} 회 |")
    lines.append(f"| 퍼징(fuzz) 실행 | {n_fuzz} 회 |")
    lines.append(f"| 누적 완전 우회(bypass) 발견 | {total_bypassed} 건 |")
    lines.append(f"| 누적 WAF 사각지대(AI catch) | {total_blind} 건 |")
    lines.append(f"| 누적 테스트 소요시간 | {total_time:.1f} 초 |")
    lines.append(f"| 사용 백엔드 | {', '.join(backends) if backends else '—'} |")
    lines.append(f"| 최초 실행 | {first_ts} |")
    lines.append(f"| 최근 실행 | {last_ts} |")
    lines.append("")
    lines.append("## 실행 기록")
    lines.append("")
    lines.append("| # | 일시 | 종류 | 백엔드 | 카테고리 | 테스트수 | 차단 | 우회 | 사각지대 | 성능지표 | 소요(s) | commit |")
    lines.append("|---|------|------|--------|----------|---------|------|------|----------|----------|---------|--------|")
    for i, r in enumerate(runs, 1):
        c = r["counts"]
        lines.append(
            f"| {i} | {r['timestamp'].replace('T',' ')} | {r['type']} | {r['backend']} | "
            f"{r['category']} | {c.get('payloads_tested','—')} | {c.get('blocked','—')} | "
            f"{c.get('bypassed','—')} | {c.get('blindspot','—')} | {_fmt_metrics(r['metrics'])} | "
            f"{r['duration_sec'] if r['duration_sec'] is not None else '—'} | {r['git_commit']} |"
        )
    lines.append("")

    with open(LEDGER_MD, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return LEDGER_MD


if __name__ == "__main__":
    # 단독 실행 시: 현재까지 기록을 요약 출력
    runs = load_all()
    rebuild_markdown()
    print(f"기록된 테스트 실행: {len(runs)}회")
    print(f"총 페이로드 테스트 수: {sum(r['counts'].get('payloads_tested', 0) for r in runs):,}개")
    print(f"요약 파일: {LEDGER_MD}")
