"""
FuzzEngine - 퍼저들을 조율하는 메인 엔진
────────────────────────────────────────────
흐름:
  Round 1: RuleFuzzer + MutatorAgent + GeneratorAgent 병렬 실행
        ↓
  WAF + AI 탐지
        ↓
  결과 분류 (bypassed / waf_blindspot / blocked)
        ↓
  Round 2~N: EvaderAgent가 차단된 것들을 피드백으로 재공격
        ↓
  최종 리포트 출력
"""

import sys, os, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from typing import List, Dict, Tuple
from .base_fuzzer  import FuzzPayload
from .rule_fuzzer  import RuleFuzzer
"from .ai_fuzzer    import MutatorAgent, GeneratorAgent, EvaderAgent"
from waf.rules     import WAFEngine
from model.detector import AIDetector


class FuzzEngine:
    def __init__(self, use_ai: bool = True, max_rounds: int = 3):
        self.waf = WAFEngine()
        self.ai  = AIDetector()

        self.rule_fuzzer = RuleFuzzer()
        self.use_ai      = use_ai

        if use_ai:
             from .ai_fuzzer import (
                     MutatorAgent,
                     GeneratorAgent,
                     EvaderAgent
                     )

             self.mutator   = MutatorAgent()
             self.generator = GeneratorAgent()
             self.evader    = EvaderAgent()

        self.max_rounds = max_rounds
        self.all_results: List[FuzzPayload] = []

    # ── 탐지 ──────────────────────────────────────────────
    def _detect(self, fp: FuzzPayload) -> FuzzPayload:
        w = self.waf.check(fp.payload)
        a = self.ai.predict(fp.payload)
        fp.waf_blocked    = w["blocked"]
        fp.ai_blocked     = a["blocked"]
        fp.ai_confidence  = a["confidence"]
        fp.final_blocked  = w["blocked"] or a["blocked"]
        # category는 WAF가 탐지했으면 WAF 카테고리로 업데이트
        if w["blocked"] and w.get("category"):
            fp.category = w["category"]
        return fp

    def _detect_batch(self, payloads: List[FuzzPayload]) -> List[FuzzPayload]:
        return [self._detect(fp) for fp in payloads]

    # ── 분류 ──────────────────────────────────────────────
    @staticmethod
    def _split(results: List[FuzzPayload]) -> Tuple[List, List, List]:
        bypassed    = [r for r in results if not r.final_blocked]
        blindspot   = [r for r in results if r.is_waf_blindspot()]
        blocked     = [r for r in results if r.final_blocked]
        return bypassed, blindspot, blocked

    # ── 메인 실행 ──────────────────────────────────────────
    def run(self, seeds: List[str], n_per_fuzzer: int = 8) -> Dict:
        print(f"\n{'═'*58}")
        print(f"  WAF Fuzzing Engine 시작")
        print(f"  시드: {len(seeds)}개 | 라운드: {self.max_rounds} | AI: {self.use_ai}")
        print(f"{'═'*58}")

        round_summaries = []

        for round_num in range(1, self.max_rounds + 1):
            print(f"\n{'─'*58}")
            print(f"  Round {round_num}")
            print(f"{'─'*58}")

            # ── 페이로드 생성 ──────────────────────────────
            new_payloads: List[FuzzPayload] = []

            # 1) 규칙 기반 퍼저 (항상 실행)
            print(f"  [RuleFuzzer]     생성 중...", end=' ', flush=True)
            rp = self.rule_fuzzer.generate(seeds, n=n_per_fuzzer)
            print(f"{len(rp)}개")
            new_payloads.extend(rp)

            if self.use_ai:
                if round_num == 1:
                    # 첫 라운드: Mutator + Generator
                    print(f"  [MutatorAgent]   생성 중...", end=' ', flush=True)
                    mp = self.mutator.generate(seeds, n=n_per_fuzzer)
                    print(f"{len(mp)}개")
                    new_payloads.extend(mp)

                    print(f"  [GeneratorAgent] 생성 중...", end=' ', flush=True)
                    gp = self.generator.generate(seeds, n=n_per_fuzzer)
                    print(f"{len(gp)}개")
                    new_payloads.extend(gp)

                else:
                    # 이후 라운드: Evader가 이전 차단 결과로 재공격
                    prev_blocked = [r for r in self.all_results if r.final_blocked]
                    if prev_blocked:
                        feedback = [{
                            "payload":  r.payload,
                            "waf_rule": getattr(r, '_waf_rule', 'NONE'),
                            "ai_conf":  r.ai_confidence or 0.0,
                        } for r in prev_blocked[-10:]]

                        print(f"  [EvaderAgent]    재공격 중 (피드백 {len(feedback)}건)...", end=' ', flush=True)
                        ep = self.evader.generate_with_feedback(
                            blocked_payloads=[r.payload for r in prev_blocked[-5:]],
                            blocked_by=feedback,
                            n=n_per_fuzzer
                        )
                        print(f"{len(ep)}개")
                        new_payloads.extend(ep)

            # ── 탐지 ──────────────────────────────────────
            print(f"\n  탐지 중... ({len(new_payloads)}개)", end=' ', flush=True)
            detected = self._detect_batch(new_payloads)
            print("완료")

            self.all_results.extend(detected)

            # ── 라운드 결과 ────────────────────────────────
            bypassed, blindspot, blocked = self._split(detected)
            summary = {
                "round":     round_num,
                "total":     len(detected),
                "bypassed":  len(bypassed),
                "blindspot": len(blindspot),
                "blocked":   len(blocked),
            }
            round_summaries.append(summary)
            self._print_round(summary, bypassed, blindspot)

            # 다음 라운드 시드: bypass된 것을 시드로 재사용
            if bypassed:
                seeds = seeds + [b.payload for b in bypassed[:3]]

            time.sleep(0.5)  # API rate limit 여유

        return self._final_report(round_summaries)

    # ── 출력 ──────────────────────────────────────────────
    def _print_round(self, summary, bypassed, blindspot):
        total = summary["total"]
        print(f"\n  결과:")
        print(f"    총 생성:     {total}개")
        print(f"    완전 우회:   {summary['bypassed']}개  ← WAF+AI 모두 통과 🔴")
        print(f"    WAF 사각지대:{summary['blindspot']}개  ← WAF pass, AI catch 🟡")
        print(f"    탐지 차단:   {summary['blocked']}개  ← 정상 탐지 🟢")

        if bypassed:
            print(f"\n  ⚠ 우회 성공 페이로드:")
            for b in bypassed[:5]:
                print(f"    [{b.fuzzer_name}/{b.strategy}] {b.payload[:60]}")

        if blindspot:
            print(f"\n  △ WAF 사각지대 (AI가 잡음):")
            for s in blindspot[:3]:
                print(f"    [{s.fuzzer_name}] {s.payload[:60]} (AI conf={s.ai_confidence:.2f})")

    def _final_report(self, summaries) -> Dict:
        all_bypassed  = [r for r in self.all_results if not r.final_blocked]
        all_blindspot = [r for r in self.all_results if r.is_waf_blindspot()]
        total         = len(self.all_results)

        print(f"\n{'═'*58}")
        print(f"  최종 리포트")
        print(f"{'═'*58}")
        print(f"  총 페이로드:  {total}개")
        print(f"  완전 우회:    {len(all_bypassed)}개  ({100*len(all_bypassed)//max(total,1)}%)")
        print(f"  WAF 사각지대: {len(all_blindspot)}개")

        # 퍼저별 성능
        print(f"\n  퍼저별 우회 성공률:")
        fuzzers = {}
        for r in self.all_results:
            fuzzers.setdefault(r.fuzzer_name, {"total":0,"bypass":0})
            fuzzers[r.fuzzer_name]["total"] += 1
            if not r.final_blocked:
                fuzzers[r.fuzzer_name]["bypass"] += 1
        for name, s in sorted(fuzzers.items(), key=lambda x: -x[1]["bypass"]):
            pct = 100 * s["bypass"] // max(s["total"], 1)
            bar = "█" * (pct // 5) + "░" * (20 - pct // 5)
            print(f"    {name:<20} [{bar}] {pct:3d}%  ({s['bypass']}/{s['total']})")

        # 전략별 우회 성공
        if all_bypassed:
            strat_cnt = {}
            for r in all_bypassed:
                strat_cnt[r.strategy] = strat_cnt.get(r.strategy, 0) + 1
            print(f"\n  우회 성공 전략 Top 5:")
            for st, cnt in sorted(strat_cnt.items(), key=lambda x: -x[1])[:5]:
                print(f"    {st:<25} {cnt}건")

            print(f"\n  우회 성공 페이로드 전체 목록:")
            for b in all_bypassed:
                print(f"    [{b.fuzzer_name}] {b.payload}")

        print(f"{'═'*58}\n")

        return {
            "total":      total,
            "bypassed":   [r.to_dict() for r in all_bypassed],
            "blindspot":  [r.to_dict() for r in all_blindspot],
            "summaries":  summaries,
        }
