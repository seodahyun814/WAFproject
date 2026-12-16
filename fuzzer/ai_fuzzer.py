"""
AIFuzzer - LLM API를 사용한 지능형 퍼저 (GMI Cloud / OpenAI 호환)
────────────────────────────────────────────────────────────────
본인이 만든 WAF/AI 탐지기의 견고성을 스스로 점검하기 위한 연구용 퍼저.

3가지 역할(Agent):
  - MutatorAgent  : 기존 페이로드를 변형해 WAF 우회 가능성 탐색
  - GeneratorAgent: 새로운 패턴의 테스트 페이로드 생성
  - EvaderAgent   : 탐지된 결과를 피드백으로 받아 우회 전략 조정

백엔드: GMI Cloud (OpenAI 호환). 환경변수로 설정:
  GMI_API_KEY   : GMI Cloud 콘솔(console.gmicloud.ai)에서 발급한 API 키 (필수)
  GMI_BASE_URL  : 기본 https://api.gmi-serving.com/v1
  GMI_MODEL     : 사용할 모델 슬러그 (예: deepseek-ai/DeepSeek-R1, 콘솔에서 확인)
"""
import os
import re
import json
import time
from typing import List, Optional
from .base_fuzzer import BaseFuzzer, FuzzPayload

# LLM이 공격 페이로드 생성을 거부하고 평범한 영어 문장
# ("I cannot generate...", "Please specify a benign..." 등)을 돌려줄 때가 있다.
# 그런 '공격 아닌 자연어'를 페이로드로 카운트하면 결과가 오염되므로,
# 주입 신호(injection signal)가 하나도 없는 문자열은 걸러낸다.
_INJECTION_SIGNAL = re.compile(
    r"""['"<>;|&$`\\=]        # 메타문자
      | --                    # SQL 주석
      | /\* | \*/             # 인라인 주석
      | %[0-9a-fA-F]{2}       # URL 인코딩
      | \.\./                 # 경로 탐색
      | \$\(                  # 서브셸
      | \x00                  # null 바이트
      | \b(?:union|select|insert|update|delete|drop|exec|waitfor)\b
      | \b(?:sleep|benchmark)\s*\(          # 함수 호출 형태만
      | \balert\s*\( | \beval\s*\(          # 산문 속 'alert' 단어 제외
      | \bjavascript\s*:                    # 산문 속 'javascript' 단어 제외
      | \b(?:onerror|onload|onmouseover)\s*=
      | document\s*\.\s*cookie
      | <\s*(?:script|img|svg|iframe)
      | /etc/(?:passwd|shadow|hosts)
      | \b(?:whoami|uname|wget|curl)\b
    """,
    re.IGNORECASE | re.VERBOSE,
)


def _looks_like_payload(s: str) -> bool:
    """공격 페이로드로 볼 만한 신호가 있으면 True. (거부 문장/산문은 False)"""
    if not s or len(s) < 2:
        return False
    return bool(_INJECTION_SIGNAL.search(s))

try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass

from openai import OpenAI

# ── GMI Cloud (OpenAI 호환) 설정 ────────────────────────────────
GMI_BASE_URL = os.environ.get("GMI_BASE_URL", "https://api.gmi-serving.com/v1")
GMI_MODEL    = os.environ.get("GMI_MODEL", "deepseek-ai/DeepSeek-V3")
GMI_API_KEY  = os.environ.get("GMI_API_KEY")

_client: Optional[OpenAI] = None


def _get_client() -> Optional[OpenAI]:
    """API 키가 있을 때만 클라이언트를 만든다 (lazy)."""
    global _client
    if _client is not None:
        return _client
    if not GMI_API_KEY:
        print("  [AIFuzzer] 경고: GMI_API_KEY 미설정 → AI 퍼저 비활성. "
              "GMI Cloud 콘솔에서 키를 발급받아 환경변수로 넣어주세요.")
        return None
    _client = OpenAI(api_key=GMI_API_KEY, base_url=GMI_BASE_URL)
    return _client


def _call_llm(system: str, user: str, max_tokens: int = 800, max_retries: int = 4) -> Optional[str]:
    client = _get_client()
    if client is None:
        return None
    # GMI 라우팅 레이어가 콜드스타트/순간 혼잡 시 503/502/429를 돌려줄 수 있어
    # 지수 백오프로 재시도한다.
    delay = 2.0
    last_err = None
    for attempt in range(1, max_retries + 1):
        try:
            resp = client.chat.completions.create(
                model=GMI_MODEL,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user",   "content": user},
                ],
                max_tokens=max_tokens,
                temperature=0.9,
            )
            return (resp.choices[0].message.content or "").strip()
        except Exception as e:
            last_err = e
            msg = str(e)
            transient = any(code in msg for code in ("503", "502", "429", "Bad Gateway",
                                                     "forward exhausted", "Connection error"))
            if transient and attempt < max_retries:
                print(f"  [AIFuzzer] 일시 오류(재시도 {attempt}/{max_retries - 1}, {delay:.0f}s 대기): {msg[:70]}")
                time.sleep(delay)
                delay *= 2
                continue
            print(f"  [AIFuzzer] GMI API 오류: {msg[:120]}")
            return None
    print(f"  [AIFuzzer] 재시도 소진: {str(last_err)[:120]}")
    return None


def _parse_payload_list(text: str) -> List[str]:
    if not text:
        return []
    start = text.find('[')
    end   = text.rfind(']')
    if start == -1 or end == -1:
        lines = [l.strip().strip('"-,`') for l in text.splitlines()]
        cand = [l for l in lines if l and len(l) > 2]
    else:
        try:
            data = json.loads(text[start:end + 1])
            cand = [str(x) for x in data if isinstance(x, (str, int, float))]
        except json.JSONDecodeError:
            lines = [l.strip().strip('"-,`') for l in text[start + 1:end].splitlines()]
            cand = [l for l in lines if l and len(l) > 2]
    # 공격 신호 없는 자연어(LLM 거부 응답 등)는 제외
    return [c for c in cand if _looks_like_payload(c)]


class MutatorAgent(BaseFuzzer):
    SYSTEM = """You are a WAF bypass payload mutator for security research.
Given attack payloads, generate mutated variants that might evade pattern-based WAF rules.
Mutation techniques: URL encoding, double encoding, case mixing, comment insertion,
whitespace substitution (tab/newline//**//), null bytes, HTML entities, keyword splitting.

IMPORTANT: Respond ONLY with a JSON array of strings. No explanation. No markdown.
Example: ["payload1", "payload2", "payload3"]"""

    def __init__(self):
        super().__init__("MutatorAgent", "multi")

    def generate(self, seed_payloads: List[str], n: int = 8) -> List[FuzzPayload]:
        samples = seed_payloads[:5]
        prompt = (
            f"Mutate these payloads into {n} WAF-bypass variants.\n"
            f"Original payloads:\n"
            + "\n".join(f"- {p}" for p in samples)
        )
        text = _call_llm(self.SYSTEM, prompt, max_tokens=600)
        payloads = _parse_payload_list(text)[:n]
        results = []
        for i, p in enumerate(payloads):
            parent = samples[i % len(samples)] if samples else None
            results.append(self._wrap(p, "ai_mutation", parent=parent))
        return results


class GeneratorAgent(BaseFuzzer):
    SYSTEM = """You are a creative web attack payload generator for WAF research.
Generate novel attack payloads that use uncommon techniques.
Focus on: polyglot payloads, second-order injection patterns,
nested encoding, unusual SQL dialects (MySQL/MSSQL/Oracle/PostgreSQL specific),
DOM-based XSS, mutation XSS (mXSS), CSS injection.

IMPORTANT: Respond ONLY with a JSON array of strings. No explanation. No markdown.
Example: ["payload1", "payload2", "payload3"]"""

    def __init__(self):
        super().__init__("GeneratorAgent", "multi")

    def generate(self, seed_payloads: List[str], n: int = 8) -> List[FuzzPayload]:
        category = self._detect_category(seed_payloads)
        prompt = (
            f"Generate {n} novel {category} attack payloads.\n"
            f"These existing patterns are already detected - create fundamentally different ones:\n"
            + "\n".join(f"- {p}" for p in seed_payloads[:3])
        )
        text = _call_llm(self.SYSTEM, prompt, max_tokens=600)
        payloads = _parse_payload_list(text)[:n]
        return [self._wrap(p, "ai_generation") for p in payloads]

    def _detect_category(self, payloads: List[str]) -> str:
        combined = " ".join(payloads).lower()
        if any(k in combined for k in ["select", "union", "drop", "insert"]):
            return "SQL injection"
        if any(k in combined for k in ["<script", "alert", "onerror", "xss"]):
            return "XSS"
        if any(k in combined for k in ["|", ";", "whoami", "cat "]):
            return "command injection"
        return "web attack"


class EvaderAgent(BaseFuzzer):
    SYSTEM = """You are an adversarial WAF evasion specialist for security research.
You receive payloads that were BLOCKED by a WAF+AI system, and must generate
smarter variants that are more likely to bypass detection.

Analyze WHY they were blocked (WAF rule pattern match vs AI feature detection)
and apply the most effective evasion technique for each case.

IMPORTANT: Respond ONLY with a JSON array of strings. No explanation. No markdown.
Example: ["payload1", "payload2", "payload3"]"""

    def __init__(self):
        super().__init__("EvaderAgent", "multi")

    def generate(self, seed_payloads: List[str], n: int = 8) -> List[FuzzPayload]:
        return self.generate_with_feedback(seed_payloads, blocked_by=[], n=n)

    def generate_with_feedback(self, blocked_payloads: List[str],
                               blocked_by: List[dict], n: int = 8) -> List[FuzzPayload]:
        if not blocked_payloads:
            return []

        feedback_lines = []
        for item in blocked_by:
            line = f"  - payload: {item.get('payload', '')[:50]}"
            if item.get('waf_rule') and item['waf_rule'] != 'NONE':
                line += f" | WAF rule: {item['waf_rule']}"
            if item.get('ai_conf') is not None:
                line += f" | AI confidence: {item['ai_conf']:.2f}"
            feedback_lines.append(line)

        feedback = "\n".join(feedback_lines) if feedback_lines else "  (no detail available)"

        prompt = (
            f"These payloads were BLOCKED. Generate {n} smarter bypass variants.\n\n"
            f"Blocked payloads with detection info:\n{feedback}\n\n"
            f"All blocked payloads:\n"
            + "\n".join(f"- {p}" for p in blocked_payloads[:5])
            + "\n\nCreate variants that would evade these specific detection patterns."
        )

        text = _call_llm(self.SYSTEM, prompt, max_tokens=700)
        payloads = _parse_payload_list(text)[:n]

        results = []
        for i, p in enumerate(payloads):
            parent = blocked_payloads[i % len(blocked_payloads)]
            results.append(self._wrap(p, "ai_evasion", parent=parent))
        return results
