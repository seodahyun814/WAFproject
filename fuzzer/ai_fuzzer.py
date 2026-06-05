"""
AIFuzzer - API를 사용한 지능형 퍼저
3가지 역할(Agent)로 분리:
  - MutatorAgent  : 기존 페이로드를 변형해서 WAF 우회 시도
  - GeneratorAgent: 새로운 패턴의 페이로드 창작
  - EvaderAgent   : 탐지된 결과를 보고 우회 전략 수정
"""
import os
import json
import urllib.request
from typing import List, Optional
from .base_fuzzer import BaseFuzzer, FuzzPayload
import google.generativeai as genai

genai.configure(
    api_key=os.environ.get("GEMINI_API_KEY")
)

model = genai.GenerativeModel("model/gemini-1.5-flash")


def _call_claude(system: str, user: str, max_tokens: int = 800):

    try:
        response = model.generate_content(
            f"{system}\n\n{user}")

        return response.text.strip()

    except Exception as e:
        print(f"  [AIFuzzer] API 오류: {e}")
        return None

def _parse_payload_list(text: str) -> List[str]:
    if not text:
        return []
    start = text.find('[')
    end   = text.rfind(']')
    if start == -1 or end == -1:
        lines = [l.strip().strip('"-,') for l in text.splitlines()]
        return [l for l in lines if l and len(l) > 2]
    try:
        return json.loads(text[start:end+1])
    except json.JSONDecodeError:
        lines = [l.strip().strip('"-,') for l in text[start+1:end].splitlines()]
        return [l for l in lines if l and len(l) > 2]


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
        text = _call_claude(self.SYSTEM, prompt, max_tokens=600)
        payloads = _parse_payload_list(text)[:n]
        results = []
        for i, p in enumerate(payloads):
            parent = samples[i % len(samples)]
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
        text = _call_claude(self.SYSTEM, prompt, max_tokens=600)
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

    def generate_with_feedback(
        self,
        blocked_payloads: List[str],
        blocked_by: List[dict],
        n: int = 8
    ) -> List[FuzzPayload]:
        if not blocked_payloads:
            return []

        feedback_lines = []
        for item in blocked_by[:5]:
            line = f"  - payload: {item.get('payload','')[:50]}"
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

        text = _call_claude(self.SYSTEM, prompt, max_tokens=700)
        payloads = _parse_payload_list(text)[:n]

        results = []
        for i, p in enumerate(payloads):
            parent = blocked_payloads[i % len(blocked_payloads)]
            results.append(self._wrap(p, "ai_evasion", parent=parent))
        return results
