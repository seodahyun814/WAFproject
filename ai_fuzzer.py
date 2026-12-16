"""
ai_fuzzer.py — GMI Cloud API 단독 호출 데모 (연결 테스트용)
────────────────────────────────────────────────────────────
실제 퍼징 로직은 fuzzer/ai_fuzzer.py 에 있음. 이 파일은
GMI Cloud API 키/모델이 제대로 연결됐는지 확인하는 최소 예제.

실행:  py ai_fuzzer.py
"""
import os
from openai import OpenAI

try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass

client = OpenAI(
    api_key=os.getenv("GMI_API_KEY"),
    base_url=os.getenv("GMI_BASE_URL", "https://api.gmi-serving.com/v1"),
)

MODEL = os.getenv("GMI_MODEL", "deepseek-ai/DeepSeek-V3")

if __name__ == "__main__":
    if not os.getenv("GMI_API_KEY"):
        raise SystemExit("GMI_API_KEY 미설정. .env 파일을 만들거나 환경변수를 설정하세요.")

    resp = client.chat.completions.create(
        model=MODEL,
        messages=[
            {"role": "system", "content": "You are a helpful assistant. Respond ONLY with a JSON array of strings."},
            {"role": "user",   "content": "Give 3 short example SQL injection test strings for a WAF unit test. JSON array only."},
        ],
        max_tokens=300,
        temperature=0.7,
    )
    print("모델:", MODEL)
    print("응답:")
    print(resp.choices[0].message.content)
