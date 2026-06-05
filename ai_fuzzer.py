import google.generativeai as genai
from dotenv import load_dotenv
import os

load_dotenv()

genai.configure(
    api_key=os.getenv("GEMINI_API_KEY")
)

model = genai.GenerativeModel("gemini-1.5-flash")

prompt = """
SQL Injection 우회 payload 3개 생성해줘.
JSON 배열만 출력.
"""

response = model.generate_content(prompt)

print(response.text)
