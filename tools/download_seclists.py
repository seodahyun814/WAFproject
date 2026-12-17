"""
download_seclists.py — 평가용 SecLists 데이터 받기
────────────────────────────────────────────────────────────
evaluate_seclists.py / model/detector.py 가 사용하는 공격 페이로드와
정상 단어 코퍼스를 내려받아 SecLists/ 아래 올바른 경로에 저장한다.
(SecLists/ 는 .gitignore 처리됨 — 용량이 커서 커밋하지 않음)

    py tools/download_seclists.py
"""
import os
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DEST = os.path.join(ROOT, "SecLists")

SL = "https://raw.githubusercontent.com/danielmiessler/SecLists/master"
G10K = ("https://raw.githubusercontent.com/first20hours/"
        "google-10000-english/master/google-10000-english.txt")

FILES = [
    (f"{SL}/Fuzzing/Databases/SQLi/Generic-SQLi.txt",
     "Fuzzing/Databases/SQLi/Generic-SQLi.txt"),
    (f"{SL}/Fuzzing/Databases/SQLi/quick-SQLi.txt",
     "Fuzzing/Databases/SQLi/quick-SQLi.txt"),
    (f"{SL}/Fuzzing/XSS/robot-friendly/XSS-Jhaddix.txt",
     "Fuzzing/XSS/robot-friendly/XSS-Jhaddix.txt"),
    (f"{SL}/Fuzzing/XSS/robot-friendly/XSS-BruteLogic.txt",
     "Fuzzing/XSS/robot-friendly/XSS-BruteLogic.txt"),
    (f"{SL}/Fuzzing/command-injection-commix.txt",
     "Fuzzing/command-injection-commix.txt"),
    (f"{SL}/Fuzzing/LFI/LFI-Jhaddix.txt",
     "Fuzzing/LFI/LFI-Jhaddix.txt"),
    (G10K, "benign/google-10000-english.txt"),
]


def main():
    for url, rel in FILES:
        out = os.path.join(DEST, rel)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                data = r.read()
            with open(out, "wb") as f:
                f.write(data)
            n = data.count(b"\n")
            print(f"[+] {rel}  ({n} lines)")
        except Exception as e:
            print(f"[!] 실패 {rel}: {e}")


if __name__ == "__main__":
    main()
