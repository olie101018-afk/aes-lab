"""Зведення по журналу та виявлення підозрілих подій."""
import json
from collections import Counter

from config import LOG_PATH


def analyze(threshold=3):
    try:
        with open(LOG_PATH, encoding="utf-8") as f:
            records = [json.loads(line) for line in f if line.strip()]
    except FileNotFoundError:
        print("Журнал порожній")
        return
    print("Подій за типами:")
    for event, n in Counter(r["event"] for r in records).most_common():
        print(f"  {event}: {n}")
    errors = [r for r in records if r["level"] == "ERROR"]
    print(f"Помилок: {len(errors)}")
    for reason, n in Counter(r.get("reason") for r in errors).most_common():
        print(f"  {reason}: {n}")
    for file, n in Counter(r.get("file") for r in errors).items():
        if file and n >= threshold:
            print(f"УВАГА: {n} невдалих операцій з файлом {file} - можливий інцидент")
