"""Журналювання подій у форматі JSON Lines. Паролі, ключі та IV не записуються."""
import json
import os
from datetime import datetime, timezone

from config import LOG_PATH


def log_event(event: str, level: str = "INFO", **fields):
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    record = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "level": level, "event": event, **fields}
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
