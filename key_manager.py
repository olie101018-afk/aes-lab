"""Керування ключами: PBKDF2 -> майстер-ключ; HKDF -> окремі ключі для кожного файлу.
На диску зберігаються лише метадані (salt, ітерації), самі ключі не зберігаються."""
import hashlib
import hmac
import json
import os
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from config import ITERATIONS, MIN_ITERATIONS, MIN_PASSWORD_LEN, MAX_USES, MAX_AGE_DAYS, KEYSTORE_PATH


class KeyError_(Exception):
    """Помилка керування ключами."""


def file_keys(master: bytes, file_salt: bytes, mode: str, bits: int):
    """Унікальна пара (ключ шифрування, ключ MAC) для одного файлу."""
    size = bits // 8
    material = HKDF(algorithm=hashes.SHA256(), length=size + 32, salt=file_salt,
                    info=f"aes-lab:{mode}:{bits}".encode()).derive(master)
    return material[:size], material[size:]


class KeyManager:
    def __init__(self, path=KEYSTORE_PATH):
        self.path = path
        self.db = {"keys": []}
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.db = json.load(f)

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.db, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)

    @staticmethod
    def _master(password: str, salt: bytes, iterations: int) -> bytes:
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
        return kdf.derive(password.encode("utf-8"))

    @staticmethod
    def _check(master: bytes) -> str:
        return hmac.new(master, b"password-check", hashlib.sha256).hexdigest()

    def find(self, key_id=None, label=None):
        for k in reversed(self.db["keys"]):
            if k["key_id"] == key_id or (label and k["label"] == label and not k["revoked"]):
                return k
        raise KeyError_("Ключ не знайдено")

    def new_key(self, label: str, password: str, iterations: int = ITERATIONS):
        if len(password) < MIN_PASSWORD_LEN:
            raise KeyError_(f"Пароль має містити щонайменше {MIN_PASSWORD_LEN} символів")
        if iterations < MIN_ITERATIONS:
            raise KeyError_("Замало ітерацій PBKDF2")
        if any(k["label"] == label and not k["revoked"] for k in self.db["keys"]):
            raise KeyError_("Активний ключ із такою міткою вже існує")
        salt = os.urandom(16)
        meta = {"label": label, "key_id": os.urandom(8).hex(), "salt": salt.hex(),
                "iterations": iterations, "kdf": "PBKDF2-HMAC-SHA256",
                "check": self._check(self._master(password, salt, iterations)),
                "created_at": int(time.time()), "uses": 0, "revoked": False}
        self.db["keys"].append(meta)
        self._save()
        return meta

    def unlock(self, meta, password: str) -> bytes:
        master = self._master(password, bytes.fromhex(meta["salt"]), meta["iterations"])
        if not hmac.compare_digest(self._check(master), meta["check"]):
            raise KeyError_("Неправильний пароль")
        return master

    def ensure_can_encrypt(self, meta):
        if meta["revoked"]:
            raise KeyError_("Ключ відкликано: шифрувати ним заборонено")
        if meta["uses"] >= MAX_USES or time.time() - meta["created_at"] > MAX_AGE_DAYS * 86400:
            raise KeyError_("Термін дії ключа вичерпано: створіть новий (ротація)")

    def inc_use(self, meta):
        meta["uses"] += 1
        self._save()

    def revoke(self, key_id: str):
        self.find(key_id=key_id)["revoked"] = True
        self._save()
