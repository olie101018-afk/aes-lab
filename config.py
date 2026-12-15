"""Параметри за замовчуванням."""
ITERATIONS = 310_000          # PBKDF2-HMAC-SHA256
MIN_ITERATIONS = 200_000
MIN_PASSWORD_LEN = 12
KEY_SIZES = (128, 192, 256)   # довжина ключа AES, біт
MAX_USES = 1000               # після цього ключ треба замінити (ротація)
MAX_AGE_DAYS = 90
CHUNK_SIZE = 1024 * 1024
MAGIC = b"ALAB"
VERSION = 2
LOG_PATH = "logs/aes.jsonl"
KEYSTORE_PATH = "keystore.json"
