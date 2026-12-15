"""AES у режимах GCM, CBC+HMAC та CTR+HMAC.

Формат файлу: MAGIC(4) | HDRLEN(2) | HEADER(JSON) | CIPHERTEXT | TAG
GCM: заголовок перевіряється як AAD, TAG = 16 байт.
CBC/CTR: encrypt-then-MAC, TAG = HMAC-SHA256(HEADER || CIPHERTEXT) = 32 байти.
"""
import json
import os
import struct

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, hmac, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from config import CHUNK_SIZE, MAGIC, VERSION
from key_manager import file_keys

# Щоб додати новий режим, достатньо описати його тут: (клас режиму, довжина IV, довжина тегу)
MODES = {"gcm": (modes.GCM, 12, 16), "cbc": (modes.CBC, 16, 32), "ctr": (modes.CTR, 16, 32)}
PADDINGS = {"pkcs7": padding.PKCS7, "ansix923": padding.ANSIX923}


class IntegrityError(Exception):
    """Дані змінено, пошкоджено або ключ не той."""


def read_header(path: str):
    with open(path, "rb") as f:
        start = f.read(6)
        if len(start) < 6 or start[:4] != MAGIC:
            raise IntegrityError("Невідомий формат файлу")
        raw = f.read(struct.unpack(">H", start[4:])[0])
    try:
        header = json.loads(raw)
        if header["v"] != VERSION or header["mode"] not in MODES or header["bits"] not in (128, 192, 256):
            raise ValueError
        bytes.fromhex(header["iv"]), bytes.fromhex(header["fsalt"]), header["kid"]
    except (ValueError, KeyError, TypeError):
        raise IntegrityError("Заголовок пошкоджено")
    return header, start + raw


def encrypt_file(src, dst, master: bytes, key_id: str, mode="gcm", bits=256, pad="pkcs7"):
    mode_cls, iv_len, _ = MODES[mode]
    fsalt, iv = os.urandom(16), os.urandom(iv_len)
    header = {"v": VERSION, "mode": mode, "bits": bits, "kid": key_id,
              "fsalt": fsalt.hex(), "iv": iv.hex(), "pad": pad if mode == "cbc" else None}
    blob = json.dumps(header, separators=(",", ":")).encode()
    head = MAGIC + struct.pack(">H", len(blob)) + blob
    enc_key, mac_key = file_keys(master, fsalt, mode, bits)
    enc = Cipher(algorithms.AES(enc_key), mode_cls(iv)).encryptor()
    padder = PADDINGS[pad](128).padder() if mode == "cbc" else None
    mac = None
    if mode == "gcm":
        enc.authenticate_additional_data(head)
    else:
        mac = hmac.HMAC(mac_key, hashes.SHA256())
        mac.update(head)

    with open(src, "rb") as fi, open(dst, "wb") as fo:
        fo.write(head)

        def emit(data):
            fo.write(data)
            if mac:
                mac.update(data)

        while chunk := fi.read(CHUNK_SIZE):
            emit(enc.update(padder.update(chunk) if padder else chunk))
        if padder:
            emit(enc.update(padder.finalize()))
        emit(enc.finalize())
        fo.write(mac.finalize() if mac else enc.tag)


def decrypt_file(src, dst, master: bytes):
    header, head = read_header(src)
    mode = header["mode"]
    mode_cls, _, tag_len = MODES[mode]
    body = os.path.getsize(src) - len(head) - tag_len
    if body < 0:
        raise IntegrityError("Файл обрізано")
    enc_key, mac_key = file_keys(master, bytes.fromhex(header["fsalt"]), mode, header["bits"])

    with open(src, "rb") as fi:
        fi.seek(-tag_len, os.SEEK_END)
        tag = fi.read()

        def chunks():
            fi.seek(len(head))
            left = body
            while left:
                part = fi.read(min(CHUNK_SIZE, left))
                left -= len(part)
                yield part

        # CBC/CTR: спочатку перевіряємо HMAC, лише потім розшифровуємо
        if mode != "gcm":
            mac = hmac.HMAC(mac_key, hashes.SHA256())
            mac.update(head)
            for part in chunks():
                mac.update(part)
            try:
                mac.verify(tag)
            except InvalidSignature:
                raise IntegrityError("HMAC не збігається: дані змінено")

        tmp = str(dst) + ".part"
        try:
            iv = bytes.fromhex(header["iv"])
            dec = Cipher(algorithms.AES(enc_key), mode_cls(iv)).decryptor()
            unpadder = PADDINGS[header["pad"]](128).unpadder() if mode == "cbc" else None
            if mode == "gcm":
                dec.authenticate_additional_data(head)
            with open(tmp, "wb") as fo:
                for part in chunks():
                    data = dec.update(part)
                    fo.write(unpadder.update(data) if unpadder else data)
                data = dec.finalize_with_tag(tag) if mode == "gcm" else dec.finalize()
                if unpadder:
                    data = unpadder.update(data) + unpadder.finalize()
                fo.write(data)
            os.replace(tmp, dst)  # результат з'являється тільки після успішної перевірки
        except InvalidTag:
            raise IntegrityError("InvalidTag: дані або тег змінено")
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
    return header
