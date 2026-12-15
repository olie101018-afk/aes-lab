"""Імітація атак: псуємо заголовок, шифртекст, тег і обрізаємо файл."""
import os

from crypto_aes import IntegrityError, decrypt_file, encrypt_file, read_header
from logger_setup import log_event


def flip(data: bytes, i: int) -> bytes:
    out = bytearray(data)
    out[i] ^= 0x01
    return bytes(out)


def main():
    os.makedirs("outputs", exist_ok=True)
    master = os.urandom(32)
    src = "outputs/tamper_src.txt"
    with open(src, "w", encoding="utf-8") as f:
        f.write("Конфіденційні дані: сума переказу 100 грн\n" * 20)
    for mode in ("gcm", "cbc", "ctr"):
        enc = f"outputs/tamper_{mode}.enc"
        encrypt_file(src, enc, master, "demo", mode)
        with open(enc, "rb") as f:
            good = f.read()
        head_len = len(read_header(enc)[1])
        iv_pos = good.index(b'"iv":"') + 6
        attacks = {
            "змінено IV у заголовку": good[:iv_pos] + (b"1" if good[iv_pos:iv_pos + 1] == b"0" else b"0") + good[iv_pos + 1:],
            "змінено байт шифртексту": flip(good, head_len + 5),
            "змінено байт тегу": flip(good, len(good) - 1),
            "обрізано кінець файлу": good[:-10],
        }
        for name, data in attacks.items():
            bad = enc + ".tampered"
            with open(bad, "wb") as f:
                f.write(data)
            try:
                decrypt_file(bad, "outputs/tamper.dec", master)
                result = "НЕ ВИЯВЛЕНО"
            except IntegrityError as e:
                result = f"ВИЯВЛЕНО ({e})"
                log_event("tamper_detected", "ERROR", file=bad, mode=mode, attack=name, reason=str(e))
            print(f"{mode.upper():4} | {name:28} | {result}")


if __name__ == "__main__":
    main()
