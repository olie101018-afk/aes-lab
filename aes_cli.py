"""Консольний застосунок: ключі, шифрування, розшифрування, бенчмарк, аналіз логів."""
import argparse
import getpass
import os
import shlex
import time

from benchmark import run_bench
from config import KEY_SIZES
from crypto_aes import MODES, PADDINGS, IntegrityError, decrypt_file, encrypt_file, read_header
from key_manager import KeyError_, KeyManager
from log_analyzer import analyze
from logger_setup import log_event


def ask_password(confirm=False):
    password = getpass.getpass("Пароль (символи не відображаються): ")
    if confirm and getpass.getpass("Повторіть пароль: ") != password:
        raise KeyError_("Паролі не збігаються")
    return password


def do_encrypt(km, meta, master, src, dst, mode, bits, pad):
    km.ensure_can_encrypt(meta)
    size, t0 = os.path.getsize(src), time.perf_counter()
    log_event("enc_start", file=src, mode=mode, bits=bits, size=size, key_id=meta["key_id"])
    encrypt_file(src, dst, master, meta["key_id"], mode, bits, pad)
    sec = time.perf_counter() - t0
    km.inc_use(meta)
    log_event("enc_ok", file=dst, mode=mode, size=size, sec=round(sec, 4), key_id=meta["key_id"])
    print(f"OK: зашифровано ({mode.upper()}, AES-{bits}) -> {dst}, {sec:.3f} с")


def do_decrypt(master, src, dst):
    header, _ = read_header(src)
    t0 = time.perf_counter()
    log_event("dec_start", file=src, mode=header["mode"], key_id=header["kid"])
    decrypt_file(src, dst, master)
    sec = time.perf_counter() - t0
    log_event("dec_ok", file=src, mode=header["mode"], sec=round(sec, 4), tag_valid=True)
    print(f"OK: тег дійсний, розшифровано -> {dst}, {sec:.3f} с")


def shell(km, label):
    meta = km.find(label=label)
    master = km.unlock(meta, ask_password())
    mode, bits, pad = "gcm", 256, "pkcs7"
    print("Команди: mode gcm|cbc|ctr, bits 128|192|256, pad pkcs7|ansix923, params, "
          "enc ФАЙЛ РЕЗУЛЬТАТ, dec ФАЙЛ РЕЗУЛЬТАТ, quit")
    while True:
        try:
            cmd = shlex.split(input(f"[{mode}-{bits}]> "))
        except (EOFError, KeyboardInterrupt):
            break
        try:
            match cmd:
                case ["quit" | "exit"]:
                    break
                case ["mode", m] if m in MODES:
                    mode = m
                case ["bits", b] if b in map(str, KEY_SIZES):
                    bits = int(b)
                case ["pad", p] if p in PADDINGS:
                    pad = p
                case ["params"]:
                    print(f"режим={mode}, ключ={bits} біт, блок=128 біт (фіксований в AES), "
                          f"IV={MODES[mode][1]} байт (випадковий), паддинг={pad if mode == 'cbc' else 'не потрібен'}")
                case ["enc", src, dst]:
                    do_encrypt(km, meta, master, src, dst, mode, bits, pad)
                case ["dec", src, dst]:
                    do_decrypt(master, src, dst)
                case []:
                    pass
                case _:
                    print("Невідома команда")
        except (IntegrityError, KeyError_, OSError) as e:
            log_event("error", "ERROR", command=cmd[0], file=cmd[1], reason=str(e))
            print("ПОМИЛКА:", e)


def main():
    p = argparse.ArgumentParser(description="AES-lab")
    sub = p.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("key").add_subparsers(dest="action", required=True)
    k.add_parser("new").add_argument("--label", required=True)
    k.add_parser("list")
    k.add_parser("revoke").add_argument("--id", required=True)
    for name in ("enc", "dec"):
        s = sub.add_parser(name)
        s.add_argument("--in", dest="src", required=True)
        s.add_argument("--out", dest="dst", required=True)
        if name == "enc":
            s.add_argument("--label", required=True)
            s.add_argument("--mode", choices=MODES, default="gcm")
            s.add_argument("--bits", type=int, choices=KEY_SIZES, default=256)
            s.add_argument("--pad", choices=PADDINGS, default="pkcs7")
    sub.add_parser("shell").add_argument("--label", required=True)
    b = sub.add_parser("bench")
    b.add_argument("--sizes", type=int, nargs="+", default=[1, 10, 100], help="розміри в МБ")
    b.add_argument("--repeat", type=int, default=3)
    sub.add_parser("logs")
    a = p.parse_args()
    km = KeyManager()
    try:
        if a.cmd == "key" and a.action == "new":
            meta = km.new_key(a.label, ask_password(confirm=True))
            log_event("key_created", key_id=meta["key_id"], label=a.label)
            print(f"Створено ключ: label={a.label}, key_id={meta['key_id']}")
        elif a.cmd == "key" and a.action == "list":
            for m in km.db["keys"]:
                print(f"{m['key_id']}  label={m['label']}  uses={m['uses']}  revoked={m['revoked']}")
        elif a.cmd == "key":
            km.revoke(a.id)
            log_event("key_revoked", "WARNING", key_id=a.id)
            print("Ключ відкликано")
        elif a.cmd == "enc":
            meta = km.find(label=a.label)
            do_encrypt(km, meta, km.unlock(meta, ask_password()), a.src, a.dst, a.mode, a.bits, a.pad)
        elif a.cmd == "dec":
            meta = km.find(key_id=read_header(a.src)[0]["kid"])
            do_decrypt(km.unlock(meta, ask_password()), a.src, a.dst)
        elif a.cmd == "shell":
            shell(km, a.label)
        elif a.cmd == "bench":
            run_bench(a.sizes, a.repeat)
        else:
            analyze()
    except (IntegrityError, KeyError_, OSError) as e:
        log_event("error", "ERROR", command=a.cmd, file=getattr(a, "src", None), reason=str(e))
        print("ПОМИЛКА:", e)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
