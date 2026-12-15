"""Час, швидкість, процесорний час і піковий обсяг пам'яті для кожного режиму."""
import csv
import os
import statistics
import time
import tracemalloc

from crypto_aes import decrypt_file, encrypt_file


def measure(func):
    wall, cpu = time.perf_counter(), time.process_time()
    func()
    return time.perf_counter() - wall, time.process_time() - cpu


def peak_mb(func):
    tracemalloc.start()
    func()
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return peak / 1024 / 1024


def run_bench(sizes, repeat):
    os.makedirs("data", exist_ok=True)
    os.makedirs("outputs", exist_ok=True)
    master, rows = os.urandom(32), []  # випадковий ключ: вимірюємо AES, а не PBKDF2
    for mb in sizes:
        src, enc, dec = f"data/bench_{mb}.bin", f"data/bench_{mb}.enc", f"data/bench_{mb}.dec"
        with open(src, "wb") as f:
            for _ in range(mb):
                f.write(os.urandom(1024 * 1024))
        for mode in ("cbc", "gcm", "ctr"):
            e = lambda: encrypt_file(src, enc, master, "bench", mode)
            d = lambda: decrypt_file(enc, dec, master)
            et = [measure(e) for _ in range(repeat)]
            dt = [measure(d) for _ in range(repeat)]
            es, ds = statistics.mean(x[0] for x in et), statistics.mean(x[0] for x in dt)
            rows.append([mb, mode.upper(), f"{es:.3f}", f"{ds:.3f}", f"{mb / es:.0f}", f"{mb / ds:.0f}",
                         f"{statistics.mean(x[1] for x in et):.3f}", f"{max(peak_mb(e), peak_mb(d)):.1f}"])
            print(f"готово: {mb} МБ, {mode.upper()}")
        for path in (src, enc, dec):
            os.remove(path)
    head = ["Розмір, МБ", "Режим", "Шифр., с", "Дешифр., с", "Шифр., МБ/с", "Дешифр., МБ/с", "CPU, с", "Пам'ять, МБ"]
    with open("outputs/bench.csv", "w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows([head] + rows)
    lines = ["| " + " | ".join(map(str, r)) + " |" for r in [head, ["---"] * len(head)] + rows]
    with open("outputs/bench.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))
