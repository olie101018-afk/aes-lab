# Симетричне шифрування з використанням AES
AES-GCM, AES-CBC+HMAC, AES-CTR+HMAC; PBKDF2 (310 000 ітерацій) + HKDF (окремий ключ на кожен файл).

## Запуск
    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt
    python aes_cli.py key new --label default
    python aes_cli.py enc --in data/sample.txt --out outputs/sample.enc --mode gcm --label default
    python aes_cli.py dec --in outputs/sample.enc --out outputs/sample.dec
    python aes_cli.py shell --label default    # зміна режиму без перезапуску
    python aes_cli.py bench                    # outputs/bench.md, bench.csv
    python tamper_demo.py
    python aes_cli.py logs
    python -m unittest -v

## Формат файлу
`ALAB | довжина заголовка (2 байти) | JSON-заголовок | шифртекст | тег/HMAC`

## Життєвий цикл ключа
1. Створення: пароль від 12 символів, випадковий salt 16 байт, PBKDF2-HMAC-SHA256.
2. Використання: для кожного файлу HKDF з новим salt дає окремі ключі шифрування та MAC; IV випадковий.
3. Ротація: після 1000 шифрувань або 90 днів шифрування блокується.
4. Відкликання: `key revoke --id ...` забороняє нові шифрування; розшифрування старих файлів лишається можливим.

`keystore.json` містить тільки метадані (і контрольне значення пароля), тому в репозиторій не додається.

## Аналіз логів
`logs/aes.jsonl`, один JSON-запис на рядок. Інцидентом вважати: будь-яку помилку тегу/HMAC; 3 і більше невдач
з одним файлом; серію неправильних паролів; використання відкликаного ключа.
