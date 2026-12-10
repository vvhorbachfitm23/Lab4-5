# ЛР №4-5. Симетричне шифрування з використанням AES

Криптомодуль на Python: PBKDF2-ключі, AES-256-CBC+HMAC та AES-256-GCM, консольний застосунок
з інтерактивним режимом, бенчмарк, JSON-журналювання та демонстрація атак підміни.

| Завдання | Де реалізовано | Документація |
|---|---|---|
| 1. Ключі, PBKDF2, salt, життєвий цикл | `key_manager.py` | [docs/KEYS.md](docs/KEYS.md) |
| 2. Режими CBC/GCM, параметри, MAC/тег | `crypto_aes.py` (`EncryptionParams`, `MODES`) | [docs/REPORT.md](docs/REPORT.md) |
| 3. Швидкодія та ресурси | `aes_cli.py bench` → `outputs/bench.md` | [docs/REPORT.md](docs/REPORT.md#завдання-3-продуктивність) |
| 4. Тестовий застосунок | `aes_cli.py` (enc/dec/shell) | нижче |
| 5. Журналювання | `logger_setup.py`, `analyze_logs.py` | [docs/REPORT.md](docs/REPORT.md#завдання-5-журналювання) |
| 6. Імітація підміни | `tamper_demo.py` → `outputs/tamper_report.md` | [docs/REPORT.md](docs/REPORT.md#завдання-6-імітація-підміни) |

## Встановлення (Ubuntu 22.04 / 24.04)
```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip git jq
git clone https://github.com/<ваш-логін>/aes-lab.git && cd aes-lab
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest -q                       # 18 тестів мають пройти
```

## Використання
```bash
# 1) ключ (пароль запитується прихованим вводом)
python3 aes_cli.py key new --label default
python3 aes_cli.py key list

# 2) шифрування / дешифрування
python3 aes_cli.py enc --in data/sample.txt --out outputs/sample.gcm.enc --mode gcm
python3 aes_cli.py enc --in data/sample.txt --out outputs/sample.cbc.enc --mode cbc
python3 aes_cli.py dec --in outputs/sample.gcm.enc --out outputs/sample.dec   # режим визначається з файлу
diff data/sample.txt outputs/sample.dec && echo "Файли однакові"

# 3) інтерактивний режим: зміна режиму без перезапуску
python3 aes_cli.py shell --label default
#   [gcm]> mode cbc
#   [cbc]> enc data/sample.txt outputs/a.enc
#   [cbc]> dec outputs/a.enc outputs/a.dec
#   [cbc]> quit

# 4) бенчмарк
python3 aes_cli.py bench --sizes 1KB 1MB 10MB 100MB --repeat 3

# 5) демонстрація атак підміни
python3 tamper_demo.py

# 6) аналіз журналу
python3 analyze_logs.py
```
Щоб не вводити пароль щоразу (лише для демонстрації): `export AESLAB_PASSWORD='...'`.

## Формат зашифрованого файлу
`MAGIC "ALAB" | довжина заголовка (2 байти) | JSON-заголовок | [IV, лише CBC] | шифртекст | тег (16 Б GCM / 32 Б HMAC)`

## Попередження
Навчальний проєкт. Не використовуйте його в продакшні без аудиту.
