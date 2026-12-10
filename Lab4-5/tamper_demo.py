"""Імітація атак на зашифрований файл і перевірка, чи виявляє їх модуль.

Запуск:  python tamper_demo.py --label default
(пароль запитується через getpass або береться з AESLAB_PASSWORD)
Результат: таблиця в консолі + outputs/tamper_report.md
"""
import argparse, os, getpass, shutil
from key_manager import KeyManager
from crypto_aes import MODES, IntegrityError, read_header
from logger_setup import get_logger

logger = get_logger()


def flip(data: bytearray, i: int):
    data[i] ^= 0x01


def attacks(path):
    """Повертає список (назва, функція_модифікації(bytearray)->bytearray)."""
    with open(path, 'rb') as f:
        _, header = read_header(f)
    h = len(header)
    return [
        ('1 біт у шифртексті (початок)', lambda d: (flip(d, h + 20), d)[1]),
        ('1 біт у шифртексті (середина)', lambda d: (flip(d, (h + len(d)) // 2), d)[1]),
        ('1 біт у тезі/HMAC', lambda d: (flip(d, len(d) - 1), d)[1]),
        ('Заміна тегу нулями', lambda d: d[:-16] + bytearray(16)),
        ('Обрізання файлу (−1 блок)', lambda d: d[:-32] + d[-16:]),
        ('Пошкодження заголовка (IV/nonce)', lambda d: (flip(d, h - 3), d)[1]),
        ('Дописування байтів у кінець', lambda d: d + b'\x00' * 16),
    ]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--label', default='default')
    ap.add_argument('--size', type=int, default=4096)
    args = ap.parse_args()
    pw = os.environ.get('AESLAB_PASSWORD') or getpass.getpass('Password: ')
    meta, ek, mk = KeyManager().derive_keypair(args.label, pw)
    os.makedirs('outputs/tamper', exist_ok=True)
    src = 'outputs/tamper/plain.bin'
    with open(src, 'wb') as f:
        f.write(os.urandom(args.size))

    rows = []
    for mode, m in MODES.items():
        enc = f'outputs/tamper/plain.{mode}.enc'
        m['encrypt'](src, enc, ek, mk)
        for name, mod in attacks(enc):
            data = bytearray(open(enc, 'rb').read())
            bad = f'outputs/tamper/{mode}.tampered'
            with open(bad, 'wb') as f:
                f.write(mod(data))
            out = f'outputs/tamper/{mode}.out'
            if os.path.exists(out):
                os.remove(out)
            try:
                m['decrypt'](bad, out, ek, mk)
                result = 'НЕ ВИЯВЛЕНО ❌'
            except IntegrityError as e:
                result = f'виявлено ✅ ({str(e).split(":")[0]})'
                logger.critical('INTEGRITY_FAIL', extra={'extra': {'mode': m['name'], 'infile': bad,
                                'attack': name, 'key_id': meta['key_id'], 'error': str(e)}})
            except Exception as e:
                result = f'виявлено ✅ ({e.__class__.__name__})'
            written = 'так' if os.path.exists(out) else 'ні'
            rows.append((m['name'], name, result, written))
            print(f'{m["name"]:9} | {name:34} | {result:45} | вихід записано: {written}')

    # Додатково: неавтентифікований CBC (без HMAC) — показує, чому MAC обов'язковий
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding
    iv = os.urandom(16)
    msg = b'PAY 0100 UAH TO ALICE...........'
    p = padding.PKCS7(128).padder(); pt = p.update(msg) + p.finalize()
    e = Cipher(algorithms.AES(ek), modes.CBC(iv)).encryptor(); ct = e.update(pt) + e.finalize()
    iv2 = bytearray(iv)
    for i, (a, b) in enumerate(zip(b'0100', b'9900')):
        iv2[4 + i] ^= a ^ b          # bit-flipping атака через IV
    d = Cipher(algorithms.AES(ek), modes.CBC(bytes(iv2))).decryptor()
    u = padding.PKCS7(128).unpadder()
    forged = u.update(d.update(ct) + d.finalize()) + u.finalize()
    print(f'\nCBC без MAC: оригінал {msg[:20]!r} -> після підміни IV {forged[:20]!r} (НЕ виявлено!)')

    with open('outputs/tamper_report.md', 'w', encoding='utf-8') as f:
        f.write('| Режим | Атака | Результат | Вихідний файл записано |\n|---|---|---|---|\n')
        for r in rows:
            f.write('| ' + ' | '.join(r) + ' |\n')
        f.write(f'| CBC без MAC | Bit-flipping через IV | НЕ ВИЯВЛЕНО ❌: `{msg[:20].decode()}` → '
                f'`{forged[:20].decode(errors="replace")}` | так |\n')
    print('Report -> outputs/tamper_report.md')


if __name__ == '__main__':
    main()
