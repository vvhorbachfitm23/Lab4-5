"""Керування ключами: PBKDF2-HMAC-SHA256, випадковий salt, контроль довжини,
заборона повторного використання, життєвий цикл (active -> retired).

У keystore.json зберігаються ЛИШЕ метадані (salt, кількість ітерацій, key_id).
Сам ключ щоразу виводиться з пароля і ніколи не записується на диск.
"""
import os, json, time, hashlib, hmac
from typing import Dict
from config import KEYSTORE_PATH, ITERATIONS, AES_KEY_BYTES, HMAC_KEY_BYTES, MAX_KEY_USES, MIN_PASSWORD_LEN
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

SALT_BYTES = 16


class KeyManager:
    def __init__(self, path=KEYSTORE_PATH):
        self.path = path
        self.db = {"keys": []}
        if os.path.exists(path):
            with open(path, 'r', encoding='utf-8') as f:
                self.db = json.load(f)

    def save(self):
        tmp = self.path + '.tmp'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # лише власник
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(self.db, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)

    @staticmethod
    def _derive(password: bytes, salt: bytes, length: int, iterations: int) -> bytes:
        if length != AES_KEY_BYTES + HMAC_KEY_BYTES:
            raise ValueError('Unexpected key length')
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=length, salt=salt, iterations=iterations)
        return kdf.derive(password)

    @staticmethod
    def _verifier(enc_key: bytes) -> str:
        # Перевіряльник пароля: не розкриває ключ, але дозволяє відрізнити невірний пароль
        return hashlib.sha256(b'verify' + enc_key).hexdigest()

    def new_key(self, label: str, password: str, iterations: int = ITERATIONS) -> Dict:
        if len(password) < MIN_PASSWORD_LEN:
            raise ValueError(f'Password must be at least {MIN_PASSWORD_LEN} characters')
        if any(k['label'] == label and k['status'] == 'active' for k in self.db['keys']):
            raise ValueError(f'Active key "{label}" already exists; use "key rotate"')
        salt = os.urandom(SALT_BYTES)
        if any(k['salt'] == salt.hex() for k in self.db['keys']):
            raise ValueError('Salt collision (should never happen)')
        km = self._derive(password.encode(), salt, AES_KEY_BYTES + HMAC_KEY_BYTES, iterations)
        enc_key = km[:AES_KEY_BYTES]
        assert len(enc_key) == 32 and len(km[AES_KEY_BYTES:]) == 32
        key_id = hashlib.sha256(b'id' + enc_key).hexdigest()[:16]
        if any(k['key_id'] == key_id for k in self.db['keys']):
            raise ValueError('Key reuse prohibited: identical key material detected')
        meta = {"label": label, "key_id": key_id, "salt": salt.hex(), "iterations": iterations,
                "kdf": "PBKDF2-HMAC-SHA256", "key_bits": AES_KEY_BYTES * 8,
                "verifier": self._verifier(enc_key), "status": "active",
                "created_at": int(time.time()), "uses": 0, "max_uses": MAX_KEY_USES}
        self.db['keys'].append(meta)
        self.save()
        return meta

    def list_keys(self):
        return [{k: v for k, v in m.items() if k != 'verifier'} for m in self.db['keys']]

    def _active(self, label):
        meta = next((k for k in self.db['keys'] if k['label'] == label and k['status'] == 'active'), None)
        if not meta:
            raise ValueError(f'No active key with label "{label}"')
        return meta

    def derive_keypair(self, label: str, password: str, key_id: str = None):
        """key_id дозволяє розшифрувати старий файл ключем зі статусом retired."""
        if key_id:
            meta = next((k for k in self.db['keys'] if k['key_id'] == key_id), None)
            if not meta:
                raise ValueError(f'Key id {key_id} not found')
        else:
            meta = self._active(label)
        km = self._derive(password.encode(), bytes.fromhex(meta['salt']),
                          AES_KEY_BYTES + HMAC_KEY_BYTES, meta['iterations'])
        if not hmac.compare_digest(self._verifier(km[:AES_KEY_BYTES]), meta['verifier']):
            raise ValueError('Wrong password for this key')
        return meta, km[:AES_KEY_BYTES], km[AES_KEY_BYTES:]

    def check_usable_for_encryption(self, meta):
        if meta['status'] != 'active':
            raise ValueError('Key is retired: allowed only for decryption')
        if meta['uses'] >= meta['max_uses']:
            raise ValueError('Key reached max uses; rotate it ("key rotate")')

    def inc_use(self, key_id: str):
        for k in self.db['keys']:
            if k['key_id'] == key_id:
                k['uses'] += 1
        self.save()

    def rotate(self, label: str, old_password: str, new_password: str) -> Dict:
        old = self.derive_keypair(label, old_password)[0]
        if new_password == old_password:
            raise ValueError('New password must differ from the old one')
        old['status'] = 'retired'
        old['retired_at'] = int(time.time())
        self.save()
        return self.new_key(label, new_password)
