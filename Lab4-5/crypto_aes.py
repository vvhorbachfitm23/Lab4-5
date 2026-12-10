"""AES-шифрування файлів: CBC+HMAC-SHA256 (Encrypt-then-MAC) та GCM.

Формат контейнера:
    MAGIC(4) | HDRLEN(2) | HEADER(JSON) | [IV(16) лише для CBC] | CIPHERTEXT | TAG
    TAG = HMAC-SHA256 (32 байти) для CBC або GCM-тег (16 байт) для GCM.
Заголовок автентифікується: у CBC входить у HMAC, у GCM передається як AAD.
"""
import os, json, struct
from dataclasses import dataclass
from typing import Optional
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, hashes, hmac as hmac_lib
from cryptography.exceptions import InvalidTag, InvalidSignature
from config import MAGIC, VERSION, NONCE_BYTES_GCM, IV_BYTES_CBC, CHUNK_SIZE


class IntegrityError(Exception):
    """Тег автентифікації / HMAC не збігся: дані підмінено або ключ невірний."""


@dataclass
class EncryptionParams:
    """Окремий інтерфейс налаштування параметрів шифрування."""
    mode: str = 'gcm'            # 'cbc' | 'gcm' (див. MODES нижче)
    block_bits: int = 128        # розмір блоку AES фіксований стандартом: 128 біт
    iv_bytes: Optional[int] = None   # None -> типове значення для режиму
    padding: str = 'pkcs7'       # для CBC: 'pkcs7'; GCM — потоковий, без паддингу
    aad: Optional[bytes] = None  # додаткові автентифіковані дані (GCM)

    def validate(self):
        if self.mode not in MODES:
            raise ValueError(f'Unknown mode {self.mode}; available: {list(MODES)}')
        if self.block_bits != 128:
            raise ValueError('AES block size is always 128 bits')
        if self.mode == 'cbc':
            self.iv_bytes = self.iv_bytes or IV_BYTES_CBC
            if self.iv_bytes != 16:
                raise ValueError('CBC IV must be 16 bytes')
            if self.padding != 'pkcs7':
                raise ValueError('Only PKCS7 padding is supported for CBC')
        if self.mode == 'gcm':
            self.iv_bytes = self.iv_bytes or NONCE_BYTES_GCM
            if self.iv_bytes < 12:
                raise ValueError('GCM nonce should be >= 12 bytes (96 bits recommended)')
        return self


def _pack_header(h: dict) -> bytes:
    blob = json.dumps(h, separators=(',', ':')).encode('utf-8')
    return MAGIC + struct.pack('>H', len(blob)) + blob


def read_header(fp):
    magic = fp.read(4)
    if magic != MAGIC:
        raise IntegrityError('Bad magic: not an AES-Lab container or header corrupted')
    try:
        (hdrlen,) = struct.unpack('>H', fp.read(2))
        raw = fp.read(hdrlen)
        hdr = json.loads(raw.decode('utf-8'))
    except Exception as e:
        raise IntegrityError(f'Header corrupted: {e.__class__.__name__}')
    return hdr, MAGIC + struct.pack('>H', hdrlen) + raw


def detect_mode(path: str) -> str:
    with open(path, 'rb') as f:
        hdr, _ = read_header(f)
    return {'CBC-HMAC': 'cbc', 'GCM': 'gcm'}[hdr['mode']]


# ---------------- CBC + HMAC ----------------
def encrypt_cbc_hmac(in_path, out_path, enc_key, mac_key, params: EncryptionParams = None):
    params = (params or EncryptionParams(mode='cbc')).validate()
    iv = os.urandom(params.iv_bytes)
    padder = padding.PKCS7(params.block_bits).padder()
    enc = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    header = _pack_header({"v": VERSION, "mode": "CBC-HMAC", "alg": "AES-256-CBC",
                           "pad": "PKCS7", "mac": "HMAC-SHA256"})
    mac = hmac_lib.HMAC(mac_key, hashes.SHA256())
    mac.update(header)
    mac.update(iv)
    with open(in_path, 'rb') as fi, open(out_path, 'wb') as fo:
        fo.write(header)
        fo.write(iv)
        while chunk := fi.read(CHUNK_SIZE):
            ct = enc.update(padder.update(chunk))
            fo.write(ct); mac.update(ct)
        ct = enc.update(padder.finalize()) + enc.finalize()
        fo.write(ct); mac.update(ct)
        tag = mac.finalize()
        fo.write(tag)
    return len(tag)


def decrypt_cbc_hmac(in_path, out_path, enc_key, mac_key, params: EncryptionParams = None):
    with open(in_path, 'rb') as fi:
        hdr, header = read_header(fi)
        if hdr.get('mode') != 'CBC-HMAC':
            raise ValueError(f"Wrong mode: file is {hdr.get('mode')}")
        iv = fi.read(IV_BYTES_CBC)
        data = fi.read()
    if len(data) < 32 + 16:
        raise IntegrityError('File truncated')
    tag, ciphertext = data[-32:], data[:-32]
    mac = hmac_lib.HMAC(mac_key, hashes.SHA256())
    mac.update(header); mac.update(iv); mac.update(ciphertext)
    try:
        mac.verify(tag)          # спочатку перевірка MAC, лише потім розшифрування
    except InvalidSignature:
        raise IntegrityError('HMAC mismatch: data tampered or wrong key/password')
    dec = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
    unpad = padding.PKCS7(128).unpadder()
    pt = unpad.update(dec.update(ciphertext) + dec.finalize()) + unpad.finalize()
    with open(out_path, 'wb') as fo:
        fo.write(pt)


# ---------------- GCM ----------------
def encrypt_gcm(in_path, out_path, enc_key, aad: Optional[bytes] = None, params: EncryptionParams = None):
    params = (params or EncryptionParams(mode='gcm', aad=aad)).validate()
    nonce = os.urandom(params.iv_bytes)
    header = _pack_header({"v": VERSION, "mode": "GCM", "nonce": nonce.hex(), "alg": "AES-256-GCM"})
    enc = Cipher(algorithms.AES(enc_key), modes.GCM(nonce)).encryptor()
    enc.authenticate_additional_data(header + (params.aad or b''))
    with open(in_path, 'rb') as fi, open(out_path, 'wb') as fo:
        fo.write(header)
        while chunk := fi.read(CHUNK_SIZE):
            fo.write(enc.update(chunk))
        fo.write(enc.finalize())
        fo.write(enc.tag)
    return len(enc.tag)


def decrypt_gcm(in_path, out_path, enc_key, aad: Optional[bytes] = None, params: EncryptionParams = None):
    with open(in_path, 'rb') as fi:
        hdr, header = read_header(fi)
        if hdr.get('mode') != 'GCM':
            raise ValueError(f"Wrong mode: file is {hdr.get('mode')}")
        nonce = bytes.fromhex(hdr['nonce'])
        data = fi.read()
    if len(data) < 16:
        raise IntegrityError('File truncated')
    tag, ciphertext = data[-16:], data[:-16]
    dec = Cipher(algorithms.AES(enc_key), modes.GCM(nonce, tag)).decryptor()
    dec.authenticate_additional_data(header + (aad or b''))
    try:
        pt = dec.update(ciphertext) + dec.finalize()   # finalize() перевіряє тег
    except InvalidTag:
        raise IntegrityError('GCM auth tag mismatch: data tampered or wrong key/password/AAD')
    with open(out_path, 'wb') as fo:
        fo.write(pt)


# Реєстр режимів — точка розширення: новий режим = нова пара функцій + запис тут.
MODES = {
    'cbc': {'name': 'CBC-HMAC', 'encrypt': lambda i, o, k, m, aad=None: encrypt_cbc_hmac(i, o, k, m),
            'decrypt': lambda i, o, k, m, aad=None: decrypt_cbc_hmac(i, o, k, m)},
    'gcm': {'name': 'GCM', 'encrypt': lambda i, o, k, m, aad=None: encrypt_gcm(i, o, k, aad),
            'decrypt': lambda i, o, k, m, aad=None: decrypt_gcm(i, o, k, aad)},
}
