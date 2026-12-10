import os, sys, pytest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
config.ITERATIONS = 1000  # швидше для тестів
from key_manager import KeyManager
from crypto_aes import MODES, IntegrityError, EncryptionParams


@pytest.fixture
def keys(tmp_path):
    km = KeyManager(str(tmp_path / 'ks.json'))
    km.new_key('t', 'password123', iterations=1000)
    meta, ek, mk = km.derive_keypair('t', 'password123')
    return km, ek, mk


@pytest.mark.parametrize('mode', list(MODES))
@pytest.mark.parametrize('size', [0, 1, 15, 16, 17, 1024 * 1024 + 3])
def test_roundtrip(tmp_path, keys, mode, size):
    _, ek, mk = keys
    src, enc, out = tmp_path / 'a', tmp_path / 'b', tmp_path / 'c'
    src.write_bytes(os.urandom(size))
    MODES[mode]['encrypt'](str(src), str(enc), ek, mk)
    MODES[mode]['decrypt'](str(enc), str(out), ek, mk)
    assert out.read_bytes() == src.read_bytes()


@pytest.mark.parametrize('mode', list(MODES))
def test_tamper_detected(tmp_path, keys, mode):
    _, ek, mk = keys
    src, enc, out = tmp_path / 'a', tmp_path / 'b', tmp_path / 'c'
    src.write_bytes(b'secret' * 100)
    MODES[mode]['encrypt'](str(src), str(enc), ek, mk)
    d = bytearray(enc.read_bytes()); d[-20] ^= 1; enc.write_bytes(d)
    with pytest.raises(IntegrityError):
        MODES[mode]['decrypt'](str(enc), str(out), ek, mk)
    assert not out.exists()


def test_same_plaintext_different_ciphertext(tmp_path, keys):
    _, ek, mk = keys
    src = tmp_path / 'a'; src.write_bytes(b'x' * 100)
    for mode in MODES:
        MODES[mode]['encrypt'](str(src), str(tmp_path / '1'), ek, mk)
        MODES[mode]['encrypt'](str(src), str(tmp_path / '2'), ek, mk)
        assert (tmp_path / '1').read_bytes() != (tmp_path / '2').read_bytes()


def test_wrong_password(keys):
    km, _, _ = keys
    with pytest.raises(ValueError):
        km.derive_keypair('t', 'wrongpass')


def test_salt_unique_and_rotation(keys):
    km, _, _ = keys
    new = km.rotate('t', 'password123', 'another-pass')
    salts = [k['salt'] for k in km.db['keys']]
    assert len(set(salts)) == len(salts)
    assert km.db['keys'][0]['status'] == 'retired' and new['status'] == 'active'


def test_params_validation():
    with pytest.raises(ValueError):
        EncryptionParams(mode='cbc', iv_bytes=8).validate()
    with pytest.raises(ValueError):
        EncryptionParams(block_bits=256).validate()
    assert EncryptionParams(mode='gcm').validate().iv_bytes == 12
