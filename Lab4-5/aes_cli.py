"""AES-Lab: консольний застосунок (CLI + інтерактивний режим shell)."""
import argparse, os, sys, time, getpass, csv, secrets, statistics, tracemalloc
from logger_setup import get_logger
from key_manager import KeyManager
from crypto_aes import MODES, IntegrityError, detect_mode

logger = get_logger()


def ask_password(args, confirm=False, prompt='Password: '):
    pw = getattr(args, 'password', None) or os.environ.get('AESLAB_PASSWORD')
    if pw:
        return pw
    pw = getpass.getpass(prompt)            # пароль не відображається і не потрапляє в історію bash
    if confirm and pw != getpass.getpass('Repeat password: '):
        sys.exit('Passwords do not match')
    return pw


def log(level, event, **fields):
    logger.log(level, event, extra={'extra': fields})


# ---------- операції з логуванням ----------
def do_encrypt(km, meta, ek, mk, mode, infile, outfile, aad=None):
    t0 = time.perf_counter()
    try:
        km.check_usable_for_encryption(meta)
        os.makedirs(os.path.dirname(outfile) or '.', exist_ok=True)
        taglen = MODES[mode]['encrypt'](infile, outfile, ek, mk, aad)
        km.inc_use(meta['key_id'])
        dt = time.perf_counter() - t0
        log(20, 'ENCRYPT_OK', mode=MODES[mode]['name'], key_id=meta['key_id'], infile=infile, outfile=outfile,
            size=os.path.getsize(infile), sec=round(dt, 4), taglen=taglen)
        print(f'OK: encrypted ({MODES[mode]["name"]}) in {dt:.3f}s -> {outfile}')
        return True
    except Exception as e:
        log(40, 'ENCRYPT_FAIL', mode=mode, infile=infile, error_type=e.__class__.__name__, error=str(e))
        print(f'ERROR: {e.__class__.__name__}: {e}')
        return False


def do_decrypt(meta, ek, mk, mode, infile, outfile, aad=None):
    t0 = time.perf_counter()
    try:
        file_mode = detect_mode(infile)
        os.makedirs(os.path.dirname(outfile) or '.', exist_ok=True)
        if mode and mode != file_mode:
            raise ValueError(f'Mode mismatch: requested {mode}, file is {file_mode}')
        MODES[file_mode]['decrypt'](infile, outfile, ek, mk, aad)
        dt = time.perf_counter() - t0
        log(20, 'DECRYPT_OK', mode=MODES[file_mode]['name'], key_id=meta['key_id'], infile=infile,
            outfile=outfile, sec=round(dt, 4))
        print(f'OK: decrypted ({MODES[file_mode]["name"]}) in {dt:.3f}s -> {outfile}')
        return True
    except IntegrityError as e:
        # Найважливіша подія безпеки: можлива підміна даних
        log(50, 'INTEGRITY_FAIL', mode=mode, key_id=meta['key_id'], infile=infile, error=str(e))
        print(f'SECURITY ALERT: {e}. Output was NOT written.')
        return False
    except Exception as e:
        log(40, 'DECRYPT_FAIL', mode=mode, infile=infile, error_type=e.__class__.__name__, error=str(e))
        print(f'ERROR: {e.__class__.__name__}: {e}')
        return False


# ---------- команди ----------
def cmd_key(args):
    km = KeyManager()
    try:
        if args.action == 'new':
            meta = km.new_key(args.label, ask_password(args, confirm=True))
            log(20, 'KEY_CREATED', label=meta['label'], key_id=meta['key_id'])
            print('CREATED', {k: v for k, v in meta.items() if k != 'verifier'})
        elif args.action == 'list':
            for k in km.list_keys():
                print(k)
        elif args.action == 'rotate':
            old = ask_password(args, prompt='Old password: ')
            new = getpass.getpass('New password: ')
            meta = km.rotate(args.label, old, new)
            log(30, 'KEY_ROTATED', label=args.label, new_key_id=meta['key_id'])
            print('ROTATED, new key_id =', meta['key_id'])
    except ValueError as e:
        log(40, 'KEY_FAIL', action=args.action, label=getattr(args, 'label', None), error=str(e))
        sys.exit(f'ERROR: {e}')


def _keys(args, km, key_id=None):
    try:
        return km.derive_keypair(args.label, ask_password(args), key_id)
    except ValueError as e:
        log(40, 'AUTH_FAIL', label=args.label, error=str(e))   # серія таких подій = підбір пароля
        sys.exit(f'ERROR: {e}')


def cmd_enc(args):
    km = KeyManager()
    meta, ek, mk = _keys(args, km)
    ok = do_encrypt(km, meta, ek, mk, args.mode, args.infile, args.outfile, args.aad.encode() if args.aad else None)
    sys.exit(0 if ok else 1)


def cmd_dec(args):
    km = KeyManager()
    meta, ek, mk = _keys(args, km, args.key_id)
    ok = do_decrypt(meta, ek, mk, args.mode, args.infile, args.outfile, args.aad.encode() if args.aad else None)
    sys.exit(0 if ok else 2)


def parse_size(s):
    s = s.lower()
    if s.endswith('mb'): return int(float(s[:-2]) * 1024 * 1024)
    if s.endswith('kb'): return int(float(s[:-2]) * 1024)
    return int(s)


def measure(fn):
    tracemalloc.start()
    c0, t0 = time.process_time(), time.perf_counter()
    fn()
    wall, cpu = time.perf_counter() - t0, time.process_time() - c0
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return wall, cpu, peak


def cmd_bench(args):
    km = KeyManager()
    meta, ek, mk = _keys(args, km)
    os.makedirs('outputs', exist_ok=True)
    rows = []
    for size in map(parse_size, args.sizes):
        src = f'outputs/bench_{size}.bin'
        if not os.path.exists(src):
            with open(src, 'wb') as f:
                f.write(secrets.token_bytes(size))
        for mode in args.modes:
            enc, out = f'{src}.{mode}.enc', f'{src}.{mode}.dec'
            r = {'e': [], 'd': [], 'ec': [], 'dc': [], 'em': [], 'dm': []}
            for _ in range(args.repeat):
                w, c, m = measure(lambda: MODES[mode]['encrypt'](src, enc, ek, mk))
                r['e'].append(w); r['ec'].append(c); r['em'].append(m)
                w, c, m = measure(lambda: MODES[mode]['decrypt'](enc, out, ek, mk))
                r['d'].append(w); r['dc'].append(c); r['dm'].append(m)
            ok = open(src, 'rb').read() == open(out, 'rb').read()
            mb = size / 1024 / 1024
            e, d = statistics.mean(r['e']), statistics.mean(r['d'])
            rows.append({'size_mb': round(mb, 3), 'mode': MODES[mode]['name'],
                         'enc_sec': round(e, 4), 'dec_sec': round(d, 4),
                         'enc_MBps': round(mb / e, 1), 'dec_MBps': round(mb / d, 1),
                         'enc_cpu_sec': round(statistics.mean(r['ec']), 4),
                         'dec_cpu_sec': round(statistics.mean(r['dc']), 4),
                         'peak_mem_enc_KB': round(max(r['em']) / 1024), 'peak_mem_dec_KB': round(max(r['dm']) / 1024),
                         'overhead_bytes': os.path.getsize(enc) - size, 'roundtrip_ok': ok})
            print(rows[-1])
    with open('outputs/bench.csv', 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys()); w.writeheader(); w.writerows(rows)
    cols = list(rows[0].keys())
    md = ['| ' + ' | '.join(cols) + ' |', '|' + '---|' * len(cols)]
    md += ['| ' + ' | '.join(str(r[c]) for c in cols) + ' |' for r in rows]
    with open('outputs/bench.md', 'w', encoding='utf-8') as f:
        f.write('\n'.join(md) + '\n')
    log(20, 'BENCH_DONE', sizes=args.sizes, modes=args.modes, repeat=args.repeat)
    print('Results -> outputs/bench.csv, outputs/bench.md')


def cmd_shell(args):
    """Інтерактивний режим: режим шифрування змінюється без перезапуску програми."""
    km = KeyManager()
    label = args.label or input('Key label: ').strip()
    args.label = label
    meta, ek, mk = _keys(args, km)
    mode = 'gcm'
    print(f'AES-Lab shell. Modes: {", ".join(MODES)}. Commands: mode <m>, enc IN OUT, dec IN OUT, keys, help, quit')
    while True:
        try:
            cmd = input(f'[{mode}]> ').strip().split()
        except (EOFError, KeyboardInterrupt):
            print(); break
        if not cmd:
            continue
        c = cmd[0]
        if c in ('quit', 'exit'):
            break
        elif c == 'help':
            print('mode cbc|gcm  — змінити режим;  enc IN OUT;  dec IN OUT (режим визначається з файлу);  keys')
        elif c == 'mode' and len(cmd) == 2 and cmd[1] in MODES:
            mode = cmd[1]
            log(20, 'MODE_CHANGED', mode=MODES[mode]['name'])
            print('mode ->', MODES[mode]['name'])
        elif c == 'enc' and len(cmd) == 3:
            do_encrypt(km, meta, ek, mk, mode, cmd[1], cmd[2])
        elif c == 'dec' and len(cmd) == 3:
            do_decrypt(meta, ek, mk, None, cmd[1], cmd[2])
        elif c == 'keys':
            for k in km.list_keys(): print(k)
        else:
            print('unknown command, type "help"')


def main():
    p = argparse.ArgumentParser(description='AES-Lab: file encryption with AES-CBC+HMAC / AES-GCM')
    sp = p.add_subparsers(dest='cmd', required=True)
    pw_help = 'краще не передавати в аргументах: буде запит getpass або змінна AESLAB_PASSWORD'

    pk = sp.add_parser('key', help='керування ключами')
    pksp = pk.add_subparsers(dest='action', required=True)
    for name in ('new', 'rotate'):
        x = pksp.add_parser(name); x.add_argument('--label', required=True); x.add_argument('--password', help=pw_help)
    pksp.add_parser('list')

    for name in ('enc', 'dec'):
        x = sp.add_parser(name)
        x.add_argument('--in', dest='infile', required=True)
        x.add_argument('--out', dest='outfile', required=True)
        x.add_argument('--mode', choices=list(MODES), required=(name == 'enc'),
                       help='для dec необов’язковий: режим читається з заголовка файлу')
        x.add_argument('--label', default='default')
        x.add_argument('--password', help=pw_help)
        x.add_argument('--aad', help='додаткові автентифіковані дані (GCM)')
        if name == 'dec':
            x.add_argument('--key-id', help='розшифрувати ротованим (retired) ключем')

    pb = sp.add_parser('bench')
    pb.add_argument('--sizes', nargs='+', default=['1KB', '1MB', '10MB', '100MB'])
    pb.add_argument('--modes', nargs='+', choices=list(MODES), default=list(MODES))
    pb.add_argument('--repeat', type=int, default=3)
    pb.add_argument('--label', default='default')
    pb.add_argument('--password', help=pw_help)

    ps = sp.add_parser('shell'); ps.add_argument('--label'); ps.add_argument('--password', help=pw_help)

    args = p.parse_args()
    {'key': cmd_key, 'enc': cmd_enc, 'dec': cmd_dec, 'bench': cmd_bench, 'shell': cmd_shell}[args.cmd](args)


if __name__ == '__main__':
    main()
