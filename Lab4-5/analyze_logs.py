"""Аналіз журналу logs/aes.jsonl: статистика подій і виявлення підозрілої активності.

python analyze_logs.py [--log logs/aes.jsonl] [--threshold 3]
"""
import argparse, json
from collections import Counter, defaultdict


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--log', default='logs/aes.jsonl')
    ap.add_argument('--threshold', type=int, default=3, help='скільки збоїв вважати підозрілими')
    a = ap.parse_args()
    events = [json.loads(l) for l in open(a.log, encoding='utf-8') if l.strip()]
    by_event = Counter(e['event'] for e in events)
    by_level = Counter(e['level'] for e in events)
    print(f'Усього подій: {len(events)}')
    print('За рівнем :', dict(by_level))
    print('За типом  :', dict(by_event))

    alerts = []
    integ = [e for e in events if e['event'] == 'INTEGRITY_FAIL']
    files = Counter(e.get('infile') for e in integ)
    for f, n in files.items():
        alerts.append(f'[CRITICAL] {n} збій(ів) цілісності для файлу {f} — можлива підміна/пошкодження')
    auth = [e for e in events if e['event'] == 'AUTH_FAIL']
    per_label = Counter(e.get('label') for e in auth)
    for lbl, n in per_label.items():
        if n >= a.threshold:
            alerts.append(f'[HIGH] {n} невдалих спроб пароля для ключа "{lbl}" — можливий підбір пароля')
    uses = defaultdict(int)
    for e in events:
        if e['event'] == 'ENCRYPT_OK':
            uses[e.get('key_id')] += 1
    for kid, n in uses.items():
        print(f'Ключ {kid}: {n} шифрувань')
    print('\nСповіщення:' if alerts else '\nПідозрілої активності не виявлено.')
    for x in alerts:
        print(' ', x)


if __name__ == '__main__':
    main()
