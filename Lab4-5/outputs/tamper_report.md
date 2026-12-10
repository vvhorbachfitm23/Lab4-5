| Режим | Атака | Результат | Вихідний файл записано |
|---|---|---|---|
| CBC-HMAC | 1 біт у шифртексті (початок) | виявлено ✅ (HMAC mismatch) | ні |
| CBC-HMAC | 1 біт у шифртексті (середина) | виявлено ✅ (HMAC mismatch) | ні |
| CBC-HMAC | 1 біт у тезі/HMAC | виявлено ✅ (HMAC mismatch) | ні |
| CBC-HMAC | Заміна тегу нулями | виявлено ✅ (HMAC mismatch) | ні |
| CBC-HMAC | Обрізання файлу (−1 блок) | виявлено ✅ (HMAC mismatch) | ні |
| CBC-HMAC | Пошкодження заголовка (IV/nonce) | виявлено ✅ (HMAC mismatch) | ні |
| CBC-HMAC | Дописування байтів у кінець | виявлено ✅ (HMAC mismatch) | ні |
| GCM | 1 біт у шифртексті (початок) | виявлено ✅ (GCM auth tag mismatch) | ні |
| GCM | 1 біт у шифртексті (середина) | виявлено ✅ (GCM auth tag mismatch) | ні |
| GCM | 1 біт у тезі/HMAC | виявлено ✅ (GCM auth tag mismatch) | ні |
| GCM | Заміна тегу нулями | виявлено ✅ (GCM auth tag mismatch) | ні |
| GCM | Обрізання файлу (−1 блок) | виявлено ✅ (GCM auth tag mismatch) | ні |
| GCM | Пошкодження заголовка (IV/nonce) | виявлено ✅ (GCM auth tag mismatch) | ні |
| GCM | Дописування байтів у кінець | виявлено ✅ (GCM auth tag mismatch) | ні |
| CBC без MAC | Bit-flipping через IV | НЕ ВИЯВЛЕНО ❌: `PAY 0100 UAH TO ALIC` → `PAY 9900 UAH TO ALIC` | так |
