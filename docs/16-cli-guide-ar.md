# 16. دليل واجهة الأوامر — أمر `zyracrypt` (النسخة العربية)

> 🌐 هذه الترجمة العربية للدليل الرسمي [16-cli-guide.md](16-cli-guide.md) —
> النسخة الإنجليزية هي المرجع الأصلي وتُحدَّث أولًا.

أداة `zyracrypt` لسطر الأوامر تأتي مع الحزمة نفسها — لا شيء إضافي للتثبيت.
تتيح لك التشفير وفك التشفير وتوليد المفاتيح وكلمات المرور وحساب بصمات
الملفات وفحص تثبيتك دون كتابة أي كود بايثون.

**المتطلب السابق:** `pip install zyracrypt` (بايثون 3.10+). تحقق بـ:

```console
$ zyracrypt --version
zyracrypt 2.9.0
```

---

## جدول المحتويات

1. [الاصطلاحات العامة](#الاصطلاحات-العامة)
2. [encrypt — تشفير ملف](#encrypt--تشفير-ملف)
3. [decrypt — فك تشفير ملف](#decrypt--فك-تشفير-ملف)
4. [encrypt-text / decrypt-text](#encrypt-text--decrypt-text)
5. [keygen — توليد مفتاح](#keygen--توليد-مفتاح)
6. [generate-password](#generate-password)
7. [hash — بصمات الملفات](#hash--بصمات-الملفات)
8. [benchmark — إنتاجية التشفير](#benchmark--إنتاجية-التشفير)
9. [info — القدرات](#info--القدرات)
10. [doctor — تشخيص البيئة](#doctor--تشخيص-البيئة)
11. [أكواد الخروج](#أكواد-الخروج)
12. [وصفات للسكربتات](#وصفات-للسكربتات)
13. [حل مشاكل واجهة الأوامر](#حل-مشاكل-واجهة-الأوامر)

---

## الاصطلاحات العامة

- **كلمات المرور:** مرّرها بـ `-p/--password` (بين علامتي اقتباس!) أو مرّرها
  على stdin بـ `--password-stdin`، أو اتركهما — فيطلبها الأمر إدخالًا مخفيًا
  (لا تكتب كلمات المرور في سجل الأوامر أبدًا).
- **مخرجات تشفير الملفات:** الافتراضي `<name>.zc`؛ خصّصه بـ `--out/-o`.
- **مخرجات تشفير النصوص:** base64 على المخرج القياسي — آمن للصق في ملفات
  الإعداد.
- **لا شيء يُحذف:** التشفير يترك الملف الأصلي سليمًا لم يمسه شيء.

## encrypt — تشفير ملف

```console
$ zyracrypt encrypt secret.pdf -p "my strong password"
Encrypted -> secret.pdf.zc
```

| الخيار | المعنى | الافتراضي |
|---|---|---|
| `file` | مسار الملف المراد تشفيره | مطلوب |
| `-p, --password` | كلمة المرور (أو الطلب التفاعلي) | طلب تفاعلي |
| `--password-stdin` | قراءة كلمة المرور من السطر الأول في stdin | معطّل |
| `-o, --out` | مسار الإخراج | `<file>.zc` |

حاوية `.zc` هي نص مشفر AES-256-GCM مع ملح scrypt وnonce عشوائيين — راجع
[دليل SimpleCrypt العربي](17-simplecrypt-guide-ar.md) لتخطيط البايتات الدقيق.

### طرق إدخال كلمة المرور (ولماذا وُجد `--password-stdin`)

الخيار `-p` مريح لكن كلمة المرور تنتهي في سجل أوامر الصدفة وفي قائمة
العمليات (`ps aux` يعرضها لكل مستخدم على الجهاز). ثلاث بدائل آمنة بترتيب
الأفضلية:

```console
# 1. الطلب التفاعلي (إدخال مخفي، يتطلب طرفية)
$ zyracrypt encrypt secret.pdf
Password: ********

# 2. تمرير كلمة المرور على stdin — يعمل بلا طرفية (السكربتات، CI)
$ printf 'my strong password\n' | zyracrypt encrypt secret.pdf --password-stdin
Encrypted -> secret.pdf.zc

# 3. قراءتها من ملف دون طباعتها في سطر الأمر
$ zyracrypt encrypt secret.pdf --password-stdin < "$PW_FILE"
```

يستخدم `--password-stdin` **السطر الأول فقط** من stdin (تُحذف نهاية السطر
CR/LF ويُتجاهل الباقي) ولا يجمع بينه وبين `-p` — الجمع خطأ استخدام (رمز خروج
2)، وكذلك السطر الفارغ.

## decrypt — فك تشفير ملف

```console
$ zyracrypt decrypt secret.pdf.zc -p "my strong password"
Decrypted -> secret.pdf
```

الإخراج الافتراضي: اسم الملف المُدخل دون اللاحقة `.zc` (أو مع إضافة
`.decrypted` إن لم توجد لاحقة). كلمة المرور الخاطئة تفشل برمز خروج 1 —
البيانات لا تُخمَّن أبدًا.

## encrypt-text / decrypt-text

```console
$ BLOB=$(zyracrypt encrypt-text "hello" -p "pw")
$ echo "$BLOB"
WkMxAQIcK0f...base64...
$ zyracrypt decrypt-text "$BLOB" -p "pw"
hello
```

## keygen — توليد مفتاح

```console
$ zyracrypt keygen                    # 32 بايت، hex
9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
$ zyracrypt keygen --bytes 16 --base64
y5C8h1l2P9q0R3s6T9w2Z5A8==
```

## generate-password

```console
$ zyracrypt generate-password --length 32
mSsjvsD_G1VqclSly6p8T7w2xZ4n6r8v
```

الحروف تأتي من أبجدية آمنة للروابط (A–Z a–z 0–9 `-` `_`)، فكلمة المرور
آمنة في الروابط ومعظم ملفات الإعداد.

## hash — بصمات الملفات

```console
$ zyracrypt hash data.bin                       # sha256
$ zyracrypt hash data.bin --algo sha512
$ zyracrypt hash data.bin --algo blake2b
```

الخوارزميات: `sha256 sha512 sha384 sha1 md5 blake2b blake2s`. صيغة الإخراج
بأسلوب `shasum` الكلاسيكي: `البصمة  اسم-الملف`.

## info — القدرات

```console
$ zyracrypt info
ZyraCrypt v2.2.0
  Python         : 3.12.16
  cryptography   : 51.0.0
  Encryption     : AES-256-GCM, ChaCha20-Poly1305, RSA, ECDSA, ECDH
  KDFs           : scrypt, Argon2id, PBKDF2
  PQC (optional) : Kyber KEM, Dilithium signatures
  ...
```

استخدمه في تقارير الأخطاء — يحتوي بالضبط ما يطلبه المطوّرون من معلومات.

## benchmark — إنتاجية التشفير

يقيس الإنتاجية الفعلية لخوارزميتي AES-256-GCM وChaCha20-Poly1305 **على
جهازك**: يشفّر ثم يفك تشفير مخزنًا عشوائيًا بحجم `--size` بايت بعدد
`--iterations` تكرار لكل خوارزمية (nonce جديد لكل عملية، والتحقق من
اكتمال جولة التشفير/فك التشفير قبل بدء التوقيت).

```console
$ zyracrypt benchmark --size 65536 --iterations 200
ZyraCrypt benchmark — 65536-byte buffer, 200 iterations, fresh nonce per operation
algorithm               enc ms/op    dec ms/op    enc MiB/s    dec MiB/s
------------------------------------------------------------------------
AES-256-GCM                 0.015        0.015       4123.5       4173.5
ChaCha20-Poly1305           0.023        0.024       2703.9       2638.6
```

الأرقام أعلاه من تشغيل حقيقي على جهاز البناء الخاص بالمشرف؛ ستختلف
أرقامك حسب عمرك. الخيارات:

| الخيار | الافتراضي | المعنى |
|---|---|---|
| `--size` | `65536` | حجم المخزن بالبايت لكل عملية (الحد الأقصى 1 GiB) |
| `--iterations` | `200` | تكرارات التشفير/فك التشفير لكل خوارزمية (الحد الأقصى 1000000) |
| `--json` | معطل | طباعة تقرير JSON قابل للمعالجة آليًا بدل الجدول |

الاستخدام غير الصحيح (`--size 0` أو `--iterations -1` أو قيم متجاوزة للحدود)
يعيد رمز الخروج `2` مع رسالة توضيحية على stderr.

```console
$ zyracrypt benchmark --size 1048576 --iterations 50 --json
{
  "buffer_bytes": 1048576,
  "iterations": 50,
  "results": {
    "AES-256-GCM": {
      "encrypt_ms": 0.2125,
      "decrypt_ms": 0.2009,
      "encrypt_mib_s": 4705.6,
      "decrypt_mib_s": 4977.6
    },
    "ChaCha20-Poly1305": {
      "encrypt_ms": 0.3153,
      "decrypt_ms": 0.3310,
      "encrypt_mib_s": 3171.5,
      "decrypt_mib_s": 3020.9
    }
  }
}
```

استخدمه لاختيار الخوارزمية الأسرع للبيانات الكبيرة **بعد** تحقيق متطلبات
الأمان — كلاهما تشفير معتمد عالي الأمان. راجع docs/15 لمناقشة الأداء الكاملة.

## doctor — تشخيص البيئة

فحص صحي كامل للتثبيت: الإصدارات (بايثون و`zyracrypt` و`cryptography`
وخلفية OpenSSL وكل تبعية صلبة)، والوحدات الاختيارية (liboqs للتشفير ما بعد
الكوانتمي والـ extras الأربعة `api`/`database`/`email`/`stego` — الأخير
يغطي تبعية pillow الاختيارية التي يحتاجها التخفّي LSB)، و**اختبارات ذات
حقيقية** — جولتا تشفير/فك بـ AES-256-GCM وChaCha20-Poly1305، وتوقيع/تحقق
ECDSA على منحنى P-256، وجولة كاملة عبر `SimpleCrypt` بكلمة مرور.

```console
$ zyracrypt doctor
ZyraCrypt doctor — environment diagnostics
  zyracrypt       : 2.9.0
  Python          : 3.12.16 (CPython, supported)
  platform        : Linux-5.10.134-013.15.kangaroo.al8.x86_64-x86_64-with-glibc2.41
  cryptography    : 51.0.1
  pynacl          : 1.6.2
  argon2-cffi     : 25.1.0
  defusedxml      : 0.7.1
  OpenSSL backend : OpenSSL 4.1.1 1 Dec 2026
  liboqs (PQC)    : not installed (optional extra: pip install zyracrypt[pqc])
  extras          : api yes | database yes | email yes | stego yes
Self-tests
  aes-256-gcm              ok
  chacha20-poly1305        ok
  ecc-sign-verify          ok
  simplecrypt-round-trip   ok
Status: OK
```

المكوّنات الاختيارية المفقودة تُبلَّغ ولا تفشل الأمر أبدًا؛ أما أي فشل
**جوهرّي** (اختبار ذات فاشل، أو إصدار بايثون غير مدعوم، أو تبعية صلبة
مفقودة) فيُدرَج تحت `Problems` ويُطبع في جدول الاختبارات كـ
`FAIL — failed: ...` ويقلب الحالة إلى `ERROR`. الخيارات:

| الخيار | المعنى |
|---|---|
| `--json` | طباعة التقرير الآلي (نفس القاموس الذي تعيده `zyracrypt.doctor.collect_diagnostics()`) بدل النص المنسق |

أكواد الخروج: `0` عند نجاح كل فحص جوهري (`Status: OK`)، و`1` عند فشل
أي فحص جوهري (`Status: ERROR`). أرفق التقرير في تقارير الأخطاء واستخدمه
كاختبار دخان للتثبيت — قسم الوصفات يعرض بوابة CI مبنية عليه.

## أكواد الخروج

| الرمز | المعنى |
|---|---|
| `0` | نجاح |
| `1` | خطأ تشغيلي (كلمة مرور خاطئة، مدخل تالف، ملف مفقود، فحص `doctor` فاشل) |
| `2` | خطأ استخدام (أمر/خيار غير معروف — من argparse) |

## وصفات للسكربتات

**تشفير ثم إتلاف الأصل (بأفضل جهد ممكن) على لينكس:**

```bash
zyracrypt encrypt "$1" -p "$PW" && shred -u "$1"
```

**تشفير مجلد كامل:**

```bash
for f in ./private/*; do zyracrypt encrypt "$f" -p "$PW"; done
```

**مقارنة ملفين عبر البصمة من سكربت:**

```bash
zyracrypt hash "$1" | cut -d' ' -f1
```

**كلمة المرور من متغير بيئة (لتجنب الطلبات التفاعلية في CI):**

```bash
zyracrypt encrypt db.dump -p "$ZC_PASSWORD"
```

**إفشال مهمة CI حين يكون ZyraCrypt المثبت غير سليم:**

```bash
zyracrypt doctor --json | jq -e '.status == "ok"' >/dev/null
```

التقرير الآلي هو بالضبط القاموس الذي تعيده
`zyracrypt.doctor.collect_diagnostics()`، فيمكن للسكربتات قراءة
`self_tests` و`problems` و`warnings` مباشرة.

## حل مشاكل واجهة الأوامر

| العرَض | السبب ← الحل |
|---|---|
| `command not found: zyracrypt` | الحزمة غير مثبتة في هذا المفسّر ← `pip install zyracrypt`، أو استخدم `python -m zyracrypt.cli` |
| رسالة `WrongPasswordError` | كلمة المرور خاطئة، أو عُدّل الملف بعد التشفير |
| `CorruptedDataError: not a ZC1 container` | المدخل ليس ناتج ZyraCrypt (أو نُقل كنص وتلف — انقل ملفات `.zc` بالوضع الثنائي دائمًا) |
| `Error: no such file` | خطأ إملائي في المسار — تحقق بـ `ls` |

المزيد في [12-troubleshooting.md](12-troubleshooting.md).

---

التالي: [17-simplecrypt-guide-ar.md](17-simplecrypt-guide-ar.md) — واجهة
بايثون السهلة وراء أداة الأوامر.
