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
7. [التوقيع الهجين — hybrid-keygen / sign / verify](#التوقيع-الهجين--hybrid-keygen--sign--verify)
8. [hash — بصمات الملفات](#hash--بصمات-الملفات)
9. [benchmark — إنتاجية التشفير](#benchmark--إنتاجية-التشفير)
10. [info — القدرات](#info--القدرات)
11. [doctor — تشخيص البيئة](#doctor--تشخيص-البيئة)
12. [أكواد الخروج](#أكواد-الخروج)
13. [وصفات للسكربتات](#وصفات-للسكربتات)
14. [حل مشاكل واجهة الأوامر](#حل-مشاكل-واجهة-الأوامر)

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

## التوقيع الهجين — `hybrid-keygen` و`sign` و`verify`

منذ 2.12.0 أصبحت واجهة حفظ أزواج مفاتيح التوقيع تجعل التوقيع الهجين
(ECDSA الكلاسيكي + ML-DSA المقاوم للكم) عمليًا من طرف إلى طرف عبر سطر
الأوامر. النصف الخاص يعيش في حزمة مشفّرة بعبارة مرور (أذونات 0600،
AES-256-GCM تحت مفتاح مشتق بـ scrypt، ويُضمن 0600 حتى عند إعادة الكتابة)،
والنصف العام يذهب إلى مستند JSON تشاركه مع المتحققين. باكند كمّي حقيقي
مطلوب: بدون liboqs/pqcrypto/quantcrypt يرفض المحرك البدء — إغلاق فاشل
بتصميم، لأن توقيعًا «هجينًا» بجانب كمّي وهمي سيكون كلاسيكيًا صامتًا — وتخرج
كل أوامر التوقيع الهجين برمز 1 مع سطر خطأ واحد قابل للتنفيذ يذكر مسار
التثبيت (`pip install "zyracrypt[pqc]"`، وهي على لينكس تسحب quantcrypt
بعجلاتها الكمّية الكاملة، أو `pip install quantcrypt` مباشرةً). نسخ سابقة
من هذا الدليل ذكرت وضعًا متدهورًا (`backend: fallback`) يعمل بدون أي
باكند؛ هذا الادعاء تعارض مع باني المحرك الإغلاقي الفاشل وصُحّح في جولة
الاختبار والجودة 2026-12-28.

### hybrid-keygen

```console
$ zyracrypt hybrid-keygen --bundle signer.zck -p "عبارة مرور المفاتيح"
Signing keypair bundle -> signer.zck (encrypted, mode 0600)
Public keys document -> signer.zck.pub.json (share this with verifiers)
Security level: 128 | classical: ECDSA-P256 | PQ: ML-DSA-87 | backend: quantcrypt
```

| الخيار | المعنى |
|---|---|
| `--level {128,192,256}` | مستوى الأمان بالبت (الافتراضي 128 — يحدد منحنى ECDSA P-256/P-384/P-521) |
| `--bundle PATH` | مسار حزمة المفاتيح المشفّرة الناتجة (الافتراضي `signer.zck`) |
| `--public-out PATH` | مسار مستند المفاتيح العامة JSON (الافتراضي `<bundle>.pub.json`) |
| `--json` | طباعة كائن ملخّص قابل للبرمجة (الحزمة، مستند المفاتيح العامة، المستوى، الخوارزميات، الباكند) بدل الأسطر البشرية الثلاثة |
| خيارات كلمة المرور | الاصطلاح نفسه: `-p` أو `--password-stdin` أو إدخال مخفي |

مع `--json` يطبع الأمر نفسه هذا الشكل بالضبط (الأخطاء تبقى برمز خروج 1
وتُصدر `{"error": "..."}` على stderr):

```json
{
  "bundle": "signer.zck",
  "public_keys": "signer.zck.pub.json",
  "level": 128,
  "classical": "ECDSA-P256",
  "pq": "ML-DSA-87",
  "backend": "pqcrypto"
}
```

### sign

```console
$ zyracrypt sign report.pdf --bundle signer.zck -p "عبارة مرور المفاتيح"
Signed 'report.pdf' -> report.pdf.sig.json
```

`--sig` يتجاوز المسار الافتراضي لمستند التوقيع. المستند يضمّن اسم الملف
وحجمه وبصمة SHA-256 للفحص البشري — لكن التحقق يجري دائمًا على **بايتات
الملف الفعلية**، فتغيير الاسم أو المكان لا يضر بينما التعديل لا يمر.
تواقيع ECDSA عشوائية: توقيع الملف نفسه مرتين ينتج مستندين مختلفين وكلاهما
صالح.

مع `--json` يُستبدل سطر النجاح بملخّص مهيكل (رمز الخروج نفسه 0؛ والأخطاء
تصدر `{"error": "..."}` على stderr برمز خروج 1):

```json
{
  "signed": "report.pdf",
  "signature_document": "report.pdf.sig.json",
  "size": 29,
  "sha256": "338b10d81e0957497f20ff3d5b17a3fd5f4b10b6eb1e9f359e1ae3c9d6d6e9ea"
}
```

### تشريح مستند التوقيع (`<file>.sig.json`)

مستند JSON ذاتي الوصف. خريطة الحقول (مُتحققة مقابل مخرجات 2.13.0):

| الحقل | المعنى |
|---|---|
| `format` | القيمة الثابتة `"zyracrypt-hybrid-signature"` — تعريف نوع المستند |
| `version` | إصدار صيغة المستند (حاليًا `1`) |
| `file` | اسم الملف كما رآه الموقّع — **الاسم المجرّد فقط، وليس مسارًا كاملًا أبدًا** |
| `size` | حجم المحتوى الموقّع بالبايتات |
| `sha256` | بصمة SHA-256 للبايتات الموقّعة بالضبط، للفحص البشري |
| `signatures.classical` | توقيع ECDSA بترميز base64 على بايتات الملف |
| `signatures.pq` | توقيع ML-DSA بترميز base64 على بايتات الملف |
| `signatures.algorithm_info` | ما وقّع فعلًا: أسماء `classical` و`pq` و`library` |

خاصيتان تنبعان من هذا التصميم. المستند يحمل مواد عامة فقط — مشاركته لا
تسرّب شيئًا فوق ما يكشفه مستند المفاتيح العامة أصلًا، وكتلة
`algorithm_info` استرشادية فقط (التحقق لا يتّبعها أبدًا). والاسم/الحجم/
البصمة المضمّنة للفحص البشري لا للثقة: `verify` يعيد اشتقاق كل شيء من
البايتات الفعلية، فالملف المُعاد تسميته يبقى صالح التحقق بينما أي تغيير
ببايت واحد في الملف لا يمر. توقيع PQ يهيمن على الحجم — عند المستوى 128
يبلغ مستند التوقيع نحو 6.5 كيلوبايت مهما صغُر الملف الموقّع، ومستند
المفاتيح العامة نحو 3.7 كيلوبايت.

### verify

```console
$ zyracrypt verify report.pdf --public signer.zck.pub.json
VALID — hybrid signature over 'report.pdf' verifies
$ echo $?
0

$ zyracrypt verify tampered.pdf --public signer.zck.pub.json
INVALID — hybrid signature over 'tampered.pdf' does not verify
$ echo $?
1
```

`--public` إلزامي (خطأ استخدام برمز `2` عند غيابه)؛ و`--sig` يتجاوز المسار
الافتراضي. التحقق مغلق الفشل: ملف معدّل أو مستند توقيع فاسد أو مشوّه أو
مفتاح عام أجنبي أو ملف مفقود — كلها تعطي `INVALID` أو `Error` برمز خروج
`1`، ولا تتبع خطأ أبدًا ولا VALID كاذب أبدًا. السلوك الإغلاقي الفاشل نفسه
ينطبق عند غياب أي باكند كمّي: كل أمر توقيع هجين (`hybrid-keygen` و`sign`
و`verify`) يخرج برمز `1` مع `Error: no post-quantum backend available ...`
على stderr — ومع `--json` يبقي `verify` يطبع كائن الحكم على stdout
(`{"valid": false, "error": ...}`) بينما يطبع الأمران الآخران
`{"error": ...}` على stderr — ولا تتبع خطأ `RuntimeError` خام أبدًا.
ثبّت الباكند بـ `pip install "zyracrypt[pqc]"` (لينكس يتضمن عجلة
quantcrypt) أو `pip install quantcrypt`.

### حكم قابل للبرمجة — `verify --json`

`--json` يستبدل الحكم البشري بكائن JSON واحد على stdout لكل النتائج، مع
بقاء رموز الخروج كما هي موثقة تمامًا (0 صالح، 1 غير صالح/خطأ، 2 خطأ
استخدام). يستطيع السكربت تحليل قناة واحدة مع الاعتماد على رمز الخروج:

```console
$ zyracrypt verify report.pdf --public signer.zck.pub.json --json
{
  "valid": true,
  "file": "report.pdf",
  "size": 29,
  "sha256": "338b10d8...",
  "algorithm": {
    "classical": "ECDSA-P256",
    "library": "pqcrypto",
    "pq": "ML-DSA-87"
  },
  "sig_document": "report.pdf.sig.json"
}
$ echo $?
0
```

الملف المعدّل (وكل نتيجة مغلقة الفشل الأخرى — مفتاح أجنبي، مستندات مشوّهة
أو مفقودة، مدخلات غير قابلة للقراءة) يطبع `valid: false` مع التفاصيل ويخرج
برمز 1:

```console
$ zyracrypt verify tampered.pdf --public signer.zck.pub.json --json
{
  "valid": false,
  "file": "tampered.pdf",
  "sha256": "e2d96db6...",
  "recorded_sha256": "63445948...",
  "reason": "الملف لا يطابق البصمة المسجّلة في مستند التوقيع"
}
$ echo $?
1
```

`recorded_sha256` يظهر فقط في نتيجة عدم تطابق البصمة؛ وإخفاقات فحص
التوقيع تحمل `reason` فقط، والأخطاء الهيكلية (ملف غير قابل للقراءة، JSON
مشوّه، مستندات مفقودة) تحمل `error`. وكتلة `algorithm` منسوخة من مستند
التوقيع للعرض فقط ولا تُستخدم أبدًا في الحكم — التحقق يعيد اشتقاق كل شيء
من البايتات الفعلية.

**وصفة سكربت** — تحقق قبل المعالجة وأجهض عند الفشل:

```console
$ zyracrypt verify "$artifact" --public "$pubkey" \
    || { echo "التوقيع غير صالح، إجهاض" >&2; exit 1; }
```

**وصفة سكربت** — البوابة نفسها قابلة للبرمجة:

```console
$ zyracrypt verify "$artifact" --public "$pubkey" --json \
    | jq -e '.valid == true' >/dev/null \
    || { echo "التوقيع غير صالح، إجهاض" >&2; exit 1; }
```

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
