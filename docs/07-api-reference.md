# مرجع API الكامل

## مقدمة

هذا المرجع الشامل لجميع الوحدات والدوال في مكتبة ZyraCrypt.

> **تلميحات الأنواع (Type hints):** منذ الإصدار 2.9.0 جميع وحدات الحزمة الـ 59 موثقة بتلميحات أنواع كاملة، ومجموعة mypy تعمل بلا أخطاء داخل CI. محررات الكود (VS Code / PyCharm) ستعرض إكمالًا تلقائيًا وتواقيع دقيقة لكل واجهة عامة، ويمكن تشغيل `mypy` على كودك الذي يستورد الحزمة بأمان.

## الواجهة العليا (zyracrypt)

### SimpleCrypt

أبسط واجهة في المكتبة: تشفير مصادق بمفتاح مشتق من كلمة مرور (AES-256-GCM + scrypt)، بحاوية ذاتية الوصف `ZC1`. موجهة للمبتدئين وللاستخدام اليومي — راجع [دليل SimpleCrypt](17-simplecrypt-guide.md) للتفاصيل الكاملة.

#### `__init__(password, *, scrypt_n=2**14, scrypt_r=8, scrypt_p=1)`

```python
from zyracrypt import SimpleCrypt

crypt = SimpleCrypt("a long unique passphrase")
```

إنشاء كائن تشفير بكلمة مرور. تصدر تحذيرًا لكلمات المرور الأقصر من 8 أحرف، وترفع `TypeError`/`ValueError` للمدخلات غير الصالحة أو الفارغة.

#### `encrypt_text(text) -> str`

تشفير نص وإرجاع سلسلة base64 آمنة للتخزين في JSON أو قواعد البيانات أو الإرسال كنص.

**مثال:**
```python
blob = crypt.encrypt_text("رسالة سرية")     # -> base64 str
secret = crypt.decrypt_text(blob)            # -> "رسالة سرية"
```

#### `decrypt_text(armored) -> str`

فك تشفير سلسلة base64 ناتجة عن `encrypt_text`. يرفع `CorruptedDataError` إن لم تكن base64 صالحة، و`WrongPasswordError` عند فشل المصادقة.

#### `encrypt_bytes(data) -> bytes`

تشفير بايتات خام وإرجاع حاوية `ZC1` ثنائية: `magic(3) + version(1) + salt(16) + nonce(12) + ciphertext+tag`. الملح والـ nonce عشوائيان لكل رسالة، فلا يُعاد استخدام المفتاح أبدًا.

#### `decrypt_bytes(blob) -> bytes`

فك تشفير حاوية `ZC1`. يرفع `CorruptedDataError` للسحر الخاطئ أو الطول القصير أو الإصدار غير المدعوم، و`WrongPasswordError` عند كلمة المرور الخاطئة أو العبث بالبيانات (خطأ GCM).

#### `encrypt_file(path, *, output=None) -> Path`

تشفير ملف؛ الإخراج الافتراضي `<path>.zc` مع إبقاء الملف الأصلي سليمًا. يرفع `FileNotFoundError` للملفات المفقودة.

#### `decrypt_file(path, *, output=None) -> Path`

فك تشفير ملف؛ الإخراج الافتراضي يزيل اللاحقة `.zc` (أو يضيف `.decrypted` إن لم توجد).

#### `encrypt_stream(reader, writer, *, algorithm=None, chunk_size=None) -> dict`

**منذ 2.7.0.** غلاف ملاءمة فوق `StreamingEncryption` يعيد استخدام كلمة مرور النسخة: يشفر أي دفق ثنائي إلى دفق `ZCS v1` بذاكرة ثابتة — مفتاح جديد مشتق بـ scrypt تحت ملح عشوائي لكل رسالة، وكل مقطع مصادق مستقلًا (ملفات كبيرة بلا تحميل كامل في الذاكرة). المعاملات اختيارية: `algorithm` (`"aes-256-gcm"` الافتراضي أو `"chacha20-poly1305"`) و`chunk_size` (1 بايت إلى 64 MiB، الافتراضي 1 MiB). يعيد بيانات وصفية: `algorithm` و`kdf` (`"scrypt"`) و`chunks` و`plaintext_bytes`. يرفع `TypeError` إن لم يملك `reader` دالة `read()` أو `writer` دالة `write()` أو لخيارات بنوع خاطئ، و`ValueError` لـ `chunk_size` خارج النطاق أو اسم خوارزمية غير معروف. ملاحظة: مسار التدفق يستخدم دائمًا معاملات scrypt الخاصة بوحدة التدفق (n=2**14, r=8, p=1) وخيارات `scrypt_n`/`scrypt_r`/`scrypt_p` الخاصة بالنسخة تنطبق على حاويات ZC1 فقط.

**مثال:**
```python
with open("big.bin", "rb") as src, open("big.bin.zcs", "wb") as dst:
    meta = crypt.encrypt_stream(src, dst)       # -> metadata dict
```

#### `decrypt_stream(reader, writer) -> dict`

**منذ 2.7.0.** فك تشفير دفق `ZCS v1` ناتج عن `encrypt_stream` (أو `StreamingEncryption.from_password` بنفس كلمة المرور). يتحقق من كل مقطع قبل كتابة نصه — فلا يُكتب أبدًا نص غير مصادق — ويعيد بيانات وصفية (`algorithm` و`kdf` و`chunks` و`plaintext_bytes`). أخطاء كلمة المرور والعبث ترفع `WrongPasswordError`، وسبل الصيغة التالفة (سحر خاطئ، اقتطاع، إصدار غير مدعوم) ترفع `CorruptedDataError` — بنفس عقد `decrypt_bytes`. كلمة المرور الخاطئة تفشل عند المقطع الأول فلا يُكتب شيء؛ وعند فشل في منتصف التدفق تكون المقاطع المتحقق منها قبله قد كُتبت بالفعل في `writer` — تخلَّ مما استلمه الكاتب متى ما رفع الاستدعاء خطأ (مثلًا: اكتب في ملف مؤقت وأعد التسمية عند النجاح فقط).

**مثال:**
```python
with open("big.bin.zcs", "rb") as src, open("big.bin.out", "wb") as dst:
    crypt.decrypt_stream(src, dst)
```

#### `generate_password(length=24, alphabet=None) -> str` (static)

توليد كلمة مرور عشوائية آمنة تشفيريًا (افتراضيًا URL-safe).

#### `generate_key() -> bytes` (static)

توليد مفتاح عشوائي 256-بت (32 بايت).

---

### FernetEnvelope (التوافق مع Fernet)

**منذ 2.8.0.** غلاف متوافق تمامًا مع `cryptography.fernet` — البند المفتوح الأول في خارطة الطريق: يُنتج ويستهلك رموز Fernet حقيقية يمكن لأي تنفيذ Fernet آخر التحقق منها وفكها والعكس صحيح (التفويض الداخلي لـ `cryptography.fernet.Fernet` يضمن مطابقة المواصفة في الاتجاهين: AES-128-CBC مع HMAC-SHA256 وتحقق قبل التشفير). يضيف ما لا يقدمه Fernet الخام: اشتقاق مفتاح من كلمة مرور بـ scrypt عبر `key_from_password` (يعيد المفتاح والملح معًا — إعادة الاشتقاق مستحيلة بلا الملح)، و`extract_timestamp` يعيد `datetime` واعيًا بتوقيت UTC بدل عدد الثواني الخام. دلالات الفشل مطابقة عمدًا لـ `cryptography.fernet`: أي فشل تحقق — مفتاح خاطئ، عبث، انتهاء TTL، رمز تالف — يرفع `cryptography.fernet.InvalidToken` فتعمل معالجات الاستثناء القائمة لدى المستهلك دون تغيير. ملاحظة أمنية: هذه الصيغة للتعامل مع أنظمة Fernet الخارجية، ولا تُغني عن حاويات AES-256-GCM الخاصة بالمكتبة.

#### `__init__(key)`

يبني الغلاف من مفتاح Fernet: نص base64url (ما تعيده `generate_key`/`key_from_password`) أو بايتات بطول 32 بالضبط فتُعامل كمادة مفتاح خام (أول 16 بايت للتوقيع HMAC وآخر 16 للتشفير AES) وتُرمَّز تلقائيًا إلى صيغة base64url التي يتوقعها `Fernet`. يرفع `ValueError` لمادة مفتاح غير صالحة.

#### `generate_key() -> str` (static)

مفتاح Fernet عشوائي جديد بصيغة base64url — بنفس مخرجات `cryptography.fernet.Fernet.generate_key()`.

#### `key_from_password(password, *, salt=None, scrypt_n=2**14, scrypt_r=8, scrypt_p=1) -> tuple[str, bytes]` (static)

اشتقاق حتمي لمفتاح Fernet من كلمة مرور عبر scrypt (ذاكرة صعبة). بلا `salt` يولَّد ملح عشوائي 16-بايت لكل استدعاء فتختلف المفاتيح المتحصلة من كلمة المرور نفسها؛ مرر الملح المحفوظ لإعادة اشتقاق المفتاح ذاته. خفض `scrypt_n` يضعف مقاومة القوة الغاشمة. تُفرض سياسة كلمات المرور نفسها المتبعة في `SimpleCrypt`: كلمة المرور الفارغة (نصًا أو بايتات) ترفع `ValueError`، وكلمة المرور الأقصر من 8 أحرف تصدر `UserWarning` لكنها تُشتق المفتاح عاديًا. يرفع `TypeError` لأنواع خاطئة و`ValueError` لملح فارغ أو معاملات غير صالحة.

#### `encrypt(data) -> bytes`

يشفر بايتات النص إلى رمز Fernet حقيقي: IV جديد وطابع زمني UTC في كل رمز، فالنص نفسه يعطي رموزًا مختلفة. يرفع `TypeError` إن لم تكن `data` بايتات (رمّز `str` أولًا).

#### `decrypt(token, *, ttl=None) -> bytes`

يتحقق من الرمز (HMAC-SHA256 بمقارنة زمنية ثابتة) قبل لمس أي نص مشفر ثم يفك التشفير. `ttl` (بالثواني، اختياري) يفشل الرموز الأقدم منه. أي فشل — مفتاح خاطئ أو عبث أو رمز تالف أو انتهاء صلاحية — يرفع `cryptography.fernet.InvalidToken`.

#### `extract_timestamp(token) -> datetime`

زمن إصدار الرمز كـ `datetime` واعٍ بتوقيت UTC (بينما يعيد Fernet الخام عدد الثواني الخام في الإصدارات الحديثة). يرفع `InvalidToken` لرمز تالف.

**مثال:**
```python
from zyracrypt import FernetEnvelope
from cryptography.fernet import Fernet as RawFernet

key, salt = FernetEnvelope.key_from_password("passw0rd")    # scrypt + ملح طازج
env = FernetEnvelope(key)
token = env.encrypt(b"payload")
assert env.decrypt(token) == b"payload"
assert RawFernet(key).decrypt(token) == b"payload"          # ← يفكه Fernet القياسي
assert FernetEnvelope(key).decrypt(RawFernet(key).encrypt(b"x")) == b"x"  # → يفك رموز Fernet القياسية
```

---

### الأخطاء (Exceptions)

منذ الإصدار **2.2.0** يمكن استيراد خطأي SimpleCrypt من المستوى الأعلى مباشرة (سابقًا كانا متاحين فقط من `zyracrypt.simple`):

```python
from zyracrypt import SimpleCrypt, WrongPasswordError, CorruptedDataError
```

- **`WrongPasswordError`** — فشل فك التشفير بسبب كلمة مرور خاطئة أو بيانات معدّلة. يُرفع عمدًا لنفس الحالتين حتى لا تسرب رسالة الخطأ أي معلومة.
- **`CorruptedDataError`** — الحاوية تالفة: سحر خاطئ، طول قصير، إصدار غير مدعوم، أو base64 غير صالح.

**مثال كامل:**
```python
from zyracrypt import SimpleCrypt, WrongPasswordError, CorruptedDataError

crypt = SimpleCrypt("pw")
blob = crypt.encrypt_bytes(b"x")   # حاوية ZC1 خام (bytes)

try:
    SimpleCrypt("not-the-password").decrypt_bytes(blob)
except WrongPasswordError:
    ...  # كلمة مرور خاطئة أو العبث بالبيانات

try:
    crypt.decrypt_bytes(b"not-a-container")
except CorruptedDataError:
    ...  # حاوية تالفة
```

## واجهة سطر الأوامر (zyracrypt.cli)

الأمر `zyracrypt` نفسه — من `encrypt` و`decrypt` للملفات إلى `encrypt-text`/`decrypt-text` و`keygen` و`generate-password` و`hash` و`benchmark`، وإلى التوقيع الهجين من طرف إلى طرف (`hybrid-keygen` يولّد زوج مفاتيح توقيع ويحفظه في حزمة مشفّرة بعبارة مرور بأذونات 0600 وينشر النصف العام في مستند JSON، و`sign` يوقّع بايتات الملف الفعلية بمستند توقيع ذاتي الوصف، و`verify` يتحقق مغلقة الفشل برمز خروج 0 للصالح و1 للفاشل — والتحقق غير مرتبط بمستوى الأمان منذ 2.12.0؛ الأوامر الثلاثة تتطلب باكند PQC فعليًا (المُنشئ مغلقة الفشل ولا يوجد وضع متدهور بلا باكند — التصحيح في 2.14.0): بلا مكتبة متاحة يخرج `hybrid-keygen`/`sign` برمز 1 وسطر إرشادي واحد على stderr يوصي `pip install "zyracrypt[pqc]"` أو `pip install quantcrypt`، و`verify` يطبع حكمًا مغلقة الفشل `{"valid": false, "error": ...}` على stdout (نصًا أو JSON حسب الوضع)) — موثّق بالكامل مع الجداول والأمثلة في [دليل سطر الأوامر](16-cli-guide.md). أوامر التوقيع الهجين الثلاثة تقبل أيضًا `--json` (مضاف في 2026-12-27): `hybrid-keygen` و`sign` يطبعان كائن ملخّص مهيكل بدل الأسطر البشرية، و`verify` يطبع كائن حكم واحد لكل النتائج (`"valid": true/false` مع `reason` أو `error`) على stdout مع بقاء رموز الخروج كما هي — فالسكربتات تحلّل قناة واحدة وتعتمد على رمز الخروج. أوامر كلمات المرور تقبل `-p/--password`، أو `--password-stdin` (قراءة كلمة المرور من السطر الأول في stdin — الخيار الآمن للسكربتات وCI لأنه لا يظهر في سجل الأوامر ولا في قائمة العمليات، ولا يجمع مع `-p`)، أو طلبًا تفاعليًا مخفيًا عند غيابهما. الوحدة تعرض أيضًا دالة برمجية واحدة قابلة لإعادة الاستخدام من بايثون:

#### `run_cipher_benchmark(size, iterations) -> dict`

قياس سرعة التشفير الفعلي على الجهاز المضيف (مضاف في 2.4.0، وهو نفسه محرّك أمر `zyracrypt benchmark`): يقارن **AES-256-GCM** مقابل **ChaCha20-Poly1305** عبر تشفير/فك تشفير مخزن مؤقت عشوائي بطول `size` بايت، بمعدل `iterations` دورة لكل خوارزمية واتجاه. كل عملية تستخدم nonce جديدًا يولَّد داخل التشفير نفسه، ويُتحقق من صحة العودة (roundtrip) قبل بدء العدّ — فالنتائج تقيس الأداء الحقيقي للمصادقة الكاملة.

**الوسائط:**
- `size` (int): طول المخزن المؤقت بالبايت — يجب أن يكون ≥ 1.
- `iterations` (int): عدد دورات التشفير/فك التشفير لكل خوارزمية — يجب أن يكون ≥ 1.

**يعيد:** قاموسًا يحمل `buffer_bytes` و`iterations`، إضافة إلى `results` الذي يضم لكل خوارزمية (`AES-256-GCM` و`ChaCha20-Poly1305`) أربعة قياسات: `encrypt_ms`، `decrypt_ms`، `encrypt_mib_s`، `decrypt_mib_s`.

**يرفع:** `ValueError` عند أي وسيطة أقل من 1. ملاحظة: الحدود العليا (حجم ≤ 1 GiB وتكرارات ≤ 1000000) تفرضها واجهة سطر الأوامر فقط — الاستخدام المتجاوز يخرج برمز الخروج 2 هناك.

**مثال:**
```python
from zyracrypt.cli import run_cipher_benchmark

report = run_cipher_benchmark(65536, 200)      # نفس قيم `zyracrypt benchmark` الافتراضية
aes = report["results"]["AES-256-GCM"]
print(aes["encrypt_mib_s"], "MiB/s encrypt")   # النفاذية بالميبيبايت/ثانية

import json
print(json.dumps(report, indent=2))            # نفس مخرجات `zyracrypt benchmark --json`
```

## تشخيص البيئة (zyracrypt.doctor)

محرك أمر `zyracrypt doctor`: يجمع تقريرًا كاملًا عن صحة البيئة — الإصدارات
(بايثون مع نطاق الدعم، `zyracrypt`، `cryptography`، نص خلفية OpenSSL، وكل
تبعية صلبة)، والوحدات الاختيارية (liboqs عبر استيراد `oqs` مباشرة مع قوائم
آليات KEM/التواقيع المفعّلة، والـ extras الثلاثة `api`/`database`/`email`)
— ثم يشغّل **اختبارات ذات حقيقية** على البدائات التشفيرية: جولة
AES-256-GCM، جولة ChaCha20-Poly1305، توقيع/تحقق ECDSA على P-256، وجولة
كاملة عبر `SimpleCrypt` بكلمة مرور. المكوّنات الاختيارية المفقودة تُبلَّغ
فقط؛ أي فشل جوهري يقلب `status` إلى `error` ويرفع رمز خروج الأمر إلى `1`.
الدالتان معرّفتان في أعلى مستوى للحزمة (`from zyracrypt import
collect_diagnostics`).

#### `collect_diagnostics() -> dict`

يجمع التقرير الكامل ويعيد قاموسًا قابلًا للتحويل إلى JSON بالمفاتيح:
`zyracrypt_version`، `python` (الإصدار والتنفيذ والمدعوم)، `platform`،
`dependencies`، `backend` (نص OpenSSL أو `None`)، `pqc` (التوفر والآليات
والخطأ)، `optional_extras`، `self_tests` (كلٌّ منها `ok` أو `failed: ...`)،
`status` (`ok` أو `error`)، `problems` (الفشل الجوهري) و`warnings`
(ملاحظات غير قاتلة). لا يرفع استثناءات أبدًا — كل فشل يُسجَّل في التقرير
بدل تعطيل الأمر.

**مثال:**
```python
from zyracrypt import collect_diagnostics

report = collect_diagnostics()
assert report["status"] == "ok"
print(report["backend"]["openssl"])        # مثل: "OpenSSL 4.1.1 1 Dec 2026"
for name, result in report["self_tests"].items():
    print(name, "->", result)
```

#### `format_diagnostics(report) -> str`

يصيّر تقرير `collect_diagnostics()` كنص مقروء للبشر — نفس مخرجات
`zyracrypt doctor` — ويبدأ بسطر `ZyraCrypt doctor` وينتهي دائمًا بسطر
`Status:`، مع قسمَي `Problems`/`Warnings` يظهران فقط عند وجود عناصر
فيهما. لا يعدّل التقرير ولا يطبع شيئًا بنفسه؛ الطباعة مسؤولية المتصل.

**مثال:**
```python
from zyracrypt import collect_diagnostics, format_diagnostics

print(format_diagnostics(collect_diagnostics()))
```

## core_cryptography

### EncryptionFramework

الواجهة الرئيسية للتشفير وفك التشفير.

#### `__init__()`

```python
from zyracrypt import EncryptionFramework

framework = EncryptionFramework()
```

إنشاء كائن إطار التشفير.

#### `encrypt(data, key, encryption_type="auto", associated_data=None)`

تشفير البيانات.

**المعاملات:**
- `data` (bytes): البيانات للتشفير
- `key` (bytes): مفتاح التشفير (32 بايت لـ AES-256)
- `encryption_type` (str): نوع التشفير ("auto", "AES-GCM", "ChaCha20")
- `associated_data` (bytes, optional): بيانات إضافية محمية

**القيمة المرجعة:**
- tuple: (algorithm, iv, ciphertext, tag)

**مثال:**
```python
import os

key = os.urandom(32)  # 32 بايت لـ AES-256
algo, iv, ciphertext, tag = framework.encrypt(
    "بيانات سرية".encode("utf-8"), 
    key, 
    "AES-GCM"
)
```

#### `decrypt(algo_name, key, iv_nonce, ciphertext, tag=b"", associated_data=None)`

فك تشفير البيانات.

**المعاملات:**
- `algo_name` (str): اسم الخوارزمية
- `key` (bytes): مفتاح فك التشفير
- `iv_nonce` (bytes): IV أو Nonce
- `ciphertext` (bytes): النص المشفر
- `tag` (bytes): علامة المصادقة (لـ AES-GCM)
- `associated_data` (bytes, optional): البيانات الإضافية

**القيمة المرجعة:**
- bytes: البيانات الأصلية

---

### StreamingEncryption

تشفير تدفقي مقسّم إلى مقاطع (chunks) للملفات الضخمة جدًا — صياغة سلكية ذاتية الوصف `ZCS v1` تعالج المدخل بمقاطع ثابتة الحجم (افتراضي 1 MiB، قابل للاختيار من 1 بايت إلى 64 MiB) بذاكرة ثابتة بغض النظر عن حجم الملف. كل مقطع مغلف مستقل بـ **AES-256-GCM** أو **ChaCha20-Poly1305**، يُشتق nonce الخاص به لكل مقطع عبر HKDF-SHA256 تحت بذرة عشوائية جديدة لكل رسالة، وتُربط بالـ AAD الترويسة الكاملة ومؤشر المقطع وعلامة "المقطع الأخير" — فيفشل العبث أو إعادة الترتيب أو الاقتطاع (حتى إلى الترويسة وحدها) بخطأ صريح: لا يُكتب نص واضح غير مصادق أبدًا، والمقاطع المتحقق منها قبل نقطة الفشل هي وحدها ما يكون قد كُتب في الكاتب. متاح عبر `from zyracrypt import StreamingEncryption`.

#### `__init__(key)`

```python
from zyracrypt import StreamingEncryption
import os

stream = StreamingEncryption(os.urandom(32))     # مفتاح خام 256 بت
```

إنشاء مشفّر تدفقي بمفتاح خام. يرفع `ValueError` إن لم يكن المفتاح 32 بايت بالضبط.

#### `from_password(password) -> StreamingEncryption` (classmethod)

إنشاء نسخة قائمة على كلمة المرور: تُشتق مفتاح 256 بت لكل رسالة بـ scrypt (n=2**14، r=8، p=1) تحت ملح عشوائي 16 بايت يُخزَّن في ترويسة التدفق — فلا يتشارك تدفقان لنفس النص أي مادة مفتاحية. تُصدر `UserWarning` لكلمات المرور الأقصر من 8 أحرف، وترفع `TypeError`/`ValueError` للمدخلات غير الصالحة.

#### `encrypt_stream(reader, writer, *, algorithm="aes-256-gcm", chunk_size=1024*1024) -> dict`

تشفير أي تدفق ثنائي حاجِب (يحتاج `read` فقط — لا يشترط القابلية للبحث seek) إلى تدفق إخراج (يحتاج `write` فقط). ينهي التدفق دائمًا بمقطع أخير — حتى المدخل الفارغ ينتج رسالة كاملة قابلة للتحقق، والنص المضبوط على حد المقاطع ينتج مقطعًا أخيرًا فارغًا إضافيًا لجعل النهاية بلا لبس.

**الوسائط:**
- `reader` / `writer`: تدفقات ثنائية الإدخال/الإخراج.
- `algorithm`: `"aes-256-gcm"` أو `"chacha20-poly1305"`.
- `chunk_size`: بايتات النص الواضح لكل مقطع (1 إلى 64 MiB).

**يعيد:** قاموسًا بمفاتيح `algorithm` و`kdf` (`"raw-key"` أو `"scrypt"`) و`chunk_size` و`chunks` و`plaintext_bytes`.

**يرفع:** `ValueError`/`TypeError` لخيارات غير صالحة، و`StreamFormatError` إن تجاوز عدد المقاطع 2**32.

**مثال كامل:**
```python
import os
from zyracrypt import StreamingEncryption
from zyracrypt.core_cryptography.streaming_encryption import (
    StreamAuthenticationError,
    StreamFormatError,
)

encryption_key_32_bytes = os.urandom(32)
enc = StreamingEncryption(encryption_key_32_bytes)
meta = enc.encrypt_file("backup.tar", "backup.tar.zcs")   # أو encrypt_stream(reader, writer)

try:
    dec = StreamingEncryption(encryption_key_32_bytes).decrypt_file(
        "backup.tar.zcs", "backup.tar.out"
    )
    print(dec["plaintext_bytes"], "bytes verified chunk by chunk")
except StreamAuthenticationError:
    ...  # مفتاح خاطئ أو بيانات معدّلة
except StreamFormatError:
    ...  # تدفق تالف أو مقتطع
```

#### `decrypt_stream(reader, writer) -> dict`

فك تشفير تدفق `ZCS`: يتحقق من كل مقطع (ضد الترويسة ومؤشره وعلامة النهاية) قبل كتابة نصه الواضح، فيُرفض الاقتطاع في المنتصف واقتطاع التدفق إلى الترويسة والبيانات الزائدة بعد المقطع الأخير برسائل واضحة. يرفع `StreamAuthenticationError` عند فشل مصادقة أي مقطع (مفتاح خاطئ أو بيانات معدّلة) و`StreamFormatError` للتأطير السيئ. عند فشل في منتصف التدفق تكون المقاطع المتحقق منها قبل الفشل قد كُتبت في `writer` بالفعل — تخلَّ مما استلمه الكاتب عند رفع الخطأ (مفتاح خاطئ يفشل عند المقطع 0 فيبقى الكاتب فارغًا).

#### `encrypt_file(src_path, dst_path, *, algorithm=..., chunk_size=...)` / `decrypt_file(src_path, dst_path)`

الأداة العمليتان للملفات: تمرّان على الملف بمخازن ثابتة الحجم دون تحميله كاملًا في الذاكرة، وتحذفان ملف الإخراج الجزئي تلقائيًا عند أي فشل.

#### الأخطاء (`StreamingError` و`StreamFormatError` و`StreamAuthenticationError`)

`StreamingError` هو الصنف الأب؛ `StreamFormatError` للصياغة التالفة أو المقتطعة، و`StreamAuthenticationError` لفشل المصادقة. كلاهما subclass لـ `StreamingError` فيكفي التقاطه للتغطية الشاملة.

---

### SymmetricEncryption

تشفير متماثل باستخدام AES و ChaCha20.

#### `encrypt_aes_gcm(key, plaintext, associated_data=None)`

تشفير باستخدام AES-256-GCM.

**المعاملات:**
- `key` (bytes): مفتاح 32 بايت
- `plaintext` (bytes): النص الأصلي
- `associated_data` (bytes, optional): بيانات إضافية

**القيمة المرجعة:**
- tuple: (iv, ciphertext, tag)

#### `decrypt_aes_gcm(key, iv, ciphertext, tag, associated_data=None)`

فك تشفير AES-256-GCM.

#### `encrypt_chacha20_poly1305(key, plaintext, associated_data=None)`

تشفير باستخدام ChaCha20-Poly1305.

**القيمة المرجعة:**
- tuple: (nonce, ciphertext)

#### `decrypt_chacha20_poly1305(key, nonce, ciphertext, associated_data=None)`

فك تشفير ChaCha20-Poly1305.

---

### AsymmetricEncryption

تشفير غير متماثل باستخدام RSA و ECDSA.

#### `generate_rsa_keypair(key_size=2048)`

توليد زوج مفاتيح RSA.

**المعاملات:**
- `key_size` (int): حجم المفتاح (2048, 3072, 4096)

**القيمة المرجعة:**
- tuple: (private_key, public_key)

#### `encrypt_rsa(public_key, plaintext)`

تشفير باستخدام RSA.

#### `decrypt_rsa(private_key, ciphertext)`

فك تشفير RSA.

#### `generate_ecdsa_keypair(curve="P-256")`

توليد زوج مفاتيح ECDSA.

**المعاملات:**
- `curve` (str): المنحنى ("P-256", "P-384", "P-521")

#### `sign_ecdsa(private_key, message)`

توقيع رسالة باستخدام ECDSA.

#### `verify_ecdsa(public_key, message, signature)`

التحقق من توقيع ECDSA.

---

### PlausibleDeniability

طبقة مخفية للإنكار المعقول: إخفاء حمولة حقيقية داخل بيانات مزيفة تبدو بريئة. **منذ 2.2.0** الطبقة المخفية **مصادقة**: التشفير بـ AES-CBC مع IV عشوائي لكل استدعاء، وتقسيم مفتاح المستدعي عبر HKDF-SHA256 إلى مفتاحي تشفير وMAC مستقلين، وHMAC-SHA256 فوق `IV || ciphertext` يُتحقق منه بمقارنة زمن-ثابت قبل إزالة الحشو — فأي عبث بالـ IV أو النص المشفر أو الـ MAC يُكتشف ويُرفع بدل فك تشفير صامت إلى بيانات تالفة.

**تنسيق السلك (Wire format) — تغيّر في 2.2.0:**

```
fake_data | iv (16 بايت) | ciphertext (AES-CBC + PKCS7) | mac (32 بايت، HMAC-SHA256)
```

> ⚠️ **ملاحظة توافق:** البيانات المُنتجة بـ `create_hidden_layer` في الإصدار 2.1.0 لن تُكشف بنجاح مع 2.2.0 (يفشل التحقق بمطابقة HMAC). أعد تشفير أي بيانات قديمة بهذا الإصدار.

#### `create_hidden_layer(real_data, fake_data, key) -> bytes`

إنشاء طبقة مخفية تحمل البيانات الحقيقية مشفرة داخل البيانات المزيفة.

**المعاملات:**
- `real_data` (bytes): الحمولة السرية (أي طول؛ تُحشى بـ PKCS7)
- `fake_data` (bytes): بيانات حاملة بريئة تبقى بنص واضح في المقدمة — لا تضع أسرارًا فيها
- `key` (bytes): مفتاح 16 أو 24 أو 32 بايت (يُشتق منه مفتاحا التشفير وMAC عبر HKDF)

**القيمة المرجعة:**
- bytes: `fake_data | iv | ciphertext | mac` مع IV عشوائي جديد لكل استدعاء

**الثوابت:**
- `TypeError` إن كان أي مدخل ليس bytes
- `ValueError` إن كان طول المفتاح غير 16/24/32 بايت

**مثال:**
```python
from zyracrypt.core_cryptography import PlausibleDeniability

pd = PlausibleDeniability()
key = os.urandom(32)  # أو SimpleCrypt.generate_key()

combined = pd.create_hidden_layer(
    real_data="البيانات الحقيقية السرية".encode("utf-8"),
    fake_data="قائمة مشتريات: حليب، خبز، شاي".encode("utf-8"),
    key=key,
)
```

#### `reveal_hidden_layer(combined_data, key, fake_data_length) -> bytes`

كشف والتحقق من البيانات المخفية داخل البيانات المدمجة.

**المعاملات:**
- `combined_data` (bytes): ناتج `create_hidden_layer`
- `key` (bytes): نفس المفتاح المستخدم عند الإنشاء (16/24/32 بايت)
- `fake_data_length` (int): طول المقطع المزيف في المقدمة

**القيمة المرجعة:**
- bytes: البيانات الحقيقية الأصلية (بعد إزالة الحشو)

**الثوابت:**
- `TypeError` لأنواع المدخلات الخاطئة
- `ValueError` لطول مفتاح غير صالح، أو بيانات مقطوعة، أو **فشل التحقق من HMAC (مفتاح خاطئ أو بيانات معدّلة)**

**مثال:**
```python
fake = "قائمة مشتريات: حليب، خبز، شاي".encode("utf-8")
real = pd.reveal_hidden_layer(combined, key, fake_data_length=len(fake))
assert real == "البيانات الحقيقية السرية".encode("utf-8")

# أي عبث يُكتشف:
combined_tampered = combined[:-1] + bytes([combined[-1] ^ 1])
try:
    pd.reveal_hidden_layer(combined_tampered, key, len(fake))
except ValueError as exc:
    print(f"تم رفض البيانات المعبثة كما هو متوقع: {exc}")
```

**عشوائية الناتج:** نفس المدخلات تنتج ناتجًا مختلفًا في كل استدعاء (IV عشوائي) — سلوك مقصود يمنع مطابقة الأنماط.

---

### AlgorithmManager

محرك اختيار الخوارزميات في `core_cryptography`: يختار خوارزميات التشفير المتماثل وغير المتماثل حسب حجم البيانات ومستوى الأمان.

#### `select_symmetric_algorithm(data_size, security_level="high") -> str`

اختيار خوارزمية متماثلة. البيانات الأكبر من 1 MiB تُحصر على AES-GCM (الأسرع للحمولات الكبيرة)؛ المستويات high→AES-GCM، وmedium/low→ChaCha20.

**المعاملات:**
- `data_size` (int): حجم البيانات بالبايت
- `security_level` (str): "high" أو "medium" أو "low"

#### `select_asymmetric_algorithm(security_level="high") -> str`

اختيار خوارزمية غير متماثلة: high→RSA، وmedium/low→ECC. أسماء غير معروفة تُرجع `None`.

#### `get_symmetric_encryptor(algorithm_name)` / `get_asymmetric_encryptor(algorithm_name)`

إرجاع دالة التشفير المرتبطة باسم الخوارزمية (تُستخدم داخليًا بواسطة `EncryptionFramework`).

**مثال:**
```python
from zyracrypt.core_cryptography import AlgorithmManager

am = AlgorithmManager()
algo = am.select_symmetric_algorithm(data_size=2_000_000, security_level="high")
assert algo == "AES-GCM"          # فرض > 1 MiB
```

### EnhancedAlgorithmManager

مدير الخوارزميات المعزَّز في `core_cryptography.enhanced_algorithm_manager`: طبقة توصية وتنسيق تفوق `AlgorithmManager` — محرك توصية يقيّم المرشحين بدرجات أداء وأمان، مخططات هجينة كلاسيكية ومقاومة للكم، مسار تشفير «بالتوصية» مباشرة، وتكامل اختياري مع وحدات PQC وIBE داخل الحزمة.

**سلم التوافر (بعد إصلاح جولة 2026-12-28، المنشور في 2.14.2):** الوحدة تستورد وحداتها المتقدمة استيرادًا نسبيًا من داخل الحزمة — كانت المسارات المطلقة ما قبل 2.1.0 تجعل التكامل ميتًا في كل بيئة (ثالث وأخير مثيل في هذا الصنف من العيوب) — لذا `ADVANCED_FEATURES_AVAILABLE = True` دائمًا، ومحرك التوصية والمسارات الكلاسيكية تعمل في كل بيئة. مخطط التشفير المقاوم للكم (`create_hybrid_encryption_scheme(QUANTUM_RESISTANT)`) يعمل أيضًا بلا `liboqs` لأن `select_pqc_algorithm` دالة نقية. أما الثلاثي `pqc_kem`/`pqc_sig`/`pqc_hybrid` ومسار التشفير الكمي الفعلي فيتطلبان الباكند (`pip install zyracrypt[pqc]`)، ويتدهور الثلاثي معًا إلى `None` عند غيابه (تدهور جماعي — لا يوجد اتصال ناقص أبدًا)، ونداء المسار الكمي يرفع `ImportError` بتلميح التثبيت بدل الانهيار.

#### الأنواع المساعدة (نفس الوحدة)

- `SecurityLevel` — `LOW`، `MEDIUM`، `HIGH`، `QUANTUM_RESISTANT`
- `CryptographicPurpose` — `DATA_ENCRYPTION`، `KEY_EXCHANGE`، `DIGITAL_SIGNATURE`، `AUTHENTICATION`، `PRIVACY_PRESERVING`
- `AlgorithmRecommendation` — الحقول: `algorithm` (المعرّف)، `key_size` (بالبت)، `rationale` (مبرّر مقروء)، `performance_score` و`security_score` (0–10)، و`overall_score` (وزن: أداء ×0.3 + أمان ×0.7 افتراضيًا، أو أداء ×0.7 عند `performance_priority=True`)

#### `__init__(key_manager=None, ibe_manager=None)`

يقبَل اختياريًا `EnhancedKeyManager` لعمليات المفاتيح و`IBEKeyManager` للعمليات الهوياتية (تُستخدم عند تمرير `recipient_identity`). البناء آمن دائمًا: غياب `liboqs` لا يرفع شيئًا — فقط يترك الثلاثي `None`.

#### `recommend_algorithm(purpose, security_level, data_size=None, performance_priority=False) -> AlgorithmRecommendation`

أفضل مرشح للغرض والمستوى. مستوى `QUANTUM_RESISTANT` يخصم 5 نقاط أمان من الخوارزميات غير المقاومة للكم؛ مرشحاته: Kyber512/768/1024 للتشفير وتبادل المفاتيح، وDilithium2/3/5 للتوقيع. المستويات الكلاسيكية: AES-GCM وChaCha20-Poly1305 للتشفير، وECC وRSA (2048/3072) للبقية. الفائز للتشفير عند `HIGH` هو AES-GCM (256)، وعند `QUANTUM_RESISTANT` هو Kyber1024.

#### `create_hybrid_encryption_scheme(security_level) -> dict`

مخطط هجين بصيغة `{timestamp, security_level, components}`. المستوى الكمي يخطط Kyber1024 (تغليف المفاتيح) + Dilithium5 (التوقيع) + AES-GCM + HKDF-SHA256 ويعمل بلا باكند؛ المستويات الأخرى: ECC-P256 (تبادل + توقيع) + AES-GCM + HKDF-SHA256.

#### `encrypt_with_recommended_algorithm(data, security_level, recipient_identity=None) -> dict`

تشفير فعلي وفق التوصية. مع `recipient_identity` ومدير IBE يُشفَّر للهوية (`method='IBE'`). المسار الكمي يولّد زوج مفاتيح KEM بالخوارزمية الموصى بها نفسها ويغلّف عبر `PQCHybridEncryption` بنفس الخوارزمية — توليد المفتاح والتغليف بنفس KEM (إصلاح 2.14.2: كان مفتاح Kyber1024 يمرَّر سابقًا إلى مشفّر Kyber512 الافتراضي) — ويرفع بلا باكند `ImportError` بتلميح التثبيت. المسار الكلاسيكي يستخدم مفتاحًا عشوائيًا من 32 بايت ويعيد `method='Symmetric'` مع الحقول السداسية `iv`/`ciphertext`/`tag` (AES-GCM) أو `nonce`/`ciphertext` (ChaCha20-Poly1305).

#### `get_algorithm_comparison(purpose) -> list[AlgorithmRecommendation]`

أفضل توصية لكل مستوى أمان، مرتبة تنازليًا حسب `overall_score` (قد تتكرر الخوارزمية الفائزة عبر المستويات الكلاسيكية).

#### `validate_algorithm_compatibility(algorithms) -> dict`

لكل اسم خوارزمية: `quantum_resistant` و`supported` و`recommended_key_sizes`. الأسماء غير المعروفة تعود بـ `supported: False` وقائمة أحجام فارغة.

**مثال يعمل بلا باكند PQC:**
```python
from zyracrypt.core_cryptography.enhanced_algorithm_manager import (
    CryptographicPurpose, EnhancedAlgorithmManager, SecurityLevel,
)

mgr = EnhancedAlgorithmManager()

# محرك التوصية يعمل دائمًا
rec = mgr.recommend_algorithm(CryptographicPurpose.DATA_ENCRYPTION, SecurityLevel.HIGH)
print(rec.algorithm, rec.key_size, round(rec.overall_score, 2))   # AES-GCM 256 8.3

# تشفير فعلي عبر المسار الكلاسيكي الموصى به
result = mgr.encrypt_with_recommended_algorithm(b"payload", SecurityLevel.HIGH)
print(result["method"], result["algorithm"])                       # Symmetric AES-GCM

# مخطط مقاوم للكم: تخطيط فقط، يعمل بلا liboqs
qr = mgr.create_hybrid_encryption_scheme(SecurityLevel.QUANTUM_RESISTANT)
print(qr["components"]["key_encapsulation"])                       # Kyber1024
print(qr["components"]["digital_signature"])                       # Dilithium5

# فحص التوافق
compat = mgr.validate_algorithm_compatibility(["ChaCha20-Poly1305", "Kyber1024"])
print(compat["Kyber1024"]["quantum_resistant"])                    # True
```

بلا باكند PQC تكون `mgr.pqc_kem` و`mgr.pqc_sig` و`mgr.pqc_hybrid` كلها `None`، ونداء `encrypt_with_recommended_algorithm(..., SecurityLevel.QUANTUM_RESISTANT)` يرفع:

```
ImportError: liboqs is required for PQC operations; install it via 'pip install zyracrypt[pqc]'
```

### التشفير بالإصدارات وتتبع الخوارزميات (Algorithm Agility)

طبقة فوق الخوارزميات المتماثلة تُسجّل كل خوارزمية بمعرّف إصداري في سجل مركزي (`AlgorithmRegistry`)، وتشفّر البيانات داخل **مظروف** (envelope) يصف الخوارزمية المستخدمة — فيمكن لاحقًا اكتشاف أن البيانات مُشفرة بخوارزمية مهجورة أو محظورة وترحيلها إلى بديل. **منذ 2.3.0** مفتاح تشفير البيانات (DEK) العشوائي لا يُعاد نصًا واضحًا داخل المظروف افتراضيًا: عند تمرير `wrapping_key` يُغلَّف المفتاح بـ AES-256-GCM تحت مفتاح مشتق بـ HKDF-SHA256، فيحمل المظروف `wrapped_key` فقط.

#### دوال المصنع (المستوى الأعلى للوحدة)

```python
from zyracrypt.core_cryptography.algorithm_agility_versioning import (
    get_algorithm_registry,      # -> AlgorithmRegistry (سجل الخوارزميات)
    create_versioned_encryption, # -> VersionedEncryption (مرتبط بالسجل)
    create_migration_manager,    # -> AlgorithmMigrationManager (مرتبط بالسجل)
)
```

#### `VersionedEncryption.encrypt(data, algorithm_id=None, security_level=SecurityLevel.LEVEL_256, wrapping_key=None) -> dict`

تشفير البيانات في مظروف إصداري.

**المعاملات:**
- `data` (bytes): النص الواضح
- `algorithm_id` (str | None): معرّف خوارزمية السجل (مثل `"aes-256-gcm-v1"` أو `"chacha20-poly1305-v1"`)؛ عند الإهمال تُختار الخوارزمية الموصى بها وفق `security_level`
- `wrapping_key` (bytes | None): مفتاح تغليف اختياري — عند تمريره يُغلَّف الـ DEK بـ AES-256-GCM ولا يحمل المظروف أي مادة مفتاحية نصية

**القيمة المرجعة:** مظروف dict بالحقول: `format_version`، `context` (وصف متسلسل للخوارزمية)، `algorithm` (المعرّف الإصداري)، `iv` أو `nonce`، `ciphertext`، `tag` (لـ AES-GCM)، و`wrapped_key` عند استخدام تغليف (أو `key` نصًا واضحًا عند إهمال `wrapping_key` مع إطلاق `UserWarning` — للاستخدام داخل العملية فقط).

> ⚠️ **إدارة المفاتيح:** إن كان المظروف سيُخزَّن أو يُرسل، مرِّر `wrapping_key` واحفظه بأمان — فبدونه لا يمكن فك التشفير، ومع مفتاح خاطئ يفشل فك التغليف بـ `InvalidTag`.

#### `VersionedEncryption.decrypt(encrypted_data, wrapping_key=None) -> bytes`

فك المظروف. المظروف ذو `wrapped_key` يتطلب نفس `wrapping_key` (مفتاح خاطئ أو مظروف معدَّل → `InvalidTag`؛ غياب المفتاح → `ValueError`)، والمظروف القديم بحقل `key` يعمل كما هو.

**سلوك الحالة عند فك التشفير:**
- خوارزمية **DEPRECATED**: تفك بنجاح مع إطلاق `DeprecationWarning` يذكر البديل الموصى به
- خوارزمية **PROHIBITED** أو غير معروفة: ترفع `ValueError`

#### `AlgorithmMigrationManager.migrate_encrypted_data(encrypted_data, target_algorithm=None, wrapping_key=None) -> dict`

فك المظروف القديم وإعادة تشفيره بخوارزمية الهدف (المعطاة صراحة أو البديل المصرَّح به في قواعد الترحيل أو الموصى به من السجل)، مع تمرير `wrapping_key` إلى المظروف الجديد.

#### `AlgorithmMigrationManager.batch_migrate(encrypted_items, target_algorithm=None, wrapping_key=None) -> list`

ترحيل قائمة مظاريف؛ النتيجة تحمل قائمة نجاح/فشل لكل عنصر عبر `logging` بدل التوقف عند أول فشل.

#### `AlgorithmMigrationManager.check_migration_needed(encrypted_data) -> (bool, str | None)`

فحص لقطة حالة الخوارزمية المحفوظة في سياق المظروف: تُرجع `(True, السبب)` إذا كانت الخوارزمية PROHIBITED أو DEPRECATED أو على تقادم وفق العمر.

#### مساعدات السجل `AlgorithmRegistry`

- `get_algorithm(algorithm_id)` / `is_algorithm_allowed(algorithm_id)` — جلب المواصفات وفحص السماح (PROHIBITED يُرفض)
- `get_recommended_algorithm(algorithm_type, security_level=SecurityLevel.LEVEL_256)` — الخوارزمية APPROVED الأعلى أمانًا
- `list_algorithms_by_type(algorithm_type)` / `get_deprecated_algorithms()`
- `get_migration_path(from_algorithm)` — البديل المصرَّح به من قواعد الترحيل

**مثال (تم التحقق منه):**
```python
import os
from zyracrypt.core_cryptography.algorithm_agility_versioning import (
    create_versioned_encryption,
    create_migration_manager,
)

ve = create_versioned_encryption()
wrapping_key = os.urandom(32)

# مظروف مغلف: لا مفتاح نصي داخل المظروف
envelope = ve.encrypt(b"secret payload", algorithm_id="aes-256-gcm-v1",
                      wrapping_key=wrapping_key)
assert "wrapped_key" in envelope and "key" not in envelope
assert ve.decrypt(envelope, wrapping_key=wrapping_key) == b"secret payload"

# ترحيل إلى بديل موصى به مع الحفاظ على التغليف
mgr = create_migration_manager()
new_envelope = mgr.migrate_encrypted_data(envelope, wrapping_key=wrapping_key)
```

---

## key_management

### KeyManager

مدير شامل للمفاتيح.

#### `__init__()`

```python
from zyracrypt.key_management.key_manager import KeyManager

key_manager = KeyManager()
```

**الخصائص والدوال الرئيسية:**
- `derive_key_from_password(password, salt, kdf_type="Argon2"|"PBKDF2"|"scrypt", length=32) -> bytes`
- `generate_and_store_symmetric_key(...)` / `get_symmetric_key(key_id)`
- `generate_ecdh_key_pair(...)` / `derive_shared_secret_ecdh(...)`
- `generate_dh_parameters(...)` / `generate_dh_key_pair(...)` / `derive_shared_secret_dh(...)`
- `generate_pqc_key_pair(algorithm_name)` / `simulate_qkd(length)`
- `delete_key(key_id)`

> **ملاحظة PQC (مُصلَحة في جولة 2026-12-28):** كان استيراد وحدة PQC في
> `key_manager` يشير إلى مسار ما قبل 2.1.0 (`post_quantum_cryptography.`
> كحزمة عليا) — نفس فئة عيب الترحيل التي أُصلحت لـ GroupE2EEncryption في
> 2.3.1 — فكان `PQC_AVAILABLE` خاطئًا دائمًا وترمي `generate_pqc_key_pair`
> و`simulate_qkd` بـ `NotImplementedError` في كل بيئة. الاستيراد الآن نسبي
> إلى الوحدة الحقيقية داخل الحزمة، والدالتان تعملان عبر وحدة
> `PostQuantumCryptographyUnit` **الوهمية الموثقة** (مادة مفاتيح dummy
> لتوافق الواجهة والاختبار فقط — ليست حماية ما بعد الكميّة حقيقية؛ اربط
> باكند liboqs-python حقيقي قبل الإنتاج). بلا وحدة متاحة تستمر الدالتان في
> رمي `NotImplementedError`.

---

### KeyGenerator

توليد واشتقاق المفاتيح (من `zyracrypt.key_management.key_generator`).

#### `generate_symmetric_key(length=32) -> bytes`

توليد مفتاح متماثل عشوائي.

#### `derive_key_argon2(password: bytes, salt: bytes, length=32) -> bytes`

اشتقاق مفتاح بكلمة مرور عبر Argon2id.

#### `derive_key_scrypt(password: bytes, salt: bytes, n=16384, r=8, p=1, length=32) -> bytes`

اشتقاق مفتاح بكلمة مرور عبر scrypt.

#### `derive_key_pbkdf2(password: bytes, salt: bytes, iterations=100000, length=32) -> bytes`

اشتقاق مفتاح بكلمة مرور عبر PBKDF2-HMAC.

**ملاحظة:** الملح يُولّده المستدعي عبر `os.urandom(16)` ويُحفظ مع البيانات المشفرة — الأنواع الثلاثة تأخذ كلمة المرور كبايتات (`password.encode("utf-8")`).

**مثال:**
```python
import os
from zyracrypt.key_management.key_generator import KeyGenerator

key_gen = KeyGenerator()
salt = os.urandom(16)
key = key_gen.derive_key_argon2("كلمة-مرور-قوية".encode("utf-8"), salt, length=32)
print(len(key))  # 32
```

---

### EnhancedKDF

اشتقاق مفاتيح محسّن (من `zyracrypt.key_management.enhanced_kdf_password`).

#### `derive_key(password, salt=None, algorithm=KDFAlgorithm.ARGON2ID, security_profile=SecurityProfile.INTERACTIVE)`

اشتقاق مفتاح مع ملف أمني. كل استدعاء يولّد ملحًا عشوائيًا جديدًا ما لم
تمرّر `salt` صريحًا — لأجل اشتقاق قابل للتكرار مرّر الملح نفسه.

**المعاملات:**
- `password` (str | bytes): كلمة المرور
- `salt` (bytes, اختياري): الملح — يولَّد تلقائيًا عند إغفاله
- `algorithm` (KDFAlgorithm): الخوارزمية
- `security_profile` (SecurityProfile): الملف الأمني

**القيمة المرجعة:**
- DerivedKeyMaterial (يحمل `.key` و `.salt` و `.algorithm`)

**الثوابت:**

```python
from zyracrypt.key_management.enhanced_kdf_password import KDFAlgorithm, SecurityProfile

print([m.name for m in KDFAlgorithm])
# ['ARGON2ID', 'ARGON2I', 'SCRYPT', 'PBKDF2_SHA256', 'PBKDF2_SHA512', 'HKDF_SHA256']
print([m.name for m in SecurityProfile])
# ['INTERACTIVE', 'SENSITIVE', 'PARANOID']
```

#### `verify_derived_key(password, derived_material)`

التحقق من كلمة المرور مقابل المادة المشتقة — يعيد `bool`.

> **ملاحظة:** توجد نسخة ثانية أدنى مستوى في
> `zyracrypt.key_management.enhanced_kdf` (أُحيت بعد أن كانت ميتة منذ
> 2.1.0): `EnhancedKDF(kms_provider=None, enable_pepper=True)` مع
> `derive_key(password_bytes, salt_bytes, parameters)` فوق ثماني خوارزميات
> (`KDFParameters.get_secure_defaults(KDFAlgorithm.ARGON2ID)` وما شابه)،
> و`hash_password`/`verify_password`/`needs_rehash` فوق Argon2id، وفئة
> `PAKEProtocol` لمصادقة كلمات المرور. **انتبه:** الفلفل (pepper) الافتراضي
> عشوائي لكل نسخة من الكائن — نفس المدخلات على كائن جديد يعطي مفتاحًا
> مختلفًا؛ مرّر `enable_pepper=False` للاشتقاق القابل للتكرار عبر التشغيلات،
> أو ثبّت الفلفل عبر KMS.

---

### PasswordValidator

التحقق من قوة كلمات المرور.

#### `validate_password(password)`

التحقق من قوة كلمة المرور (يُستخدم داخليًا في `SecurePasswordStore` —
كلمة المرور الضعيفة ترفع `ValueError` عند التخزين).

**القيمة المرجعة:**
```python
{
    'valid': bool,
    'strength': str,  # 'weak', 'fair', 'good', 'strong', 'very_strong'
    'score': int,     # 0-100
    'errors': list
}
```

#### `generate_secure_password(length=16, include_symbols=True)`

توليد كلمة مرور آمنة.

---

### EnvelopeEncryptionManager

إدارة التشفير بالمغلف.

#### `generate_data_encryption_key(purpose, algorithm="AES-256-GCM", security_level=KeyStorageLevel.STANDARD)`

توليد مفتاح تشفير بيانات.

**المعاملات:**
- `purpose` (str): الغرض من المفتاح
- `algorithm` (str): الخوارزمية
- `security_level` (KeyStorageLevel): مستوى الأمان

**القيمة المرجعة:**
- tuple: (key_id, wrapped_key)

**الثوابت:**

```python
from zyracrypt.key_management.envelope_encryption_kms import KeyStorageLevel

print([m.name for m in KeyStorageLevel])
# ['STANDARD', 'HSM_BACKED', 'FIPS_VALIDATED', 'QUANTUM_RESISTANT']
```

#### `encrypt_with_wrapped_key(wrapped_key, plaintext)`

تشفير باستخدام مفتاح مغلف.

#### `decrypt_with_wrapped_key(wrapped_key, ciphertext)`

فك تشفير باستخدام مفتاح مغلف.

#### `rotate_key(wrapped_key)`

تدوير المفتاح.

**القيمة المرجعة:**
- WrappedKey: مفتاح مغلف جديد (نصّ التشفير القديم يُفك بالمفتاح الجديد)

---

### SecureKeyStore

مخزن مفاتيح على القرص بصيغة JSON منظمة (المفاتيح تُخزن كنص hex). يستخدمه `KeyManager` داخليًا ويمكن استخدامه مباشرة.

> ⚠️ **ملاحظة أمنية:** المفاتيح تُحفظ في الملف **بنص hex غير مشفر** — هذا التخزين منظّم لا مشفّر. استخدم أذونات ملف صارمة (0600) وتشفير القرص على مستوى النظام في البيئات غير الموثوقة، أو استخدم `EnvelopeEncryptionManager` لتغليف المفاتيح بمفتاح رئيسي.

#### `__init__(storage_path="./key_store.json")`

```python
from zyracrypt import SecureKeyStore

store = SecureKeyStore("./my_keys.json")
```

#### `store_key(key_id, key_material, expiration_days=None)`

تخزين مفتاح (bytes) بمعرف نصي؛ `expiration_days` اختياري لصلاحية مؤقتة.

#### `get_key(key_id) -> bytes`

استرجاع مفتاح مخزن. يرفع `ValueError` لمعرف غير موجود أو منتهي الصلاحية.

#### `delete_key(key_id)`

حذف مفتاح. يرفع `ValueError` إن لم يوجد.

#### `list_keys() -> Dict[str, Any]`

قائمة المفاتيح مع بياناتها الوصفية (بدون المواد السرية).

**مثال:**
```python
key = SimpleCrypt.generate_key()
store.store_key("api-key-2026", key)
assert store.get_key("api-key-2026") == key
assert "api-key-2026" in store.list_keys()
```

#### `rotate(key_id, new_key=None, *, expiration_days=None, keep_history=1) -> Dict[str, Any]`

تدوير مفتاح: يستبدل مادته **ذرّيًا** (كتابة الملف بملف مؤقت ثم استبدال — لا تلف عند انقطاع العملية) ويحتفظ بسجل إصدارات محدود. المادة السابقة تبقى قابلة للاسترجاع عبر `get_key_version` خلال نافذة انتقال، فيمكن فك تشفير البيانات المشفرة بالإصدار القديم وإعادة تشفيرها بالجديد (هجرة إعادة التشفير). عند إهمال `new_key` تُولَّد بايتات عشوائية بنفس طول المادة الحالية (يُحفظ مستوى القوة)، وعند إهمال `expiration_days` تُحفظ سياسة الصلاحية الحالية.

**الوسائط:**
- `key_id`: معرف المفتاح المطلوب تدويره.
- `new_key`: مادة جديدة اختيارية (bytes)؛ `TypeError` إن لم تكن bytes، و`ValueError` إن كانت فارغة.
- `expiration_days`: نافذة صلاحية جديدة تُحسب من الآن (اختياري، يجب أن تكون موجبة).
- `keep_history`: عدد الإصدارات السابقة المحفوظة (افتراضي 1، والصفر يحذف السجل).

**يعيد:** قاموس بيانات وصفية للإصدار الجديد (`key_id`، `version`، `key_length`، `created_at`، `expiration_date`، `previous_versions`) — بدون أي مادة سرية.

**يرفع:** `ValueError` لمعرف غير موجود أو وسيطات غير صالحة، و`TypeError` لأنواع خاطئة.

**مثال تدوير مع نافذة إعادة تشفير (قابل للتنفيذ كاملًا):**
```python
from zyracrypt import SecureKeyStore, SimpleCrypt, SymmetricEncryption

store = SecureKeyStore("./my_keys.json")
store.store_key("db-key", SimpleCrypt.generate_key())
sym = SymmetricEncryption()

# بيانات مشفرة بإصدار 1 قبل التدوير
iv, ciphertext, tag = sym.encrypt_aes_gcm(store.get_key("db-key"), b"row-1")

meta = store.rotate("db-key", keep_history=1)
print(meta["version"], "previous:", meta["previous_versions"])   # 2 previous: [1]

new_key = store.get_key("db-key")                        # الإصدار الحالي
old_key = store.get_key_version("db-key", 1)             # نافذة الهجرة

# هجرة إعادة التشفير: فك بالإصدار القديم ثم تشفير بالجديد
plaintext = sym.decrypt_aes_gcm(old_key, iv, ciphertext, tag)
iv2, ciphertext2, tag2 = sym.encrypt_aes_gcm(new_key, plaintext)
assert sym.decrypt_aes_gcm(new_key, iv2, ciphertext2, tag2) == b"row-1"

# بعد إعادة تشفير كل البيانات: أغلق نافذة الهجرة
store.rotate("db-key", keep_history=0)
```

#### `get_key_version(key_id, version) -> bytes`

استرجاع مادة إصدار محدد — الإصدار الحالي متاح دائمًا **ضمن فترة الصلاحية** (يخضع لنفس فحص الانتهاء الذي يفرضه `get_key`؛ مفتاح منتهٍ يُرفض برسالة «has expired» على أي مسار)، أما الإصدارات التاريخية فتبقى قابلة للاسترجاع بغضّ النظر عن الانتهاء لأنها موجودة لنافذة هجرة إعادة التشفير. يرفع `TypeError` لنسخة غير رقمية و`ValueError` لمعرف غير موجود أو مفتاح منتهٍ أو إصدار أُخرج من السجل (أو لم يوجد قط).

---

### EnvelopeKeyManager

مدير مفاتيح المغلف الهرمي فوق مزود KMS: **مفتاح الجذر (KMS/HSM) ← مفتاح تشفير المفاتيح KEK ← مفاتيح تشفير البيانات DEK**. كل DEK يُولَّد محليًا ثم يُغلَّف بمفتاح KEK عبر المزود، فلا تترك مادة مفتاح بيانات خامًا في المخزن أبدًا — فقط الشكل المغلَّف. يكمل ما يقدمه `EnvelopeEncryptionManager` بواجهة إدارة مفاتيح صريحة (تدوير، إعادة تغليف، حذف آمن).

#### `__init__(kms_provider, storage_path="./envelope_keys.json")`

```python
from zyracrypt.key_management.kms_provider import (
    EnvelopeKeyManager,
    LocalDevKMSProvider,
)

kms = LocalDevKMSProvider("./dev_kms_keys.json")
manager = EnvelopeKeyManager(kms_provider=kms, storage_path="./envelope_keys.json")
```

> ⚠️ **ملاحظة أمنية:** `LocalDevKMSProvider` للتطوير فقط — مادة المفاتيح تُحفظ base64 في ملف JSON محلي. في الإنتاج استخدم مزود KMS/HSM حقيقيًا يحرس مفتاح الجذر.

**سلوك مفتاح KEK الرئيسي (منذ 2.10.1، وموسَّع ليعبر النسخ):** معرّف KEK المختار **يُخزَّن على مستوى النسخة** (`manager.master_kek_id`) ويُعاد التحقق منه من مخزن المزود حين يحتفظ بواحد — فاستدعاء البناء وكل استدعاء لاحق لـ `generate_dek` يعيد استخدام KEK واحدًا بدل توليد مفتاح رئيسي جديد في كل مرة (السلوك السابق كان يسبب تكدس مفاتيح في مخزن التطوير). يبقى البحث التاريخي عن وصف `Master KEK` في `wrapped_keys` مدعومًا للمخازن التي تحمل مثل هذا الإدخال فعليًا، ويليه إعادة استخدام مفتاح `role: master_kek` من مخزن المزود نفسه — مُفضِّلةً KEK الذي تشير إليه DEKs المخزّنة ثم الأقدم زمنيًا — فنسخة جديدة على المزود ذاته تعيد استخدام KEK الحالي. يُولَّد KEK جديد فقط حين لا يوجد ما يُعاد استخدامه (مثل مزود KMS بلا مخزن قابل للاستعلام).

#### `generate_dek(algorithm="AES-256", purpose=KeyPurpose.ENCRYPTION, metadata=None) -> str`

توليد DEK جديد وتغليفه بـ KEK الرئيسي.

**المعاملات:**
- `algorithm` (str): `"AES-256"` / `"AES-128"` / `"ChaCha20"`
- `purpose` (KeyPurpose): غرض الاستخدام (`ENCRYPTION` / `SIGNING` / `KEY_WRAPPING` / `KEY_EXCHANGE`)
- `metadata` (dict | None): ميتاداتا إضافية تُحفظ مع المفتاح

```python
dek_id = manager.generate_dek("AES-256", metadata={"service": "orders"})
print(dek_id[:8])  # dek-xxxx (معرّف عشوائي)
```

#### `get_dek(key_id) -> bytes`

فك تغليف واسترجاع مادة مفتاح البيانات الخام (32 بايت لـ AES-256). يحدّث إحصاءات الاستخدام ويحفظها. يرفع `ValueError` لمعرّف غير موجود أو مفتاح منتهٍ.

#### `rotate_dek(key_id) -> str`

تدوير DEK: تُولَّد مادة جديدة وتُغلَّف ويُعاد تسجيلها، ثم تُحذف المادة القديمة بعد فك تغليفها. **القيمة المرجعة:** معرّف المفتاح الجديد.

#### `rewrap_keys(old_kek_id, new_kek_id) -> list[str]`

إعادة تغليف كل المفاتيح المغلَّفة بـ KEK قديم بمفتاح KEK جديد (تدوير المفتاح الرئيسي دون كشف DEKs مطلقًا — الفك وإعادة التغليف يجريان في الذاكرة). **القيمة المرجعة:** قائمة معرّفات المفاتيح المُعاد تغليفها.

#### `delete_key(key_id, secure_delete=True) -> bool`

حذف مفتاح من المخزن؛ `secure_delete=True` يكتب فوق المادة المغلّفة بالأصفار قبل حذفها ثم يحفظ المخزن. **القيمة المرجعة:** `True` عند نجاح الحذف، `False` إن لم يوجد المعرف.

#### `list_keys(include_metadata=True) -> list[dict]`

قائمة مفاتيح المخزن مع ميتاداتا (`algorithm`, `created_at`, `last_used`, `usage_count`, `purpose`, ...) دون مادة المفتاح.

#### `get_key_metadata(key_id) -> KeyMetadata`

ميتاداتا المفتاح الكاملة (`KeyMetadata` مع `algorithm`، `created_at`، `expires_at`، `usage_count`...). يرفع `ValueError` لمعرّف غير موجود.

---

## advanced_features

### ShamirSecretSharing

مشاركة السر بطريقة شامير.

#### `split_secret(secret, threshold, total_shares)`

تقسيم سر إلى أجزاء.

**المعاملات:**
- `secret` (bytes): السر
- `threshold` (int): عدد الأجزاء المطلوبة لإعادة البناء
- `total_shares` (int): إجمالي عدد الأجزاء

**القيمة المرجعة:**
- list[SecretShare]

#### `reconstruct_secret(shares)`

إعادة بناء السر من الأجزاء.

**المعاملات:**
- `shares` (list): قائمة الأجزاء (على الأقل threshold)

**القيمة المرجعة:**
- bytes: السر الأصلي

---

### ThresholdECDSA

التوقيع العتبي ECDSA.

#### `generate_threshold_keypair(threshold, total_participants, participants)`

توليد زوج مفاتيح عتبي.

**المعاملات:**
- `threshold` (int): عدد التوقيعات المطلوبة
- `total_participants` (int): إجمالي المشاركين
- `participants` (list): قائمة معرّفات المشاركين

**القيمة المرجعة:**
- ThresholdKeypair

#### `create_partial_signature(keypair, share_index, message, participant_id)`

إنشاء توقيع جزئي.

#### `combine_partial_signatures(keypair, partial_signatures, message)`

دمج التوقيعات الجزئية.

**القيمة المرجعة:**
- ThresholdSignature

#### `verify_threshold_signature(keypair, signature, message)`

التحقق من التوقيع العتبي.

---

### GroupE2EEncryption

تشفير المجموعات من نهاية إلى نهاية
(من `zyracrypt.advanced_features.group_e2e_encryption`) — يحتاج
`KeyManager` و`EncryptionFramework`. أُصلح استيراد الوحدة في 2.3.1
(كانت معطلة منذ ترحيل 2.1.0).

```python
from zyracrypt.advanced_features.group_e2e_encryption import GroupE2EEncryption
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
from zyracrypt.key_management.key_manager import KeyManager

group = GroupE2EEncryption(KeyManager(), EncryptionFramework())
group.create_group("team-1", "alice", b"alice-public-key")
group.add_member_to_group("team-1", "bob", b"bob-public-key", "alice")

encrypted = group.encrypt_group_message("team-1", "alice", b"Team update")
# مغلّف: {group_id, sender_id, ciphertext, iv, tag, key_version,
#         message_counter, timestamp}
plaintext = group.decrypt_group_message(encrypted, "bob")
```

#### `create_group(group_id, creator_id, creator_public_key)`

إنشاء مجموعة — المُنشئ أول عضو. يعيد dict بحالة `created` و`member_count`
و`key_version`.

#### `add_member_to_group(group_id, new_member_id, new_member_public_key, inviter_id)`

إضافة عضو. **الخطأ:** مجموعة غير موجودة → `ValueError`.

#### `remove_member_from_group(group_id, member_id, remover_id)`

إزالة عضو — **تدوّر مفتاح المجموعة**: يعيد `new_key_version`، وكل رسائل
الإصدار السابق تُرفض بعد التدوير (`ValueError`).

#### `encrypt_group_message(group_id, sender_id, message: bytes)`

تشفير رسالة للجميع. **الخطأ:** مرسل ليس عضوًا → `ValueError`.

#### `decrypt_group_message(encrypted_message, recipient_id)`

فك الرسالة — أي عضو حالي. **الخطأ:** إصدار مفتاح لا يطابق → `ValueError`.

#### `get_group_info(group_id)` / `export_group_key_for_member(group_id, member_id, member_public_key)`

معلومات المجموعة / تصدير مفتاح المجموعة لعضو مُغلّفًا بمفتاحه العام. منذ
جولة 2026-12-20 التغليف **حقيقي**: الحمولة تُغلق بـ AES-256-GCM تحت مفتاح
تغليف عشوائي يصل للعضو عبر تشفير غير متماثل فقط — لمفتاح EC عام (أي منحنى
معياري) ECIES عبر ECDH زائف + HKDF-SHA256 مع نشر المفتاح العام الزائف
(`ephemeral_public_key`)، ولمفتاح RSA عام مغلّف RSA-OAEP (MGF1/SHA-256)
(`encrypted_wrap_key`). الحقل الناتج `scheme` يساوي `ecies-p256` أو
`rsa-oaep-envelope`، ولا يوجد أي سر نصي في الحمولة (أُزيل `temp_key` القديم).
قبل 2.8.3 كان مفتاح التغليف يُعاد بجوار الحمولة دون تشفير —
المستخدمون الذين يعتمدون على هذا الحقل غير الآمن يجب أن يحدّثوا عملاءهم.

#### `decrypt_exported_group_key(encrypted_key_data, member_private_key)`

دالة على مستوى الوحدة تفك غلاف التصدير لدى العضو: تفتح مغلّف RSA-OAEP بالمفتاح
الخاص أو تشتق مفتاح التغليف عبر ECDH الزائف + HKDF (بنفس `info`)، ثم تفك
AES-256-GCM وتعيد الحمولة: `group_master_key` (hex) و`key_version`
و`group_id`. **الخطأ:** مخطط مجهول أو مفاتيح غير مطابقة → `ValueError`؛
مفتاح خاص خاطئ أو حمولة عبثت → `InvalidTag` أو خطأ فك RSA.

---

### SecureEnclave

المكان الآمن للحسابات.

#### `__init__(enclave_type=EnclaveType.SOFTWARE_ENCLAVE)`

```python
from zyracrypt.advanced_features.secure_mpc_enclaves import SecureEnclave, EnclaveType

enclave = SecureEnclave(EnclaveType.SOFTWARE_ENCLAVE)
```

**الثوابت:**

```python
from zyracrypt.advanced_features.secure_mpc_enclaves import EnclaveType

print([m.name for m in EnclaveType])
# ['SOFTWARE_ENCLAVE', 'SECURE_MEMORY', 'HSM_ENCLAVE', 'TEE_ENCLAVE']
```

#### `store_secret(secret_id, secret_data)`

تخزين سر في المكان الآمن.

#### `retrieve_secret(secret_id)`

استرجاع سر.

#### `secure_computation(function, input_key, output_key)`

تنفيذ حساب آمن (الدالة تتحقق `Callable[[bytes], bytes]` وتُستدعى على السر المخزّن بمعرّف `input_key` ويُخزّن الناتج بمعرّف `output_key`).

#### `get_attestation()`

الحصول على شهادة المكان الآمن.

#### `clear_secrets()`

مسح جميع الأسرار.

---

### MPCCoordinator

منسّق الحوسبة متعددة الأطراف (`zyracrypt.advanced_features.secure_mpc_enclaves`):
يسجّل المشاركين، يُنشئ الحسابات، يستقبل المشاركات، ينفّذ الدالة الآمنة داخل
المكان الآمن الخاص به، ويعيد النتائج والحالات.

#### `__init__()`

```python
from zyracrypt.advanced_features.secure_mpc_enclaves import MPCCoordinator

coordinator = MPCCoordinator()
```

#### `register_participant(participant)`

تسجيل مشارك (`MPCParticipant(participant_id, public_key, capabilities=...)`).

#### `create_computation(protocol, function_spec, required_participants)`

إنشاء حساب جديد وإعادة معرّفه الستعشري. منذ **2.10.0** يُشتق المعرّف عبر
تسلسل bytes-aware: قيم `bytes`/`bytearray` في `function_spec` (مثل رسالة
توقيع عتبية) تُسلسَل hex بدل رفع `TypeError: Object of type bytes is not
JSON serializable`. المخططات المتاحة (`MPCProtocol`):
`SECRET_SHARING` / `GARBLED_CIRCUITS` / `HOMOMORPHIC_ENCRYPTION` /
`OBLIVIOUS_TRANSFER`.

#### `submit_secret_share(computation_id, share)`

إيداع مشاركة (`SecretShare`) في المكان الآمن للمنسّق — هذا هو مخزن المشاركات
الوحيد الحقيقي (قبل 2.10.0 كانت `secure_signing` تقرأ من مكان آخر فتفشل).

#### `execute_secure_function(computation_id)` / `get_computation_result(computation_id)`

تنفيذ الدالة الآمنة ثم جلب النتيجة (`bytes` أو `None`).

#### `get_computation_status(computation_id)`

قاموس بالحالة: `protocol` / `status` (`initialized` ثم
`participants_joining` ثم `computing`) / عدد `participants`.

```python
import os
from zyracrypt.advanced_features.secure_mpc_enclaves import (
    MPCCoordinator, MPCParticipant, MPCProtocol,
)

coordinator = MPCCoordinator()
for participant_id in ["طرف_1", "طرف_2", "طرف_3"]:
    coordinator.register_participant(MPCParticipant(
        participant_id=participant_id,
        public_key=os.urandom(32),
        capabilities=[MPCProtocol.SECRET_SHARING],
    ))

computation_id = coordinator.create_computation(
    protocol=MPCProtocol.SECRET_SHARING,
    function_spec={"function": "threshold_decryption", "threshold": 3},
    required_participants=["طرف_1", "طرف_2", "طرف_3"],
)
status = coordinator.get_computation_status(computation_id)
print(status["protocol"], status["status"], len(status["participants"]))
# secret_sharing initialized 3
```

---

### SecureKeyGeneration

توليد مفاتيح موزعة وتوقيع عتبي (`zyracrypt.advanced_features.secure_mpc_enclaves`)
على رأس منسّق MPC ومكان آمن خاصَين به.

#### `distributed_key_generation(participants, threshold, key_type="ecdsa")`

توليد مفتاح ECDSA P-256 (`key_type="ecdsa"`) أو مفتاح متناظر 32 بايت وقسمته
XOR بين الأطراف، وإعادة معرّف الحساب.

#### `get_key_info(computation_id)`

معلومات المفتاح: `participants` / `generation_status` / `created_at` /
`available_for_signing`.

#### `secure_signing(computation_id, message, signing_participants)`

توقيع عتبي للرسالة (`bytes`) يعيد **32 بايت** أو `None` عند فشل إعادة البناء.
**العقد** (منذ 2026-12-22): ينقل كل مشارك مُدرج مشاركته الفعلية (أي فهرس،
لا الفهرس 1 فقط)، يعيد بناء المفتاح عبر XOR داخل المكان الآمن ويطابقه مع
**التزام المفتاح** الذي سجّله `distributed_key_generation` (`sha256(key)`)
قبل إصدار التوقيع. المخطط التجريبي XOR هو N-of-N، لذا ينجح التوقيع فقط مع
**كل** مشاركي الحساب؛ قائمة جزئية أو مشاركة عبثت أو التزام مفقود ⇒ فشل هادئ
بـ `None` (لا توقيع بلا تحقق إعادة البناء). التاريخ: قبل 2.10.0 كان يقرأ
المشاركات من مكان آمن لا يُكتب أبدًا فكان يعيد `None` دائمًا؛ وبين 2.10.0
وهذا التحسين كان ينقل فهرس 1 فقط فكان التوقيع يعمل مع أول مشارك تحديدًا
وكانت المجموعات الجزئية قد تنتج توقيعًا غير مُتحقَّق منه.

```python
from zyracrypt.advanced_features.secure_mpc_enclaves import SecureKeyGeneration

key_gen = SecureKeyGeneration()
computation_id = key_gen.distributed_key_generation(
    participants=["بنك_أ", "بنك_ب", "بنك_ج", "بنك_د"],
    threshold=3,
    key_type="ecdsa",
)

# قائمة التوقيع = كل مشاركي الحساب (مخطط XOR هو N-of-N)
signature = key_gen.secure_signing(
    computation_id, "موافقة التحويل رقم 42".encode("utf-8"),
    ["بنك_أ", "بنك_ب", "بنك_ج", "بنك_د"],
)
print(type(signature).__name__, len(signature))  # bytes 32

# قائمة جزئية => فشل هادئ
print(key_gen.secure_signing(computation_id, b"msg", ["بنك_أ"]))  # None
```

---

### HybridPQCEngine

التشفير الهجين الكمي (من `zyracrypt.advanced_features.hybrid_pqc_enhanced`).

> **متطلب:** `pqcrypto` (المثبّتة مع extra `dev` على لينكس) أو `quantcrypt` —
> بدون أي مكتبة PQC يرفع المُنشئ `RuntimeError` ("No post-quantum
> cryptography library available")، وإذا بقيت المقابض بلا إعداد بعد التهيئة
> يرفع "Failed to initialize post-quantum algorithm handles" (حارس دفاعي
> لا يُبلغ عنه في البيئات الواقعية). مع مكتبة متاحة قد يغيب مقبض تواقيع
> ML-DSA (أسماء فئات الباكند تتغير بين الإصدارات) — حينها يتدهور النصف
> الكمي فقط إلى مشتق التجزئة الموثّق في docs/05 بينما يبقى الكلاسيكي حقيقيًا
> — تحقق دائمًا من `engine.get_algorithm_info()['library_used']`.

#### `__init__(security_level: int = 128)`

```python
from zyracrypt.advanced_features.hybrid_pqc_enhanced import HybridPQCEngine

engine = HybridPQCEngine(security_level=128)  # 128 / 192 / 256
```

كل نسخة من المحرك تحصل على **نسخة خاصة** من إعدادات المستوى
(`SecurityLevel`) — تعديل `engine.security_config` لا يؤثر على المحركات
الأخرى ولا على جدول المستويات المشترك.

**الثوابت:**

```python
from zyracrypt.advanced_features.hybrid_pqc_enhanced import SecurityLevel
import dataclasses

print([f.name for f in dataclasses.fields(SecurityLevel)])
# ['classical_curve', 'pq_algorithm', 'security_bits', 'fips_compliance']
```

#### `generate_hybrid_keypair()`

توليد أزواج مفاتيح هجينة.

**القيمة المرجعة:**
- tuple: (public_keys, private_keys)

#### `hybrid_key_exchange(public_keys)`

تبادل مفتاح هجين.

**القيمة المرجعة:**
- HybridKeyMaterial

#### `generate_hybrid_signature_keypair()`

توليد مفاتيح توقيع هجينة. النصف الكلاسيكي يُولَّد على **منحنى المستوى نفسه**
(P-256 عند 128، P-384 عند 192، P-521 عند 256)، والمفاتيح السابقة المولّدة
على P-256 الثابت لم تكن قابلة للتحقق عند 192/256 (مُصلَح في 2.11.1).

**القيمة المرجعة:**
- tuple: (public_keys, private_keys) مع `algorithm_info['classical']`
  يسمّي المنحنى الفعلي (`ECDSA-P256` / `ECDSA-P384` / `ECDSA-P521`) —
  والتحقق يقرأ هذا التصريح (انظر `hybrid_verify` أدناه).

#### `hybrid_sign(private_keys, message)`

توقيع هجين.

**القيمة المرجعة:**
- dict[str, bytes]: `{'classical': ..., 'pq': ..., 'algorithm_info': ...}` —
  الكلاسيكي ECDSA حقيقي دائمًا، و`pq` توقيع ML-DSA-87 حقيقي عند توفر مقبض
  المخطط، أو مشتق تجزئة متسق عند غياب مقبض ML-DSA (تدهور جزئي محصور
  بالنصف الكمي، موثّق في docs/05 — الجزء الكلاسيكي يبقى ECDSA حقيقيًا).

#### `hybrid_verify(public_keys, message, signatures)`

التحقق من التوقيع الهجين. يُقرأ المنحنى الكلاسيكي من التصريح الذي يحمله
التوقيع نفسه (`algorithm_info['classical']`)، لذا يتحقق التوقيع المولّد عند
مستوى أمان تحت أي محرك آخر مهما اختلفت إعداداته (تحقق غير مرتبط بمستوى
المحرك). المفاتيح بلا تصريح تُتحقق وفق منحنى المحرك المتحقق، واسم منحنى
غير معروف يُتجاهل — والفشل يبقى مغلقًا دائمًا (`False` لا استثناء).

#### `save_hybrid_signature_keypair(path, public_keys, private_keys, passphrase)`

حفظ زوج مفاتيح التوقيع الهجين في ملف واحد مُشفَّر بعبارة مرور **إلزامية**
(scrypt n=2^14/r=8/p=1 يشتق مفتاح AES-256-GCM بملح جديد 16 بايت وnonce
جديد 12 بايت لكل حفظ)، ويُنشأ الملف بأذونات 0600 لأنه يحتوي مادة مفاتيح
سرية. الحزمة تحفظ النصفين معًا ليبقى التوقيع والتحقق متسقين بعد
الاستعادة. رفع `ValueError` عند عبارة مرور فارغة أو حقل مفقود أو منحنى
غير مدعوم (غير P-256/P-384/P-521). الضمان نفسه يصح عند إعادة الكتابة فوق ملف قائم بأذونات أوسع
(`os.fchmod(fd, 0o600)` قبل الكتابة). مثال كامل قابل للتشغيل:
`examples/hybrid_signing_persistence.py`.

#### `load_hybrid_signature_keypair(path, passphrase)`

استعادة الزوج المحفوظ: يُعيد `(public_keys, private_keys)` كما أعادها
`generate_hybrid_signature_keypair` في الأصل — بما يشمل كائن EC الحيّ
`classical_obj` — فيمكن استئناف التوقيع في عملية أو جهاز آخر عبر
`hybrid_sign`. رفع `WrongPasswordError` عند عبارة مرور خاطئة أو حزمة
معدّلة، و`CorruptedDataError` عند ملف تالف أو إصدار حزمة غير معروف،
و`FileNotFoundError` عند غياب الملف.

```python
from zyracrypt.advanced_features.hybrid_pqc_enhanced import (
    HybridPQCEngine,
    load_hybrid_signature_keypair,
    save_hybrid_signature_keypair,
)

engine = HybridPQCEngine(security_level=128)
sig_public, sig_private = engine.generate_hybrid_signature_keypair()
save_hybrid_signature_keypair("signer.zck", sig_public, sig_private, "pass")
sig_public, sig_private = load_hybrid_signature_keypair("signer.zck", "pass")
```

#### `get_algorithm_info()`

معلومات الخوارزميات.

---

### SideChannelGuard

الحماية من الهجمات الجانبية.

#### `secure_compare(a, b)`

مقارنة آمنة بوقت ثابت (دالة كائن).

```python
from zyracrypt.advanced_features.side_channel_protection import SideChannelGuard

guard = SideChannelGuard()
secret1 = "قيمة-سرية".encode("utf-8")
secret2 = "قيمة-سرية".encode("utf-8")
is_equal = guard.secure_compare(secret1, secret2)
```

#### `secure_random(size)`

توليد بيانات عشوائية آمنة (الحجم بالبايت إلزامي).

```python
random_bytes = guard.secure_random(32)
```

#### مسح الذاكرة الآمن

مسح البايتات الحساسة من الذاكرة عبر `ConstantTimeOperations.secure_zero` (دالة صنفية تأخذ `bytearray`):

```python
from zyracrypt.advanced_features.side_channel_protection import ConstantTimeOperations

sensitive_data = bytearray("كلمة-مرور".encode("utf-8"))
ConstantTimeOperations.secure_zero(sensitive_data)
```

#### `PowerAnalysisProtection.power_masking_aes_operation(key, plaintext)` (static)

عملية AES-GCM مقنّعة استهلاك القدرة للحماية من تحليل الاستهلاك الكهربائي.
منذ **2.8.1** تعتمد العملية GCM بـ nonce عشوائي جديد في كل استدعاء بدل ECB،
وتعيد ثلاثية `(nonce, ciphertext, tag)` — خزّنها معًا لأن فك التشفير لا يتم
بدونها (العملية مصادقة الآن، وليست تشفيرًا خامًا).

```python
from zyracrypt.advanced_features.side_channel_protection import PowerAnalysisProtection

key = b"your-32-byte-key-here-for-aes256"
nonce, ciphertext, tag = PowerAnalysisProtection.power_masking_aes_operation(key, b"payload")

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag), backend=default_backend()).decryptor()
plaintext = decryptor.update(ciphertext) + decryptor.finalize()
```

> ملاحظة: منذ 2.8.1 تُبنى العمليات الوهمية أيضًا على GCM (كانت ECB سابقًا)،
> ولا تُعاد أي قيمة ثابتة بين الاستدعاءات لأن nonce يُولَّد من جديد كل مرة.

---

### الحماية من القوة الغاشمة والتسجيل الآمن (`security_hardening`)

وحدة التحصين الدفاعي: حماية من هجمات القوة الغاشمة على تسجيل الدخول، كشف الشذوذ،
وسجل أمني محمي بالتكاملية. جميع الفئات خيطية الآمنة — منذ **2.8.1** يستخدم
`BruteForceProtection` قفلًا عوديًا (`RLock`) لأن `get_remaining_attempts`
يستدعي `is_locked` وهو حائز على القفل (في الإصدارات الأقدم كان هذا يتسبب
بتعليق دائم لكل استدعاء).

```python
from zyracrypt.advanced_features.security_hardening import (
    SecurityHardeningManager,
    SecureLogger,
    BruteForceProtection,
    ThreatLevel,
    SecurityEventType,
)
```

#### `BruteForceProtection(max_attempts=5, lockout_duration=300)`

حماية من هجمات القوة الغاشمة على مستوى عنوان IP: يتتبع محاولات الفشل خلال نافذة زمنية
مساوية لمدة الحصر، ويحصر العنوان عند بلوغ الحد.

| الطريقة | الوصف |
|---|---|
| `record_attempt(source_ip, success)` | تسجيل محاولة؛ النجاح يمسح السجل. تعيد `True` إذا حُصر العنوان الآن |
| `is_locked(source_ip)` | `True` إذا كان العنوان محصورًا (الحصر المنتهي يُحذف تلقائيًا) |
| `get_remaining_attempts(source_ip)` | المحاولات المتبقية قبل الحصر (0 أثناء الحصور) |
| `get_lockout_remaining(source_ip)` | الثواني المتبقية من الحصر الحالي (0 إن لم يوجد) |

```python
bfp = BruteForceProtection(max_attempts=5, lockout_duration=300)

for _ in range(5):
    bfp.record_attempt("203.0.113.9", success=False)

assert bfp.is_locked("203.0.113.9")
assert bfp.get_remaining_attempts("203.0.113.9") == 0   # يعمل الآن — كان يعلق قبل 2.8.1
assert bfp.get_lockout_remaining("203.0.113.9") <= 300
```

#### `SecureLogger(log_file, integrity_key)`

سجل أمني مُصادق سطرًا بسطر: كل سطر JSON يُلحق به `HMAC-SHA256` بمفتاح
التكامل، والملف يُنشأ وصلاحياته `0600` (فحص التلاعب يفشل عند تعديل أي سطر
أو إعادة ترتيبه). منذ **2.8.1** يقبل اسم ملف مجردًا مثل `"security.log"`
دون مجلد، ولا يفشل بعد الآن مع `FileNotFoundError`.

```python
from zyracrypt.advanced_features.security_hardening import (
    SecureLogger, SecurityEvent, SecurityEventType, ThreatLevel,
)
import time

logger = SecureLogger("security.log", integrity_key=b"0123456789abcdef0123456789abcdef")
event = SecurityEvent(
    event_type=SecurityEventType.AUTHENTICATION_FAILURE,
    threat_level=ThreatLevel.LOW,
    timestamp=time.time(),
    source_ip="203.0.113.9",
    user_id=None,
    description="Three failed logins",
    metadata={},
)
logger.log_security_event(event)
assert logger.verify_log_integrity()   # True ما لم يُعدل الملف
```

#### `SecurityHardeningManager(config=None)`

المدير الجامع: يجمع حماية القوة الغاشمة وكاشف الشذوذ والسجل الآمن ويصدر الأحداث.
مفاتيح `config` المدعومة: `max_auth_attempts`، `lockout_duration`،
`anomaly_window_size`، `security_log_file` (الافتراضي
`<tempdir>/zyracrypt-security.log`)، `log_integrity_key` (إن لم يُعط
يُولَّد عشوائيًا — خزّنه إذا أردت التحقق من السجل لاحقًا).

| الطريقة | الوصف |
|---|---|
| `check_authentication(source_ip, success, user_id=None)` | يحكم على محاولة دخول عبر حماية القسري ويصدر الأحداث المناسبة؛ تعيد `False` إذا كان العنوان محصورًا |
| `monitor_operation(operation_type, duration, success, metadata=None)` | يراقب العمليات التشفيرية ويكشف الشذوذ عن سلوك الخط الأساس |
| `report_security_event(event_type, threat_level, description, source_ip=None, user_id=None, metadata=None)` | تسجيل حدث يدوي: يُكتب في السجل، يحدّث المقاييس، ويستدعي المعالجات المسجلة؛ مستويات CRITICAL تحصر المصدر تلقائيًا |
| `register_event_handler(event_type, handler)` | معالج مخصص لنوع حدث معين |
| `get_security_status()` | قاموس مقاييس: عدد الأحداث، العناوين المحصورة، صلاحية السجل، عمر الخط الأساس |
| `validate_input(input_data, expected_type, max_length=None)` | تحقق من النوع والطول مع تسجيل الإدخال غير الصالح كحدث أمني |

```python
manager = SecurityHardeningManager(config={"max_auth_attempts": 3, "lockout_duration": 600})

allowed = manager.check_authentication("203.0.113.9", success=False, user_id="alice")
status = manager.get_security_status()
print(status["total_security_events"], status["log_integrity_valid"])

manager.monitor_operation("encrypt", duration=0.42, success=True)
```

---

## post_quantum_cryptography

### PostQuantumCryptographyUnit

وحدة التشفير الكمي الموحدة — **وحدة تجريبية (placeholder)**: القيمة
`OQS_AVAILABLE` مُعطّلة قسرًا في الكود، وكل الدوال تعيد مواد وهمية
(مثل `b"dummy_public_key"` / `b"dummy_shared_secret"`). لا تستخدمها في
الإنتاج — استخدم `zyracrypt.advanced_features.pqc_cryptography`
(`PQCKeyEncapsulation` / `PQCDigitalSignature` / `PQCHybridEncryption`)
مع liboqs (`pip install zyracrypt[pqc]`).

#### `generate_kem_key_pair(algorithm_name)`

توليد زوج مفاتيح KEM (وهمي في هذه الوحدة).

**المعاملات:**
- `algorithm_name` (str): "Kyber512", "Kyber768", "Kyber1024"

#### `encapsulate_kem(algorithm_name, public_key)`

تغليف مفتاح (وهمي). **القيمة المرجعة:** tuple (ciphertext, shared_secret)

#### `decapsulate_kem(algorithm_name, private_key, ciphertext)`

فك التغليف (وهمي). **القيمة المرجعة:** bytes

#### `simulate_qkd(length=32)`

محاكاة توزيع مفاتيح كمي — دالة تعليمية صريحة وليست QKD حقيقية.

---

## specialized_security

### FileEncryptionManager

تشفير وفك تشفير ملفات كاملة عبر `EncryptionFramework` (AES-256-GCM أو ChaCha20-Poly1305) في حاوية ثنائية محكمة البنية.

#### صيغة الحاوية (منذ 2.8.0)

الحاوية تسلسل حقول مُسبقة الطول: كل حقل من اسم الخوارزمية و IV والوسم tag يُكتب كـ 4 بايتات big-endian بطول المحتوى يليها المحتوى نفسه، ثم النص المشفر خامة في المتبقي من الملف. هذه البنية تحل مشكلة الإطار القديم المفصول بأسطر جديدة التي كانت تفسد نحو 12% من الجولات لأن الـ IV والوسم بايتات عشوائية قد تحوي `0x0A`.

#### `encrypt_file(input_filepath, output_filepath, key, associated_data=None)`

يقرأ ملف الإدخال كاملًا، يشفره، ويكتب الحاوية إلى ملف الإخراج.

**المعاملات:**
- `input_filepath` (str): مسار الملف الأصلي المراد تشفيره
- `output_filepath` (str): مسار الحاوية المشفرة الناتجة
- `key` (bytes): مفتاح متناظر بطول 16/24/32 بايت
- `associated_data` (bytes, optional): بيانات إضافية تُربط بوسم المصادقة (يجب تمريرها نفسها عند فك التشفير)

#### `decrypt_file(input_filepath, output_filepath, key, associated_data=None)`

يقرأ الحاوية، يفكك حقول الإطار، ويعيد كتابة النص الأصلي.

**يرفع:**
- `ValueError` — إطار الحاوية تالف أو مبتور (حقول بطول غير صالح أو ملف أقصر من الحد الأدنى)
- `cryptography.exceptions.InvalidTag` — مفتاح خاطئ أو `associated_data` غير مطابق أو عبث بالبيانات

---

### SecureSessionManager

إدارة الجلسات الآمنة في الذاكرة: سجل جلسات بمعرّفات عشوائية آمنة (URL-safe) مولدة بـ `secrets`.

#### `create_session() -> str`

إنشاء جلسة جديدة وإرجاع معرّفها (URL-safe بطول عالي العشوائية).

**القيمة المرجعة:**
- str: معرّف الجلسة

**ملاحظة:** يخزّن السجل حقلي `created_at` (طابع زمني بالثواني منذ epoch — قابل للمقارنة مع `time.time()` و`datetime.fromtimestamp()`) وأي بيانات تضيفها لاحقًا عبر `set_session_data`.

#### `get_session_data(session_id) -> dict`

جلب بيانات الجلسة.

**الخطأ:**
- `KeyError` عند معرّف غير موجود.

#### `set_session_data(session_id, data)`

إضافة أو تحديث بيانات الجلسة (dict يُدمج مع الموجود).

**الخطأ:**
- `KeyError` عند معرّف غير موجود — أنشئ الجلسة أولًا.

#### `destroy_session(session_id)`

إتلاف الجلسة وحذف كل بياناتها (معرّف غير موجود: عملية لا تفعل شيئًا ولا ترفع خطأ).

**مثال:**
```python
from zyracrypt.specialized_security.secure_session_manager import SecureSessionManager

mgr = SecureSessionManager()
sid = mgr.create_session()
mgr.set_session_data(sid, {"user": "ahmed", "role": "admin"})
print(mgr.get_session_data(sid)["user"])   # ahmed
mgr.destroy_session(sid)
```

---

### SteganographyUnit

إخفاء حمولات بايتية داخل بكسلات الصور بطريقة LSB (البت الأقل أهمية). يحتاج الحزمة الاختيارية `pillow` (الـ extra `stego`) — الاستيراد والإنشاء يعملان دائمًا، والنداءات ترفع `ImportError` بتلميح التثبيت عند غيابها.

#### `embed_data(image_path, data, output_path)`

إخفاء `data` في صورة المصدر وكتابة صورة الإخراج.

**يرفع:**
- `ValueError` — الحمولة تحتوي المحدد المحجوز `b"#####END#####"` (نهاية الحمولة — الاستخراج كان سيبتقطها بصمت)، أو `output_path` خارج قائمة الصيغ **غير المُفقِدة المثبتة** — **منذ جولة 2026-12-31** القاعدة قائمة بيضاء لا قائمة سوداء: اللواحق المقبولة هي `.png` و `.bmp` و `.tiff`/`.tif` و `.tga` و `.ppm` (ظاهرة في `SteganographyUnit._LOSSLESS_SUFFIXES`)، وكل لاحقة أخرى تُرفض قبل أي معالجة برسالة تذكر اللواحق المقبولة. سبب الرفض: الترميزات المُفقِدة تُخرّب بتات LSB مع نجاح ظاهري — JPEG، وإعداد جودة WebP الافتراضي (مُفقِد افتراضيًا)، وتكميم لوحة GIF فوق 256 لونًا مميزًا (كلها مُثبتة وقت التشغيل) — واللواحق غير المعروفة (مثل `.dat` أو بلا لاحقة) ترفع نفس الخطأ الموثق بدل خطأ Pillow الخام. **منذ جولة 2026-12-30** حالتا المحدد والصيغة تفشلان مغلقة بدل السلوك الصامت القديم.
- `ImportError` — غياب `pillow`.

#### `extract_data(image_path) -> bytes`

استخراج الحمولة من صورة stego (يقرأ بت LSB من كل قناة حتى المحدد).

**يرفع:**
- `ValueError` — لا توجد حمولة مضمّنة أو المحدد غير موجود (صورة مُفقِدة أو تالفة).

**مثال:**
```python
from zyracrypt.specialized_security.steganography_unit import SteganographyUnit

unit = SteganographyUnit()
unit.embed_data("cover.png", b"hidden payload", "stego.png")   # لاحقة من القائمة البيضاء فقط
print(unit.extract_data("stego.png"))                          # b'hidden payload'

# المحاولات الآتية ترفع ValueError بدل النجاح الفاسد:
# unit.embed_data("cover.png", b"x", "out.jpg")                  # مُفقِدة (JPEG)
# unit.embed_data("cover.png", b"x", "out.webp")                 # مُفقِدة افتراضيًا (جودة WebP)
# unit.embed_data("cover.png", b"x", "out.gif")                  # تكميم اللوحة فوق 256 لونًا
# unit.embed_data("cover.png", b"x", "out.dat")                  # لاحقة غير معروفة
# unit.embed_data("cover.png", b"a#####END#####b", "out.png")    # يحوي المحدد المحجوز
```

---

### SecureDeletionUnit

حذف آمن للملفات: ثلاثة تمريرات لكتابة فوق المحتوى (0x00 ثم 0xFF ثم عشوائي) مع `fsync` قبل فك الارتباط.

#### `dod_5220_22_m_erase(filepath)`

مسح الملف بمعيار DoD 5220.22-M ثم حذفه. **منذ جولة 2026-12-30** فشل حذف الارتباط النهائي (`os.remove`) يُرفع كـ `OSError` بدل تمريره بصمت — الإبلاغ عن نجاح والملف لا يزال على القرص كان سلوكًا مفتوحًا للفشل في أداة أمان.

**يرفع:**
- `FileNotFoundError` — الملف غير موجود.
- `OSError` — تعذّر حذف الارتباط بعد اكتمال التمريرات (الملف ما يزال موجودًا — سلوك صادق).

---

## data_protection

### DataProtectionManager

تجهيز البيانات للتشفير واستعادتها بعد فك التشفير: تحويل الأنواع (str/dict/bytes) إلى bytes، وطبقة تشويش اختيارية (obfuscation) قبل التشفير.

#### `prepare_data_for_encryption(data, obfuscation_key=None) -> tuple[bytes, str]`

تحويل البيانات إلى bytes جاهزة للتشفير، مع وصف نوعها الأصلي لإعادة البناء لاحقًا.

**المعاملات:**
- `data` (str | bytes | dict): البيانات الأصلية
- `obfuscation_key` (bytes, optional): مفتاح تشويش إضافي (XOR) قبل التشفير — `None` يعني تخطي طبقة التشويش؛ **منذ جولة 2026-12-30** المفتاح الفارغ الصريح `b""` يرفع `ValueError` (كان يُتجاهَل بصمت فيُعطّل التشويش دون علم المستخدم)

**القيمة المرجعة:**
- tuple: (processed_bytes, original_type)

#### `restore_data_after_decryption(processed_data, original_type, obfuscation_key=None)`

إعادة بناء البيانات الأصلية بعد فك التشفير (العكس الدقيق لـ `prepare_data_for_encryption`).

**يرفع (منذ جولة 2026-12-30):**
- `ValueError` — مفتاح تشويش فارغ صريح، أو فشل إزالة التشويش/فك الضغط (مفتاح XOR خاطئ أو بيانات تالفة): خطأ `zlib.error` الخام يُعاد رفعه كـ `ValueError` موثقة بدل تسريب تفاصيل الضغط الداخلية

#### `make_data_secure(data) -> bytearray` / `unsecure_data(data) -> bytes`

تغليف البيانات الحساسة في `bytearray` قابلة للمسح الآمن / استرجاعها كـ bytes.

#### `zeroize_sensitive_data(data)`

مسح البيانات الحساسة من الذاكرة (استبدال محتوى `bytearray` بالأصفار).

**مثال:**
```python
from zyracrypt import DataProtectionManager, SecureMemoryHandling

dpm = DataProtectionManager()
processed, original_type = dpm.prepare_data_for_encryption({"user": "احمد"})
# ... شفر processed ثم فك التشفير ...
restored = dpm.restore_data_after_decryption(processed, original_type)
assert restored == {"user": "احمد"}

buffer = dpm.make_data_secure(b"secret")
dpm.zeroize_sensitive_data(buffer)   # مسح آمن بعد الانتهاء
```

### SecureMemoryHandling

معالجة ذاكرة آمنة: مسح البيانات الحساسة من الذاكرة عند الانتهاء منها.

#### `zeroize_data(data)`

استبدال محتوى `bytearray` بالأصفار في المكان — يمنع بقاء الأسرار في الذاكرة بعد الاستخدام.

**مثال:**
```python
from zyracrypt import SecureMemoryHandling

smh = SecureMemoryHandling()
buffer = bytearray(b"very-secret-key")
smh.zeroize_data(buffer)
assert buffer == bytearray(len(buffer))   # كله أصفار الآن
```

---

## أنواع البيانات

### WrappedKey

```python
from zyracrypt.key_management.envelope_encryption_kms import WrappedKey
import dataclasses

print([f.name for f in dataclasses.fields(WrappedKey)])
# ['wrapped_key', 'wrapping_algorithm', 'metadata', 'integrity_check', 'envelope_version']
```

### ThresholdKeyPair

```python
from zyracrypt.advanced_features.threshold_multisig_enhanced import ThresholdKeyPair
import dataclasses

print([f.name for f in dataclasses.fields(ThresholdKeyPair)])
# ['key_id', 'threshold', 'total_shares', 'scheme', 'public_key', 'shares', 'created_at', 'participants']
```

### HybridKeyMaterial

```python
from zyracrypt.advanced_features.hybrid_pqc_enhanced import HybridKeyMaterial
import dataclasses

print([f.name for f in dataclasses.fields(HybridKeyMaterial)])
# ['classical_shared_secret', 'pq_shared_secret', 'combined_shared_secret', 'pq_ciphertext',
#  'classical_public_key', 'pq_public_key', 'algorithm_info', 'timestamp', 'version']
```

---

**التالي**: [أفضل الممارسات الأمنية](08-security-best-practices.md)
