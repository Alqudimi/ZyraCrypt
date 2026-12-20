# 17. دليل SimpleCrypt — أسهل تشفير في بايثون (النسخة العربية)

> 🌐 هذه الترجمة العربية للدليل الرسمي [17-simplecrypt-guide.md](17-simplecrypt-guide.md) —
> النسخة الإنجليزية هي المرجع الأصلي وتُحدَّث أولًا.

`SimpleCrypt` هي إجابة ZyraCrypt على سؤال واحد:

> "لدي بيانات ولدي كلمة مرور. شفّرها. لا أريد تعلم التشفير، ولا أريد أن
> أُحرق."

فصل واحد، وكلمة مرور واحدة، وتشفير مصادق قوي (AES-256-GCM + اشتقاق مفاتيح
scrypt) مع إعدادات آمنة مضمّنة افتراضيًا.

---

## جدول المحتويات

1. [متى تستخدم SimpleCrypt](#متى-تستخدم-simplecrypt)
2. [تشفير النصوص](#تشفير-النصوص)
3. [تشفير البايتات](#تشفير-البايتات)
4. [تشفير الملفات](#تشفير-الملفات)
5. [تدفق الملفات الكبيرة](#تدفق-الملفات-الكبيرة)
6. [توليد كلمات مرور ومفاتيح قوية](#توليد-كلمات-مرور-ومفاتيح-قوية)
7. [صيغة حاوية .zc](#صيغة-حاوية-zc)
8. [معالجة الأخطاء](#معالجة-الأخطاء)
9. [النموذج الأمني — ما هو محمي وما ليس كذلك](#النموذج-الأمني)
10. [ملاحظات الأداء](#ملاحظات-الأداء)
11. [SimpleCrypt مقابل EncryptionFramework](#simplecrypt-مقابل-encryptionframework)
12. [أمثلة كاملة](#أمثلة-كاملة)

---

## متى تستخدم SimpleCrypt

✅ النسخ الاحتياطية، الأرشيفات الشخصية، أسرار بنمط `.env`، الملاحظات، الصور —
أي بيانات يكون فيها **كلمة مرور واحدة** نموذج ثقة معقولًا.

❌ غير مصمم لـ: المراسلة متعددة المستلمين (استخدم group E2E)، سير العمل
المفتاحي على الخوادم (استخدم `EncryptionFramework`)، أو المفاتيح الجذرية
المدعومة عتاديًا (وحدات KMS / التشفير بالمغلف).

## تشفير النصوص

```python
from zyracrypt import SimpleCrypt

crypt = SimpleCrypt("a long unique passphrase")

blob = crypt.encrypt_text("Eyes only 👀")       # -> سلسلة base64
secret = crypt.decrypt_text(blob)                # -> "Eyes only 👀"
```

الناتج *دُرع*: نص base64 عادي يمكنك تخزينه في JSON أو YAML أو خلية قاعدة
بيانات أو إرساله في رسالة. اليونيكود مدعوم بالكامل.

## تشفير البايتات

```python
blob = crypt.encrypt_bytes(b"\x89PNG...")        # حاوية ثنائية (bytes)
data = crypt.decrypt_bytes(blob)                 # البايتات الأصلية تعود
```

استخدم هذا للبيانات الثنائية التي ستبقى ثنائية (صور، أرشيفات zip، pickles).

## تشفير الملفات

```python
crypt.encrypt_file("photo.jpg")       # -> photo.jpg.zc   (الأصل يبقى)
crypt.decrypt_file("photo.jpg.zc")    # -> photo.jpg
crypt.encrypt_file("a.bin", output="custom-name.zc")   # إخراج صريح
```

قواعد واجهة الملفات:

- التشفير لا يحذف أو يعدل الملف الأصلي أبدًا.
- الإخراج الافتراضي لفك التشفير: إزالة `.zc`؛ وإلا إضافة `.decrypted`.
- الملفات المفقودة ترفع `FileNotFoundError`؛ لا يُكتب نصف ملف أبدًا.

## تدفق الملفات الكبيرة

للملفات الأكبر من الذاكرة، يشفر `encrypt_stream`/`decrypt_stream` بذاكرة ثابتة
(صيغة `ZCS v1`: مقاطع مصادقة بحجم 1 MiB افتراضيًا، ومفتاح scrypt جديد لكل تدفق
مشتق من كلمة المرور نفسها):

```python
with open("backup.tar", "rb") as src, open("backup.tar.zcs", "wb") as dst:
    meta = crypt.encrypt_stream(src, dst)   # بيانات وصفية: algorithm, kdf, chunks, plaintext_bytes

with open("backup.tar.zcs", "rb") as src, open("backup.tar.out", "wb") as dst:
    crypt.decrypt_stream(src, dst)
```

ملاحظات:

- خيارات قابلة للضبط: `algorithm="chacha20-poly1305"` و`chunk_size`
  (من 1 بايت إلى 64 MiB).
- كل مقطع يُتحقق منه قبل كتابة نصه — العبث وإعادة الترتيب والاقتطاع تفشل
  بالأخطاء المعتادة `WrongPasswordError` / `CorruptedDataError`. كلمة المرور
  الخاطئة تفشل عند المقطع الأول فلا يُكتب شيء؛ وعند فشل في منتصف التدفق تكون
  المقاطع المتحقق منها قبله قد كُتبت بالفعل في الكاتب — تخلَّ مما استلمه الكاتب
  متى ما رفع الاستدعاء خطأ (مثلًا: فك التشفير إلى ملف مؤقت ثم إعادة تسميته فقط
  عند النجاح).
- يعمل مع أي قارئ/كاتب ثنائي (sockets، pipes، `BytesIO`)، قابلًا للتموضع أو لا.
- مسار التدفق يستخدم دائمًا معاملات scrypt الخاصة بوحدة التدفق (n=2**14, r=8, p=1)؛
  خيارات `scrypt_n`/`scrypt_r`/`scrypt_p` الخاصة بالنسخة تنطبق على حاويات ZC1 فقط.
- للملفات الصغيرة استخدم `encrypt_file`/`decrypt_file` (حاويات `.zc` بعملية واحدة).

## توليد كلمات مرور ومفاتيح قوية

```python
pw = SimpleCrypt.generate_password(length=24)     # سلسلة عشوائية URL-safe
key = SimpleCrypt.generate_key()                   # 32 بايت عشوائية (شفّرها hex بنفسك)
```

## صيغة حاوية .zc

كل قيمة مشفرة هي كتلة ثنائية ذاتية الوصف:

```
offset  size  field
0       3     السحر "ZC1"
3       1     إصدار الصيغة (1)
4       16    ملح scrypt (عشوائي، لكل رسالة)
20      12    AES-GCM nonce (عشوائي، لكل رسالة)
32      ...   النص المشفر AES-256-GCM (علامة المصادقة ملحقة)
```

لأن الملح وnonce خاصان بكل رسالة، تشفير النص نفسه مرتين ينتج ناتجين
مختلفين، وإعادة استخدام المفتاح/IV مستحيلة بنيويًا.

## معالجة الأخطاء

```python
from zyracrypt import SimpleCrypt, WrongPasswordError, CorruptedDataError

crypt = SimpleCrypt("pw")
blob = crypt.encrypt_bytes(b"x")

try:
    other = SimpleCrypt("not-the-password")
    other.decrypt_bytes(blob)
except WrongPasswordError:
    ...  # كلمة مرور خاطئة أو البيانات عبث بها

try:
    crypt.decrypt_bytes(b"not-a-container")
except CorruptedDataError:
    ...  # سحر خاطئ / طول قصير / إصدار غير مدعوم / base64 غير صالح
```

كلمة المرور الخاطئة والحاوية المعبثة ترفعان *نفس* صنف الخطأ — عمدًا:
رسالة الخطأ يجب ألا تكشف أي جزء فشل.

## النموذج الأمني

**محمي:** سرية وسلامة البيانات في سكونها، ضد المهاجمين بلا كلمة المرور.
مقاومة القوة الغاشمة عبر scrypt (ذاكرة-صعبة، ~16 MiB لكل تخمين افتراضيًا).

**غير محمي ضد:** مهاجم يتحكم بالجهاز *أثناء فك التشفير* (مسجلو ضغطات
المفاتيح، كاشحات الذاكرة)؛ كلمة مرور منسية (لا استرجاع موجود — بالتصميم)؛
كلمات المرور الضعيفة (يُصدر تحذيرًا تحت 8 أحرف؛ استخدم `generate_password`).

**معاملات KDF:** scrypt بـ `N=2**14, r=8, p=1` (قابلة للضبط عبر معاملات
المُنشئ `scrypt_n`, `scrypt_r`, `scrypt_p`).

## ملاحظات الأداء

- اشتقاق المفتاح هو المهيمن: توقع ~50–150 مللي ثانية لكل تشفير/فك تشفير
  على حاسوب محمول نموذجي (هذه هي تكلفة scrypt العاملة كما يجب).
- للعمل الجماعي، أعد استخدام مثيل `SimpleCrypt` واحد — الاشتقاق لكل رسالة
  بالتصميم، لكن بناء المثيل رخيص.
- حمولة 1 MiB تُفك وتُشفر في أقل من ثانية (راجع `tests/test_simple.py`).

## SimpleCrypt مقابل EncryptionFramework

| | `SimpleCrypt` | `EncryptionFramework` |
|---|---|---|
| المادة السرية | كلمة مرور | بايتات مفتاح خام |
| اختيار الخوارزمية | افتراض آمن ثابت | AES-GCM / ChaCha20 / تلقائي / PQC هجين |
| البيانات المرافقة | لا | نعم |
| الصيغة | حاوية `.zc` محمولة | مخارج خوارزميات خام |
| الجمهور | الجميع | المطورون |

## أمثلة كاملة

**تخزين سر في ملف إعداد:**

```python
import json
from zyracrypt import SimpleCrypt

cfg = {"db_password": SimpleCrypt("master").encrypt_text("hunter2!!")}
open("settings.json", "w").write(json.dumps(cfg))
```

**تشفير مجلد:**

```python
import os
from pathlib import Path
from zyracrypt import SimpleCrypt

# اقرأ كلمة المرور من مخزن أسرارك (متغير بيئة هنا كمثال)
crypt = SimpleCrypt(os.environ["ZYRA_PRIVATE_PW"])
Path("./private").mkdir(exist_ok=True)
for f in Path("./private").iterdir():
    if f.is_file():
        crypt.encrypt_file(f)
```

**"دفتر كلمات مرور" صغير:**

```python
from zyracrypt import SimpleCrypt
crypt = SimpleCrypt(input("Journal password: "))
entry = crypt.encrypt_text(input("Dear diary... "))
with open("journal.txt", "a") as fh:
    fh.write(entry + "\n")
```

---

التالي: عودة إلى [فهرس الوثائق](00-index.md).
