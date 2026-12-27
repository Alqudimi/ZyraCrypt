<div dir="rtl">

# ZyraCrypt 🔒 — الدليل الشامل باللغة العربية

**مكتبة تشفير متكاملة بمعايير المؤسسات — سهلة للمبتدئين، قوية للمطورين، واضحة لنماذج الذكاء الاصطناعي.**

[![إصدار PyPI](https://img.shields.io/pypi/v/zyracrypt.svg?logo=pypi&label=PyPI)](https://pypi.org/project/zyracrypt/)
[![التحميلات](https://img.shields.io/pypi/dm/zyracrypt.svg?label=Downloads)](https://pypi.org/project/zyracrypt/)
[![CI](https://github.com/Alqudimi/ZyraCrypt/actions/workflows/ci.yml/badge.svg)](https://github.com/Alqudimi/ZyraCrypt/actions/workflows/ci.yml)
[![التغطية](https://raw.githubusercontent.com/Alqudimi/ZyraCrypt/badges/coverage.svg)](CONTRIBUTING.md#development-setup-5-minutes)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg?logo=python)](https://www.python.org/downloads/)
[![الرخصة: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> 🇬🇧 **English?** Read [README.md](README.md) — the complete English guide.
>
> 🤖 **للنماذج الذكاء الاصطناعي (ChatGPT / DeepSeek / غيرها):** هذا الملف و
> [docs/00-index.md](docs/00-index.md) و [AGENTS.md](AGENTS.md) مكتوبة بشكل
> منظّم ومحدّد لتفهمها وتستخدم المكتبة بشكل صحيح 100% دون تخمين.

---

## 📑 الفهرس

1. [ما هي ZyraCrypt ولماذا؟](#-ما-هي-zyracrypt-ولماذا)
2. [الطبقات الثلاث للاستخدام](#-الطبقات-الثلاث-للاستخدام)
3. [التثبيت](#%EF%B8%8F-التثبيت)
4. [البداية السريعة — الطريقة السهلة (SimpleCrypt)](#-البداية-السريعة--الطريقة-السهلة-simplecrypt)
5. [البداية السريعة — للمطورين (EncryptionFramework)](#-البداية-السريعة--للمطورين-encryptionframework)
6. [واجهة سطر الأوامر (CLI)](#%EF%B8%8F-واجهة-سطر-الأوامر-cli)
7. [جدول الميزات الكامل](#-جدول-الميزات-الكامل)
8. [التوثيق الكامل (18 دليلًا)](#-التوثيق-الكامل)
9. [الأمثلة الجاهزة للتشغيل](#-الأمثلة-الجاهزة-للتشغيل)
10. [الأمان](#%EF%B8%8F-الأمان)
11. [الأسئلة الشائعة](#-الأسئلة-الشائعة)
12. [المساهمة والدعم](#-المساهمة-والدعم)
13. [المطور والرخصة](#-المطور-والرخصة)

---

## 🎯 ما هي ZyraCrypt ولماذا؟

ZyraCrypt مكتبة بايثون شاملة للتشفير بمعايير المؤسسات (Enterprise-Grade)،
بُنيت على خوارزميات موثوقة ومُختبرة صناعيًا: **AES-256-GCM** و
**ChaCha20-Poly1305** و **RSA** و **ECDSA** و **Argon2/scrypt** للتشفير
الكلاسيكي، و **Kyber / Dilithium** للتشفير المقاوم للكمّ (ما بعد الكم).

المشكلة في معظم المكتبات أنها تجبرك على الاختيار: إمّا سهلة لكن ضعيفة،
أو قوية لكن معقّدة. **ZyraCrypt ترفض هذه المقايضة**:

- ✅ **آمنة افتراضيًا:** ملح (salt) عشوائي ورقم عشوائي (nonce) جديد لكل رسالة،
  وتشفير موثّق (Authenticated) يكشف أي تلاعب — لا يوجد مسار في الكود يعيد
  استخدام المفاتيح سرًّا.
- ✅ **سهلة للمبتدئين:** تشفير نص أو ملف بكلمة مرور واحدة بسطرين.
- ✅ **عميقة للخبراء:** تشفير هجين مقاوم للكم، توقيعات عتبية (Threshold)،
  حساب متعدد الأطراف (MPC)، جيوب آمنة (Enclaves)، إخفاء بيانات (Steganography).
- ✅ **واجهة سطر أوامر حقيقية:** شفِّر ملفات من الطرفية أو سكربتات الشِل
  دون كتابة بايثون.
- ✅ **جودة مُتحقَّق منها:** كل إصدار يجتاز الاختبارات الآلية على بايثون
  3.10–3.13 عبر GitHub Actions قبل نشره على PyPI.
- ✅ **توثيق صادق وشامل:** 18 دليلًا تغطي كل شيء من "ما هو التشفير؟" حتى
  تفاصيل التوقيعات العتبية.

## 🧩 الطبقات الثلاث للاستخدام

| الطبقة | لمن | الفكرة بسطر واحد |
|---|---|---|
| 🧩 `SimpleCrypt` | **الجميع** (بلا معرفة تشفير) | كلمة مرور واحدة → تشفير نص أو بايتات أو ملفات أو تدفقات |
| 🧰 `EncryptionFramework` | **المطورون** (تحكم كامل) | تشفير بالمفاتيح: AES-GCM / ChaCha20 / هجين PQC |
| ⌨️ أمر `zyracrypt` | **مستخدمو الطرفية والسكربتات** | `zyracrypt encrypt file.pdf -p كلمة_المرور` |

## 📦 التثبيت

```bash
# الطريقة القياسية — من PyPI
pip install zyracrypt

# إضافات اختيارية
pip install "zyracrypt[pqc]"     # التشفير المقاوم للكم (ML-KEM/ML-DSA؛ لينكس يسحب عجلات quantcrypt)
pip install "zyracrypt[api]"     # واجهة الويب للتشفير الطرف-للطرف
pip install "zyracrypt[stego]"   # التخفّي LSB في الصور (يجلب pillow)
pip install "zyracrypt[all]"     # كل الميزات
pip install "zyracrypt[dev]"     # أدوات التطوير (pytest, black, ...)
```

<details>
<summary>التثبيت من الكود المصدري / للتطوير</summary>

```bash
git clone https://github.com/Alqudimi/ZyraCrypt.git
cd ZyraCrypt
pip install -e .            # تثبيت قابل للتعديل
pip install -e ".[dev]"     # مع أدوات التطوير
```

</details>

**المتطلبات:** بايثون **3.10 أو أحدث** (3.10 / 3.11 / 3.12 / 3.13 مدعومة
ومُختبرة في CI). التبعيات الأساسية (`cryptography` و `pynacl` و
`argon2-cffi` و `defusedxml`) تُثبَّت تلقائيًا، بينما يحتاج التخفّي في
الصور (LSB) إلى الإضافة الاختيارية `stego`: `pip install "zyracrypt[stego]"`.

## 🚀 البداية السريعة — الطريقة السهلة (SimpleCrypt)

كلمة مرور واحدة، ثلاث استدعاءات. كل رسالة مشفَّرة تحمل ملحها ورقمها
العشوائي الخاصين بها:

```python
from zyracrypt import SimpleCrypt

crypt = SimpleCrypt("كلمة-مرور-قوية-جداً")

# 1) النصوص (الناتج base64 — آمن للتخزين في أي مكان)
blob = crypt.encrypt_text("رسالة سرية جداً")
assert crypt.decrypt_text(blob) == "رسالة سرية جداً"

# 2) البايتات الخام
data = crypt.encrypt_bytes(b"\x00\x01\x02")
assert crypt.decrypt_bytes(data) == b"\x00\x01\x02"

# 3) الملفات (الأصل يبقى سليمًا؛ الناتج يحمل لاحقة .zc)
crypt.encrypt_file("التقرير.pdf")       # -> التقرير.pdf.zc
crypt.decrypt_file("التقرير.pdf.zc")    # -> التقرير.pdf
```

كلمة المرور خاطئة أو البيانات عبث بها؟ تحصل على استثناء واضح — وليس
نصًا مشوهًا صامتًا:

```python
from zyracrypt.simple import WrongPasswordError, CorruptedDataError
```

الدليل الكامل: **[docs/17-simplecrypt-guide.md](docs/17-simplecrypt-guide.md)**

## 🧰 البداية السريعة — للمطورين (EncryptionFramework)

أنت تتحكم بالمفتاح والخوارزمية والبيانات المرتبطة:

```python
from zyracrypt import EncryptionFramework

framework = EncryptionFramework()
key = b"your-32-byte-key-here-for-aes256"   # 32 بايت = AES-256
data = "بيانات حساسة".encode("utf-8")

algo, iv, ciphertext, tag = framework.encrypt(data, key, "AES-GCM")
recovered = framework.decrypt(algo, key, iv, ciphertext, tag)
assert recovered == data
```

دع المكتبة تختار الخوارزمية تلقائيًا (`"auto"`) أو افرض ChaCha20:

```python
algo, nonce, ct, _ = framework.encrypt(data, key, "ChaCha20")
```

منذ 2.3.0 يمكن للمظروف الإصداري أيضًا إخفاء مفتاح تشفير البيانات: مرّر
`wrapping_key` فلا يحمل المظروف سوى نسخة مغلّفة منه — آمن للتخزين أو الإرسال
(راجع [docs/04](docs/04-advanced-features.md) و[مرجع الـ API](docs/07-api-reference.md)):

```python
import os
from zyracrypt.core_cryptography.algorithm_agility_versioning import (
    create_versioned_encryption,
)

ve = create_versioned_encryption()
wrapping_key = os.urandom(32)
envelope = ve.encrypt(b"secret payload", wrapping_key=wrapping_key)
assert ve.decrypt(envelope, wrapping_key=wrapping_key) == b"secret payload"
```

مفاتيح من كلمات مرور (Argon2id / scrypt / PBKDF2)، تخزين آمن، تدوير
المفاتيح، وتشفير المظروف: **[docs/03-key-management.md](docs/03-key-management.md)**

## ⌨️ واجهة سطر الأوامر (CLI)

يُثبَّت أمر `zyracrypt` تلقائيًا مع الحزمة:

```console
$ zyracrypt encrypt secret.pdf -p "كلمة المرور"     # -> secret.pdf.zc
Encrypted -> secret.pdf.zc

$ zyracrypt decrypt secret.pdf.zc -p "كلمة المرور"  # -> secret.pdf
Decrypted -> secret.pdf

$ zyracrypt encrypt-text "مرحبا" -p pw              # ناتج base64
$ zyracrypt decrypt-text "<الناتج>" -p pw           # النص الأصلي

$ zyracrypt keygen                                  # مفتاح 256-بت سداسي
$ zyracrypt generate-password --length 32           # كلمة مرور قوية
$ zyracrypt hash file.bin --algo sha256              # بصمة الملف
$ zyracrypt benchmark                               # إنتاجية AES مقابل ChaCha
$ zyracrypt info                                     # الإصدار والميزات
$ zyracrypt doctor                                   # فحص صحة البيئة
```

إذا حذفت `-p` سيطلب منك الأمر كلمة المرور بإدخال مخفي. وفي السكربتات وCI
(حيث لا توجد طرفية) مرّرها على stdin بدلها — فلا تظهر في سجل الأوامر ولا في
قائمة العمليات:

```console
$ printf 'كلمة المرور\n' | zyracrypt encrypt secret.pdf --password-stdin
Encrypted -> secret.pdf.zc
```

الدليل الكامل: **[docs/16-cli-guide.md](docs/16-cli-guide.md)**

## 📊 جدول الميزات الكامل

| المجال | ما تحصل عليه | المكان |
|---|---|---|
| **التشفير الأساسي** | AES-256-GCM، AES-192/128، ChaCha20-Poly1305، RSA-2048/4096، ECDSA (P-256/384/521)، ECDH | core_cryptography |
| **التشفير التدفقي** | مقاطع AES-256-GCM / ChaCha20-Poly1305 لملفات بلا حدود (صيغة `ZCS v1`، ذاكرة ثابتة، nonce مشتق لكل مقطع، مقاوم للعبث وإعادة الترتيب والاقتطاع) | core_cryptography |
| **مرونة الخوارزميات** | سجل إصداري للخوارزميات، مظاريف ذاتية الوصف، تغليف مفتاح البيانات (تشفير المظروف)، تحذيرات الإهمال، ترحيل آلي | core_cryptography |
| **ما بعد الكم (PQC)** | Kyber KEM، توقيعات Dilithium، تشفير هجين كلاسيكي+كم، توقيع هجين بتحقق غير مرتبط بمستوى الأمان وحفظ أزواج مفاتيح التوقيع في حزمة مشفّرة بعبارة مرور | post_quantum_cryptography |
| **إدارة المفاتيح** | توليد، اشتقاق (Argon2id/scrypt/PBKDF2)، مخزن مفاتيح مشفَّر، تدوير، تشفير مظروف، KMS | key_management |
| **العتبي و MPC** | تقسيم أسرار Shamir، توقيعات عتبية ECDSA، حساب متعدد الأطراف | advanced_features |
| **حماية البيانات** | تصفير الذاكرة، ضغط، تمويه، مدير أنواع البيانات | data_protection |
| **الأمان المتخصص** | تشفير ملفات، جلسات آمنة، حذف آمن، إخفاء في الصور | specialized_security |
| **أبحاث متقدمة** | تشفير متماثل الشكل، IBE، تشفير طرف-للطرف جماعي، white-box، حماية قنوات جانبية، سجل تدقيق | advanced_features |
| **واجهة الجميع** | `SimpleCrypt` (كلمة مرور → نص/بايتات/ملفات/تدفقات مشفَّرة) | zyracrypt.simple |
| **توافق Fernet** | `FernetEnvelope` — رموز Fernet حقيقية (إنتاج واستهلاك)، مفاتيح مشتقة من كلمة مرور بـ scrypt، تحقق TTL | zyracrypt.fernet_compat |
| **سطر الأوامر** | أمر `zyracrypt`: تشفير/فك/توليد مفاتيح/بصمات/توقيع هجين وتحقق (مع `--json` لمخرجات قابلة للبرمجة)/إنتاجية/تشخيص/معلومات | zyracrypt.cli |

## 📚 التوثيق الكامل

مجلد `docs/` هو الدليل الشامل — 18 دليلًا + خارطة طريق، مكتوبة لتكون
مقروءة للبشر **وقابلة للتحليل لنماذج الذكاء الاصطناعي**. ابدأ من الفهرس:
**[docs/00-index.md](docs/00-index.md)**

| # | الدليل | المغطّى |
|---|---|---|
| 01 | [البداية](docs/01-getting-started.md) | التثبيت وأول تشفير |
| 02 | [التشفير الأساسي](docs/02-basic-encryption.md) | SimpleCrypt وأساسيات الإطار |
| 03 | [إدارة المفاتيح](docs/03-key-management.md) | توليد، اشتقاق، تخزين، تدوير |
| 04 | [الميزات المتقدمة](docs/04-advanced-features.md) | Threshold، MPC، Enclaves |
| 05 | [ما بعد الكم](docs/05-post-quantum.md) | لماذا PQC وKyber/Dilithium |
| 06 | [الأمثلة](docs/06-examples.md) | وصفات جاهزة للنسخ |
| 07 | [مرجع API](docs/07-api-reference.md) | كل الأصناف والدوال |
| 08 | [أفضل ممارسات الأمان](docs/08-security-best-practices.md) | كلمات المرور ونظافة المفاتيح |
| 09 | [حماية البيانات](docs/09-data-protection.md) | الذاكرة والضغط والتمويه |
| 10 | [الأمان المتخصص](docs/10-specialized-security.md) | الجلسات والحذف والإخفاء |
| 11 | [تشفير البلوكشين](docs/11-blockchain-crypto.md) | البصمات والتوقيعات |
| 12 | [حل المشكلات](docs/12-troubleshooting.md) | كل خطأ شائع وحلّه |
| 13 | [الأسئلة الشائعة](docs/13-faq.md) | FAQ |
| 14 | [النشر والتشغيل](docs/14-deployment-guide.md) | الخوادم والحاويات |
| 15 | [الأداء](docs/15-performance-optimization.md) | القياس والتحسين |
| 16 | [دليل CLI](docs/16-cli-guide.md) | أمر zyracrypt بالكامل |
| 17 | [دليل SimpleCrypt](docs/17-simplecrypt-guide.md) | الواجهة السهلة بعمق |
| 18 | [تحليل الكود](docs/18-comprehensive-code-analysis.md) | نظرة معمارية معمّقة |

إضافات: [CHANGELOG.md](CHANGELOG.md) · [docs/ROADMAP.md](docs/ROADMAP.md) ·
[AGENTS.md](AGENTS.md) (للوكلاء البرمجيين)

## 💡 الأمثلة الجاهزة للتشغيل

سكربتات قابلة للتشغيل مع تعليقات وافية في [examples/](examples/):

```bash
python examples/quickstart.py          # SimpleCrypt في 20 سطرًا
python examples/file_encryption.py     # تشفير وفك أي ملف
python examples/key_management_demo.py # المفاتيح والاشتقاق والتخزين
python examples/hybrid_signing_persistence.py # حفظ واستعادة مفاتيح التوقيع الهجينة
bash   examples/cli_demo.sh            # جولة كاملة على واجهة الأوامر
```

## 🛡️ الأمان

- تستخدم ZyraCrypt خوارزميات **مُراجَعة صناعيًا** من مكتبتَي `cryptography`
  و `pynacl` — ولا تكتب خوارزمياتها من الصفر أبدًا.
- كل التشفير **موثَّق** (GCM/Poly1305): أي تلاعب يُكتشف ولا يُفك سليمًا أبدًا.
- اقرأ [SECURITY.md](SECURITY.md) قبل التعامل مع أسرار حقيقية، وأبلغ عن
  الثغرات عبر القناة الخاصة الموصوفة فيه فقط.
- لا تضع كلمات المرور في الكود أبدًا؛ استخدم متغيرات البيئة أو مدير أسرار
  (راجع [docs/08-security-best-practices.md](docs/08-security-best-practices.md)).

## ❓ الأسئلة الشائعة

<details>
<summary><b>هل ZyraCrypt آمنة للإنتاج والأسرار الحقيقية؟</b></summary>

الخوارزميات الأساسية تأتي من مكتبة `cryptography` المعيارية. عمل ZyraCrypt
هو تركيبها بشكل صحيح (ملح ورقم عشوائي لكل رسالة، أنماط موثّقة، مشتقات
ذاكرة-صعبة). للبيانات فائقة الحساسية اتبع دليل أفضل الممارسات وحافظ على
تحديث المكتبة. الأسئلة الكاملة: [docs/13-faq.md](docs/13-faq.md).

</details>

<details>
<summary><b>ما إصدارات بايثون المدعومة؟</b></summary>

بايثون 3.10 و 3.11 و 3.12 و 3.13 — كلها مُختبرة في CI مع كل تحديث.

</details>

<details>
<summary><b>ما هو ملف .zc الناتج عن encrypt_file؟</b></summary>

حاوية موصوفة ذاتيًا: البادئة `ZC1` + رقم الإصدار + ملح 16 بايت + رقم عشوائي
12 بايت + نص AES-256-GCM المشفَّر (مع وسم التحقق). موثّقة بالكامل في
[docs/17-simplecrypt-guide.md](docs/17-simplecrypt-guide.md).

</details>

<details>
<summary><b>هل أحتاج مكتبة liboqs؟</b></summary>

فقط لميزات ما بعد الكم الهجينة: `pip install "zyracrypt[pqc]"`. على لينكس
تسحب هذه الإضافة أيضًا quantcrypt الذي تجمع عجلاته مبدّلات الكمّ البدائية
(بدون مكتبة أصلية)؛ وفي بقية الأنظمة تثبّت liboqs-python التي تتطلب
مكتبة liboqs أصلية. كل ما عدا ذلك يعمل بدونها، والاختبارات تتخطى تلقائيًا.

</details>

## 🤝 المساهمة والدعم

- 🐛 الأخطاء والميزات: [GitHub Issues](https://github.com/Alqudimi/ZyraCrypt/issues)
- 🔒 الثغرات الأمنية: راجع [SECURITY.md](SECURITY.md) (إفشاء خاص)
- 📖 الحلول: [docs/12-troubleshooting.md](docs/12-troubleshooting.md) و [docs/13-faq.md](docs/13-faq.md)
- 🧑‍💻 للمساهمة: [CONTRIBUTING.md](CONTRIBUTING.md)

## 👤 المطور والرخصة

**Abdulaziz Mohammed Alqudimi** — [GitHub: @Alqudimi](https://github.com/Alqudimi) — abodx1234freey@gmail.com

- PyPI: <https://pypi.org/project/zyracrypt/>
- الكود المصدري: <https://github.com/Alqudimi/ZyraCrypt>

منشورة برخصة **MIT** — راجع [LICENSE](LICENSE).
حقوق النشر © 2025-2026 Abdulaziz Mohammed Alqudimi.

</div>
