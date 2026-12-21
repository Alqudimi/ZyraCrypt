# الأسئلة الشائعة (FAQ)

## أسئلة عامة

### ما هو ZyraCrypt؟

ZyraCrypt هي مكتبة تشفير شاملة على مستوى المؤسسات مكتوبة بلغة Python. توفر المكتبة:
- تشفير متماثل وغير متماثل
- إدارة متقدمة للمفاتيح
- تشفير ما بعد الكم (Post-Quantum)
- توقيعات عتبية ومتعددة
- حوسبة آمنة متعددة الأطراف (MPC)
- ميزات أمان متخصصة

### هل ZyraCrypt مجانية؟

نعم، ZyraCrypt مفتوحة المصدر ومتاحة تحت رخصة MIT.

### ما هي متطلبات النظام؟

- Python 3.10 أو أحدث
- نظام التشغيل: Linux, macOS, أو Windows
- 512 ميجابايت ذاكرة RAM (الحد الأدنى)
- 100 ميجابايت مساحة تخزين

### هل يمكن استخدام ZyraCrypt في الإنتاج؟

نعم، ZyraCrypt مصممة للاستخدام في الإنتاج وتستخدم مكتبات تشفير معروفة وموثوقة:
- `cryptography` - المكتبة الأساسية
- `PyNaCl` - تشفير حديث
- `liboqs-python` - تشفير كمي

## أسئلة التثبيت

### كيف أثبت ZyraCrypt؟

```bash
# من المصدر
git clone https://github.com/yourusername/zyracrypt.git
cd zyracrypt
pip install -e .
```

### لماذا يفشل التثبيت؟

الأسباب الشائعة:
1. إصدار Python قديم (< 3.10)
2. تعارضات في التبعيات
3. مشاكل في liboqs-python

**الحل**:
```bash
# تحديث Python
python --version  # يجب أن يكون >= 3.10

# بيئة نظيفة
python -m venv new_env
source new_env/bin/activate
pip install --upgrade pip
pip install -e .
```

### هل أحتاج لتثبيت liboqs يدوياً؟

لا، `liboqs-python` يُثبّت تلقائياً مع ZyraCrypt. إذا فشل:

```bash
# Linux
sudo apt-get install cmake ninja-build

# macOS
brew install cmake ninja

# ثم
pip install liboqs-python
```

## أسئلة التشفير

### ما هي أفضل خوارزمية للتشفير؟

يعتمد على حالة الاستخدام:

| الحالة | الخوارزمية الموصى بها |
|--------|----------------------|
| بيانات عامة | AES-256-GCM |
| أجهزة محمولة | ChaCha20-Poly1305 |
| ملفات كبيرة | AES-256-GCM |
| تشفير مفاتيح | RSA-2048 أو ECDH |
| توقيعات | ECDSA P-256 |
| مستقبل آمن | Hybrid PQC |

### متى أستخدم التشفير الهجين؟

استخدم التشفير الهجين (Hybrid PQC) عندما:
- البيانات ستبقى مشفرة لأكثر من 10 سنوات
- تريد الحماية من الحواسيب الكمية المستقبلية
- تعمل مع بيانات حساسة جداً
- تريد أمان مضاعف (كلاسيكي + كمي)

```python
from zyracrypt.advanced_features.hybrid_pqc_enhanced import HybridPQCEngine

# للبيانات طويلة الأمد (> 10 سنوات)
engine = HybridPQCEngine(security_level=192)
```

### كيف أختار طول المفتاح؟

| مستوى الأمان | طول المفتاح | الاستخدام |
|--------------|-------------|-----------|
| قياسي | 128 بت | بيانات عامة |
| عالي | 192 بت | بيانات حساسة |
| فائق | 256 بت | بيانات سرية جداً |

```python
import os

# 128 بت = 16 بايت
key_128 = os.urandom(16)

# 256 بت = 32 بايت (موصى به)
key_256 = os.urandom(32)
```

### هل يمكن فك تشفير AES-256؟

نظرياً: نعم، بالقوة الغاشمة (brute force)
عملياً: لا، سيستغرق ملايين السنوات باستخدام الحواسيب الحالية

AES-256 آمن ضد:
- ✅ الهجمات التقليدية
- ✅ هجمات القوة الغاشمة
- ✅ معظم الهجمات الجانبية

ضعيف ضد (نظرياً):
- ⚠️ الحواسيب الكمية المستقبلية (استخدم Hybrid PQC)

## أسئلة إدارة المفاتيح

### أين أخزن المفاتيح؟

**أفضل الخيارات**:
1. **مدير المفاتيح**: KeyManager مع تشفير بالمغلف
2. **HSM**: لأعلى أمان (hardware)
3. **Vault**: مثل HashiCorp Vault
4. **متغيرات بيئة**: للمفاتيح غير الحساسة

**تجنب**:
- ❌ حفظ في ملفات نصية
- ❌ حفظ في الكود المصدري
- ❌ حفظ في قواعد بيانات بدون تشفير

```python
from zyracrypt.key_management.envelope_encryption_kms import EnvelopeEncryptionManager

manager = EnvelopeEncryptionManager()

# توليد وحفظ مفتاح آمن
key_id, wrapped_key = manager.generate_data_encryption_key(
    purpose="user_data",
    algorithm="AES-256-GCM"
)
```

### كم مرة أدور المفاتيح؟

**التوصيات**:
- مفاتيح البيانات: كل 90 يوم
- مفاتيح الجلسات: كل 24 ساعة
- مفاتيح API: كل 6 أشهر
- المفاتيح الرئيسية: سنوياً

```python
from datetime import datetime, timedelta

def should_rotate_key(key_created_date):
    age = datetime.now() - key_created_date
    return age > timedelta(days=90)

# الاستخدام (مثال قابل للتشغيل)
key_creation_date = datetime.now() - timedelta(days=100)
if should_rotate_key(key_creation_date):
    print("حرّك المفتاح — تجاوز 90 يومًا")  # ثم راجع قسم تدوير المفاتيح في دليل 03
```

### كيف أتعامل مع كلمات المرور؟

**لا تفعل**:
- ❌ تشفير كلمات المرور
- ❌ حفظها كنص عادي

**افعل**:
- ✅ استخدم تجزئة (hashing)
- ✅ استخدم Argon2 أو Scrypt
- ✅ أضف salt فريد

```python
from zyracrypt.key_management.enhanced_kdf_password import SecurePasswordStore

password_store = SecurePasswordStore()

# تخزين (تجزئة) — المخزن يرفض كلمات المرور الضعيفة
# (تشترط حروفًا كبيرة وأرقامًا وإنتروبيا ≥ 50 بت)
password_hash = password_store.hash_password("User-Secret-2024!")

# التحقق
is_valid = password_store.verify_password("User-Secret-2024!", password_hash)
```

## أسئلة الأمان

### هل ZyraCrypt آمنة ضد الهجمات الجانبية؟

نعم، ZyraCrypt توفر حماية ضد الهجمات الجانبية:

```python
from zyracrypt.advanced_features.side_channel_protection import (
    SideChannelGuard, ConstantTimeOperations,
)

guard = SideChannelGuard()
secret1 = "قيمة-سرية".encode("utf-8")
secret2 = "قيمة-سرية".encode("utf-8")

# مقارنة وقت ثابت (دالة كائن)
is_equal = guard.secure_compare(secret1, secret2)

# مسح آمن من الذاكرة
sensitive_data = bytearray("كلمة-مرور".encode("utf-8"))
ConstantTimeOperations.secure_zero(sensitive_data)

# توليد عشوائي آمن (الحجم بالبايت إلزامي)
random_data = guard.secure_random(32)
```

### كيف أحمي من هجمات التوقيت (Timing Attacks)؟

استخدم مقارنات الوقت الثابت للأسرار:

```python
from zyracrypt.advanced_features.side_channel_protection import SideChannelGuard

guard = SideChannelGuard()
user_token = "user-session-token"
stored_token = "user-session-token"

def grant_access():
    print("access granted")

# ❌ خطر - عرضة لهجمات التوقيت
# if user_token == stored_token:
#     grant_access()

# ✅ آمن - وقت ثابت
if guard.secure_compare(
    user_token.encode(),
    stored_token.encode(),
):
    grant_access()
```

### ما هي أفضل ممارسات الأمان؟

1. **المفاتيح**:
   - استخدم مفاتيح عشوائية آمنة
   - دور المفاتيح بانتظام
   - لا تعيد استخدام IV/Nonce

2. **كلمات المرور**:
   - قوة 16+ حرف
   - استخدم Argon2 للاشتقاق
   - تجزئة وليس تشفير

3. **التشفير**:
   - استخدم AEAD (AES-GCM)
   - لا تعدل البيانات المشفرة
   - تحقق من التوقيعات دائماً

4. **الذاكرة**:
   - امسح البيانات الحساسة
   - استخدم `secure_zero_memory`
   - لا تترك أسرار في الذاكرة

## أسئلة التوقيعات العتبية

### ما هي التوقيعات العتبية؟

نظام يتطلب عدد معين (عتبة) من التوقيعات لتفعيل معاملة.

مثال: 3 من 5 = يحتاج 3 توقيعات من أصل 5 أعضاء

**الفوائد**:
- أمان أعلى (لا عضو واحد يتحكم)
- مرونة (فقدان مفتاح واحد لا يعطل النظام)
- مناسب للمؤسسات

```python
from zyracrypt.advanced_features.threshold_multisig_enhanced import ThresholdECDSA

threshold_ecdsa = ThresholdECDSA()

# نظام 3 من 5
keypair = threshold_ecdsa.generate_threshold_keypair(
    threshold=3,
    total_participants=5,
    participants=["عضو_1", "عضو_2", "عضو_3", "عضو_4", "عضو_5"]
)
```

### كيف أختار العتبة المناسبة؟

| نوع المعاملة | العتبة الموصى بها |
|--------------|-------------------|
| عادية | 2 من 3 |
| مهمة | 3 من 5 |
| حرجة | 4 من 7 |
| سرية جداً | 5 من 9 |

**قاعدة عامة**: العتبة = (المشاركون / 2) + 1

## أسئلة الأداء

### هل ZyraCrypt سريعة؟

نعم، لكن الأداء يعتمد على:
- الخوارزمية المستخدمة
- حجم البيانات
- إعدادات KDF

**سرعة الخوارزميات** (من الأسرع للأبطأ):
1. ChaCha20-Poly1305 ⚡
2. AES-256-GCM ⚡
3. RSA-2048 🐢
4. Argon2 (Paranoid) 🐌

### كيف أحسّن الأداء؟

```python
from zyracrypt import EncryptionFramework
from zyracrypt.key_management.enhanced_kdf_password import EnhancedKDF, KDFAlgorithm, SecurityProfile
import os

framework = EncryptionFramework()
kdf = EnhancedKDF()
data = "payload".encode("utf-8")
key = os.urandom(32)

# 1. اختر الخوارزمية المناسبة
# للأجهزة المحمولة
framework.encrypt(data, key, "ChaCha20")

# 2. ضبط إعدادات KDF
kdf.derive_key(
    password="password",
    algorithm=KDFAlgorithm.ARGON2ID,
    security_profile=SecurityProfile.INTERACTIVE,  # أسرع
)

# 3. معالجة الملفات الكبيرة بأجزاء
def encrypt_chunked(file_path, chunk_size=1024*1024):
    with open(file_path, 'rb') as f:
        while chunk := f.read(chunk_size):
            algo, iv, ct, tag = framework.encrypt(chunk, key, "AES-GCM")
            # معالجة الجزء...

encrypt_chunked("large.bin")
```

### ما حجم الملف الأقصى للتشفير؟

لا يوجد حد نظري، لكن:
- **الذاكرة**: تجنب تحميل ملفات > 100 ميجابايت في الذاكرة
- **الحل**: استخدم معالجة بالأجزاء (chunked)

```python
# ✅ للملفات الكبيرة
def encrypt_large_file(input_path, output_path, key):
    chunk_size = 1024 * 1024  # 1 ميجابايت
    with open(input_path, 'rb') as f_in:
        with open(output_path, 'wb') as f_out:
            while chunk := f_in.read(chunk_size):
                # تشفير وحفظ كل جزء
                pass
```

## أسئلة الإخفاء التشفيري

### ما هو Steganography؟

إخفاء بيانات سرية داخل ملفات عادية (صور، صوت، فيديو).

**الفرق عن التشفير**:
- التشفير: يخفي *معنى* البيانات
- Steganography: يخفي *وجود* البيانات

```python
from zyracrypt.specialized_security.steganography_unit import SteganographyUnit

stego = SteganographyUnit()

# إخفاء رسالة في صورة
stego.embed_data('photo.jpg', "رسالة سرية".encode("utf-8"), 'stego_photo.png')
```

> **متطلب (منذ 2.10.0)**: pillow تبعية اختيارية لميزة الإخفاء فقط. ثبّتها
> عبر الـ extra المخصص: `pip install zyracrypt[stego]`. الاستيراد وإنشاء
> `SteganographyUnit` يعملان بدونها، و`embed_data` / `extract_data` ترفعان
> `ImportError` برسالة تحمل أمر التثبيت إذا غابت.

### ما حجم البيانات التي يمكن إخفاؤها؟

السعة = (عرض × ارتفاع × 3) / 8 بايت

**مثال**:
- صورة 1920×1080 = حوالي 777 كيلوبايت
- صورة 4K (3840×2160) = حوالي 3.1 ميجابايت

**نصيحة**: ضغط البيانات قبل الإخفاء:

```python
from zyracrypt.data_protection.compression_unit import CompressionUnit

compressor = CompressionUnit()
compressed = compressor.compress_data("payload ".encode("utf-8") * 100)
stego.embed_data('photo.jpg', compressed, 'stego.png')
```

## أسئلة التطوير

### كيف أساهم في ZyraCrypt؟

1. Fork المستودع
2. أنشئ فرع للميزة (`git checkout -b feature/amazing`)
3. Commit التغييرات
4. Push وافتح Pull Request

### هل يمكن استخدام ZyraCrypt تجارياً؟

نعم، رخصة MIT تسمح بالاستخدام التجاري.

### كيف أبلغ عن مشكلة أمنية؟

لا تنشر المشاكل الأمنية علناً. اتصل بـ:
- security@zyracrypt.example (إيميل وهمي للمثال)

## أسئلة متنوعة

### هل ZyraCrypt متوافقة مع FIPS؟

الخوارزميات المستخدمة متوافقة مع FIPS 140-2، لكن التطبيق نفسه لم يُعتمد رسمياً.

### هل تدعم ZyraCrypt Python 2؟

لا، Python 2 لم يعد مدعوماً. استخدم Python 3.10+

### هل يمكن استخدام ZyraCrypt مع JavaScript؟

مباشرة: لا
البديل: استخدم ZyraCrypt في backend (Python) و API للواجهة (JavaScript)

### كيف أختبر التشفير؟

```python
# اختبار بسيط
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
import os

def test_encryption():
    framework = EncryptionFramework()
    key = os.urandom(32)
    data = b"test data"
    
    # تشفير
    algo, iv, ct, tag = framework.encrypt(data, key, "AES-GCM")
    
    # فك تشفير
    decrypted = framework.decrypt(algo, key, iv, ct, tag)
    
    # تحقق
    assert data == decrypted
    print("✓ الاختبار نجح")

test_encryption()
```

---

**لديك سؤال آخر؟** راجع:
- [الوثائق الكاملة](01-getting-started.md)
- [استكشاف الأخطاء](12-troubleshooting.md)
- [أفضل الممارسات](08-security-best-practices.md)

---

**تم بواسطة Alqudimi Systems**
