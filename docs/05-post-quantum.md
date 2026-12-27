# دليل التشفير ما بعد الكم (Post-Quantum Cryptography)

## مقدمة

مع تطور الحوسبة الكمية، أصبحت خوارزميات التشفير التقليدية عرضة للاختراق. يوفر ZyraCrypt دعماً للتشفير المستقبلي الآمن من الحواسيب الكمية.

## ما هو التشفير الكمي؟

التشفير ما بعد الكم (PQC) هو مجموعة من الخوارزميات التشفيرية المصممة لتكون مقاومة لهجمات الحواسيب الكمية المستقبلية.

### لماذا نحتاجه؟

- **حواسيب كمية قادمة**: ستتمكن من كسر RSA و ECDSA
- **البيانات طويلة الأمد**: البيانات المشفرة اليوم قد تُخترق غداً
- **"حصد الآن، فك لاحقاً"**: المهاجمون يخزنون البيانات المشفرة لفكها مستقبلاً

## خوارزميات PQC المدعومة

### 1. Kyber (تبادل المفاتيح)

Kyber هو خوارزمية آمنة لتبادل المفاتيح (KEM - Key Encapsulation Mechanism).

> **تنبيه مهم (محدّث في 2.3.1):** التطبيق الحقيقي لـ ML-KEM/Kyber في
> `zyracrypt.advanced_features.pqc_cryptography` ويحتاج مكتبة liboqs
> (`pip install zyracrypt[pqc]`). الوحدة تستورد بنجاح دون liboqs، لكن
> إنشاء الكائنات يرفع `ImportError` برسالة واضحة. أما
> `post_quantum_cryptography.PostQuantumCryptographyUnit` فهي **وحدة
> تجريبية تُعيد بيانات وهمية** (مثل `b"dummy_public_key"`) ولا تصلح للإنتاج.

```python
from zyracrypt.advanced_features.pqc_cryptography import PQCKeyEncapsulation

try:
    kem = PQCKeyEncapsulation()  # يتطلب liboqs
except ImportError as err:
    # "liboqs is required for PQC operations; install it via
    #  'pip install zyracrypt[pqc]'"
    print(err)
    kem = None

if kem is not None:
    # توليد زوج مفاتيح (ML-KEM / Kyber عبر liboqs)
    public_key, private_key = kem.generate_keypair()

    # تغليف مفتاح مشترك (من قبل المرسل)
    encapsulated_key, shared_secret_sender = kem.encapsulate(public_key)

    # فك التغليف (من قبل المستقبل)
    shared_secret_receiver = kem.decapsulate(private_key, encapsulated_key)

    print(f"الأسرار متطابقة: {shared_secret_sender == shared_secret_receiver}")
```

### 2. Dilithium (التوقيعات الرقمية)

Dilithium هو خوارزمية آمنة للتوقيعات الرقمية. التطبيق الحقيقي هو
`PQCDigitalSignature` (ML-DSA عبر liboqs):

```python
from zyracrypt.advanced_features.pqc_cryptography import PQCDigitalSignature

try:
    ds = PQCDigitalSignature()  # يتطلب liboqs
except ImportError as err:
    print(err)  # رسالة واضحة: ثبّت 'pip install zyracrypt[pqc]'
    ds = None

if ds is not None:
    # توليد زوج مفاتيح التوقيع
    signing_key, verifying_key = ds.generate_keypair()

    # توقيع رسالة
    message = "وثيقة مهمة تحتاج توقيع كمي آمن".encode("utf-8")
    signature = ds.sign(signing_key, message)

    # التحقق من التوقيع
    is_valid = ds.verify(verifying_key, message, signature)
    print(f"التوقيع صحيح: {is_valid}")

    # توقيع معدّل يُرفض
    fake = signature[:-10] + b"1234567890"
    print(f"توقيع معدّل صحيح: {ds.verify(verifying_key, message, fake)}")
```

## التشفير الهجين (Hybrid Cryptography)

يجمع التشفير الهجين بين الخوارزميات التقليدية والكمية لأقصى أمان.

### لماذا الهجين؟

- **أمان مزدوج**: حماية من الحواسيب التقليدية والكمية
- **الانتقال التدريجي**: استخدام PQC مع بقاء الأنظمة التقليدية
- **ثقة متعددة**: عدم الاعتماد على خوارزمية واحدة فقط

### تبادل المفاتيح الهجين

```python
from zyracrypt.advanced_features.hybrid_pqc_enhanced import HybridPQCEngine

# إنشاء محرك التشفير الهجين (المستوى بالبايتات: 128 أو 192 أو 256)
engine = HybridPQCEngine(security_level=128)

# توليد أزواج مفاتيح هجينة
public_keys, private_keys = engine.generate_hybrid_keypair()

print("المفاتيح الهجينة:")
print(f"  مفتاح كلاسيكي (ECDH): موجود")
print(f"  مفتاح كمي (Kyber): موجود")

# تبادل مفتاح هجين
key_material = engine.hybrid_key_exchange(public_keys)

print(f"\nالسر الكلاسيكي: {len(key_material.classical_shared_secret)} بايت")
print(f"السر الكمي: {len(key_material.pq_shared_secret)} بايت")
print(f"السر المدمج: {len(key_material.combined_shared_secret)} بايت")
print(f"السر المدمج (hex): {key_material.combined_shared_secret.hex()}")
```

### التوقيع الهجين

```python
from zyracrypt.advanced_features.hybrid_pqc_enhanced import HybridPQCEngine

engine = HybridPQCEngine(security_level=192)

# توليد أزواج مفاتيح هجينة للتوقيع
sig_public, sig_private = engine.generate_hybrid_signature_keypair()

print("مفاتيح التوقيع الهجينة:")
print(f"  مفتاح كلاسيكي (ECDSA): موجود")
print(f"  مفتاح كمي (Dilithium): موجود")

# التوقيع
message = "عقد مهم يحتاج أمان مستقبلي".encode("utf-8")
signatures = engine.hybrid_sign(sig_private, message)

print(f"\nالتوقيع الكلاسيكي: {len(signatures['classical'])} بايت")
print(f"التوقيع الكمي: {len(signatures['pq'])} بايت")

# التحقق
is_valid = engine.hybrid_verify(sig_public, message, signatures)
print(f"التوقيع الهجين صحيح: {is_valid} ✓")
```

### التحقق عبر مستويات الأمان

`hybrid_verify` يقرأ المنحنى الكلاسيكي من التصريح الذي يحمله التوقيع نفسه
(`algorithm_info['classical']`، مثل `ECDSA-P384`) وليس من إعدادات المحرك
المتحقق، لذا يتحقق التوقيع المولّد عند أي مستوى أمان تحت أي محرك آخر —
المخطط الكمي (ML-DSA) واحد بين المستويات، ويكفي أن يفهم المتحقق منحنى
الموقّع:

```python
from zyracrypt.advanced_features.hybrid_pqc_enhanced import HybridPQCEngine

# التوقيع عند مستوى 128
signer = HybridPQCEngine(security_level=128)
sig_public, sig_private = signer.generate_hybrid_signature_keypair()
message = "فاتورة رقم 9001".encode("utf-8")
signatures = signer.hybrid_sign(sig_private, message)

# التحقق بواسطة محرك مضبوط على مستوى مختلف تمامًا (256)
verifier = HybridPQCEngine(security_level=256)
is_valid = verifier.hybrid_verify(sig_public, message, signatures)
print(f"التحقق عبر المستويات: {is_valid} ✓")
```

> **السلوك الاحتياطي:** المفاتيح بلا `algorithm_info` تُتحقق وفق منحنى
> المحرك المتحقق (السلوك السابق)، واسم منحنى غير معروف يُتجاهل بالطريقة
> نفسها، وإعلان منحنى لا يطابق حجم المفتاح يفشل بإغلاق كامل (`False` —
> لا استثناء أبدًا).

### حفظ مفاتيح التوقيع الهجينة

التوقيع الهجين يحتاج كائن EC الحيّ (`classical_obj`) الذي يعيش فقط في
العملية التي ولّدت المفاتيح. الدالتان التاليتان تحفظان النصفين معًا في حزمة
واحدة مُشفَّرة بعبارة مرور **إلزامية** (scrypt ن=2^14/r=8/p=1 يشتق مفتاح
AES-256-GCM بملح جديد 16 بايت وnonce جديد 12 بايت لكل حفظ)، ويُضمن
الملف بأذونات 0600 حتى عند إعادة الكتابة فوق ملف قائم بأذونات أوسع، لأنه
يحتوي مادة مفاتيح سرية — ولا يوجد وضع نص صريح:

```python
import os
import tempfile

from zyracrypt.advanced_features.hybrid_pqc_enhanced import (
    HybridPQCEngine,
    load_hybrid_signature_keypair,
    save_hybrid_signature_keypair,
)

engine = HybridPQCEngine(security_level=128)
sig_public, sig_private = engine.generate_hybrid_signature_keypair()

with tempfile.TemporaryDirectory() as workdir:
    bundle = os.path.join(workdir, "signer-keypair.zck")

    # الحفظ — يحفظ النصفين معًا ليبقى التوقيع والتحقق متسقين بعد الاستعادة
    save_hybrid_signature_keypair(
        bundle, sig_public, sig_private, "correct-horse-battery-staple"
    )
    print(f"أذونات الحزمة: {oct(os.stat(bundle).st_mode & 0o777)}")

    # الاستعادت لاحقًا — في عملية أو جهاز آخر — ثم التوقيع من جديد
    loaded_public, loaded_private = load_hybrid_signature_keypair(
        bundle, "correct-horse-battery-staple"
    )
    message = "أمر شحن جديد".encode("utf-8")
    signatures = engine.hybrid_sign(loaded_private, message)
    is_valid = engine.hybrid_verify(loaded_public, message, signatures)
    print(f"التوقيع بعد الاستعادة صحيح: {is_valid} ✓")
```

عبارة مرور خاطئة أو حزمة معدّلة ترفع `WrongPasswordError`، وملف تالف أو
إصدار حزمة غير معروف يرفع `CorruptedDataError`، وعبارة مرور فارغة ترفع
`ValueError` عند الحفظ والتحميل معًا. المنحنيات المدعومة للحفظ هي
P-256/P-384/P-521 فقط (منحنيات المستويات الثلاثة).

مثال كامل قابل للتشغيل يغطي الحفظ والاستعادة وإعادة التوقيع
والتحقق عبر المستويات ودلالات الأخطاء:
`examples/hybrid_signing_persistence.py`.

### معلومات الخوارزميات

```python
# الحصول على معلومات الخوارزميات المستخدمة
info = engine.get_algorithm_info()

print("\nمعلومات التشفير الهجين:")
print(f"  مستوى الأمان: {info['security_level']} بت")
print(f"  الخوارزمية الكلاسيكية: {info['classical_algorithm']}")
print(f"  الخوارزمية الكمية: {info['pq_algorithm']}")
print(f"  توافق FIPS: {info['fips_compliance']}")
print(f"  مكتبة PQC: {info['library_used']}")
```

## مستويات الأمان

ZyraCrypt يدعم عدة مستويات أمان:

| المستوى | قوة كلاسيكية | قوة كمية (كما يهيّئها المحرك فعليًا) | الاستخدام |
|---------|--------------|----------------------------------------|------------|
| 128-bit | ECDH P-256 | ML-KEM-768 | الأنظمة العامة |
| 192-bit | ECDH P-384 | ML-KEM-768 | البيانات الحساسة |
| 256-bit | ECDH P-521 | ML-KEM-1024 | سري للغاية |

> **ملاحظة أسماء:** ML-KEM هو الاسم النهائي لمعيار NIST للعائلة التي قُدّمت
> سابقًا باسم Kyber؛ وحدة `pqcrypto` (>= 1.0) تعرض المخططات بأسماء NIST
> (`ml_kem_768`، `ml_kem_1024`). القيم أعلاه هي ما يُبلغ عنه
> `engine.get_algorithm_info()['pq_algorithm']` فعليًا لكل مستوى.

### اختيار مستوى الأمان

```python
from zyracrypt.advanced_features.hybrid_pqc_enhanced import HybridPQCEngine

# مستوى أمان قياسي (128-bit)
engine_standard = HybridPQCEngine(security_level=128)

# مستوى أمان عالي (192-bit)
engine_high = HybridPQCEngine(security_level=192)

# مستوى أمان فائق (256-bit) - للبيانات طويلة الأمد جداً
engine_ultra = HybridPQCEngine(security_level=256)
```

### سلم التوافر ووضع المحاكاة (`fallback`)

يعمل المحرك الهجين مع `pqcrypto` (المثبّتة تلقائيًا مع extra `dev` على
لينكس) أو `quantcrypt`. المُنشئ **مغلقة الفشل**: بلا أي مكتبة PQC يرفع
`RuntimeError` ولا يوجد محرك أصلًا — وضع المحاكاة لا يُطلق أبدًا عند
غياب المكتبات، بل فقط حين تكون إحداها مستوردة وتفشل مطابقة مقابض
المخططات. السلم كاملًا:

| الحالة | السلوك |
|--------|--------|
| لا مكتبة PQC إطلاقًا | يرفع المُنشئ `RuntimeError: No post-quantum cryptography library available` |
| بقيت المقابض بلا إعداد بعد التهيئة | يرفع المُنشئ `RuntimeError: Failed to initialize post-quantum algorithm handles` — حارس دفاعي لا يُبلغ عنه في البيئات الواقعية (التهيئة دائمًا تضبط `pq_kem`) |
| تعذّر استيراد `pqcrypto` فقط (و`quantcrypt` متاح) | يستخدم `quantcrypt` (`library_used == "quantcrypt"`) |
| مكتبة مستوردة لكن فشل مطابقة مقابض المخططات (أسماء فئات KEM/توقيع غير معروفة — حدث فعليًا بين إصدارات quantcrypt) | **وضع المحاكاة** (`library_used == "fallback"`) — انظر أدناه |

**وضع المحاكاة (`fallback`) — افهمه قبل الاستخدام:**

> **متى يحدث فعليًا؟** ليس عند غياب المكتبات (تلك الحالة ترفع `RuntimeError`
> وتمنع بناء المحرك أصلًا — مصحّح في 2.14.0 بعد أن وصفت مراجعات سابقة لهذا
> القسم ودليل سطر الأوامر الوضع المتدهور بلا باكند خطأً)، بل فقط حين تكون
> مكتبة PQC مستوردة ويخفق تحميل مقابض المخططات نفسها.

- النصف الكلاسيكي حقيقي بالكامل: ECDH على منحنى المستوى (P-256/P-384/P-521)
  وإدارة مفاتيح حقيقية.
- النصف الكمي **محاكاة بمفاتيح عشوائية**: سرّ PQ المشترك يولَّد عشوائيًا
  عند كل طرف، لذا **لا يمكن** أن يتفق الطرفان على سرّ PQ نفسه — التبادل
  الهجين في هذا الوضع ليس قابلًا لإعادة البناء من طرف إلى طرف. اجعله
  للاختبار ولتوافق الاستدعاء فقط، وثبّت `pqcrypto` لأي استخدام حقيقي.
- التواقيع في الوضع المتدهور (لا مقبض ML-DSA): توقيع PQ عبارة عن مشتق
  تجزئة متسق من مادة المفتاح — يتحقق التوقيع بنجاح على النفس المفتاح
  (منذ 2.11.0) ويرفض العبث، لكنه **ليس تشفيرًا ما بعد الكميًا حقيقيًا**؛
  النصف الكلاسيكي (ECDSA على منحنى المستوى) يبقى حقيقيًا.

> **للتحقق من الوضع الفعلي:** `engine.get_algorithm_info()['library_used']`
> يعيد `"pqcrypto"` أو `"quantcrypt"` أو `"fallback"`.

## حالات استخدام عملية

### 1. تأمين الاتصالات طويلة الأمد

```python
from zyracrypt.advanced_features.hybrid_pqc_enhanced import HybridPQCEngine
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework

# إعداد التشفير الهجين
hybrid_engine = HybridPQCEngine(security_level=192)
framework = EncryptionFramework()

# توليد مفاتيح للطرفين
alice_public, alice_private = hybrid_engine.generate_hybrid_keypair()
bob_public, bob_private = hybrid_engine.generate_hybrid_keypair()

# أليس تشفر رسالة لبوب
message = "رسالة سرية مستقبلية الأمان".encode("utf-8")

# تبادل مفتاح هجين
key_material = hybrid_engine.hybrid_key_exchange(bob_public)
shared_secret = key_material.combined_shared_secret

# استخدام السر المشترك للتشفير المتماثل
algo, iv, ciphertext, tag = framework.encrypt(
    message, 
    shared_secret, 
    "AES-GCM"
)

print("تم تشفير الرسالة بأمان هجين كمي!")
```

### 2. توقيع المستندات الرسمية

```python
from zyracrypt.advanced_features.hybrid_pqc_enhanced import HybridPQCEngine
import json
from datetime import datetime

# إعداد التوقيع الهجين
engine = HybridPQCEngine(security_level=192)

# توليد مفاتيح التوقيع
public_key, private_key = engine.generate_hybrid_signature_keypair()

# المستند
document = {
    'type': 'عقد رسمي',
    'parties': ['الطرف الأول', 'الطرف الثاني'],
    'date': datetime.now().isoformat(),
    'terms': 'شروط العقد هنا...',
    'amount': '100,000 ريال'
}

# تحويل المستند إلى بايتات
document_bytes = json.dumps(document, ensure_ascii=False).encode('utf-8')

# توقيع المستند
signatures = engine.hybrid_sign(private_key, document_bytes)

# حفظ المستند الموقع (التوقيعات قاموس بمفتاحي classical وpq)
signed_document = {
    'document': document,
    'classical_signature': signatures['classical'].hex(),
    'pq_signature': signatures['pq'].hex(),
    'timestamp': datetime.now().isoformat(),
}

print("تم توقيع المستند بأمان هجين!")
print(f"الطابع الزمني: {signed_document['timestamp']}")

# لاحقاً: التحقق من التوقيع
is_valid = engine.hybrid_verify(public_key, document_bytes, signatures)
print(f"المستند صحيح: {is_valid} ✓")
```

### 3. تشفير النسخ الاحتياطية طويلة الأمد

```python
from zyracrypt.advanced_features.hybrid_pqc_enhanced import HybridPQCEngine
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
import os

def create_quantum_safe_backup(data, backup_name):
    """إنشاء نسخة احتياطية آمنة كمياً"""
    
    # إعداد أمان فائق (256-bit)
    engine = HybridPQCEngine(security_level=256)
    framework = EncryptionFramework()
    
    # توليد مفاتيح هجينة
    public_keys, private_keys = engine.generate_hybrid_keypair()
    
    # تبادل مفتاح
    key_material = engine.hybrid_key_exchange(public_keys)
    encryption_key = key_material.combined_shared_secret
    
    # تشفير البيانات
    algo, iv, ciphertext, tag = framework.encrypt(
        data,
        encryption_key,
        "AES-GCM"
    )
    
    # حفظ النسخة الاحتياطية (المفاتيح الخاصة قاموس بمفتاحي classical وpq)
    backup_data = {
        'name': backup_name,
        'algorithm': algo,
        'iv': iv.hex(),
        'ciphertext': ciphertext.hex(),
        'tag': tag.hex(),
        'private_keys': {
            'classical': private_keys['classical'].hex(),
            'pq': private_keys['pq'].hex(),
        }
    }
    
    return backup_data

# الاستخدام
important_data = "بيانات مهمة جداً للحفظ 100 سنة".encode("utf-8")
backup = create_quantum_safe_backup(important_data, "backup_2024")

print(f"تم إنشاء نسخة احتياطية آمنة كمياً: {backup['name']}")
```

## الأداء والاعتبارات

### مقارنة الأداء

| الخوارزمية | سرعة توليد المفاتيح | سرعة التشفير | حجم المفتاح |
|-----------|---------------------|--------------|-------------|
| RSA-2048 | بطيء | بطيء | كبير جداً |
| ECDH P-256 | سريع | سريع | صغير |
| Kyber512 | سريع | سريع جداً | متوسط |
| Dilithium2 | متوسط | سريع | كبير |
| هجين | متوسط | سريع | كبير |

### نصائح للأداء

```python
# ✅ استخدم المستوى المناسب لاحتياجاتك
# لتطبيقات الويب: 128-bit
engine_web = HybridPQCEngine(security_level=128)

# للبيانات الحساسة: 192-bit
engine_sensitive = HybridPQCEngine(security_level=192)

# للأرشيف طويل الأمد: 256-bit
engine_archive = HybridPQCEngine(security_level=256)

# ✅ أعد استخدام المفاتيح عند الإمكان
# ❌ لا تولد مفاتيح جديدة لكل رسالة
```

## أفضل الممارسات

### 1. استخدم الأمان الهجين دائماً

```python
# ✅ هجين = أمان مضاعف
hybrid_engine = HybridPQCEngine(security_level=192)

# ❌ كمي فقط = مخاطرة
# pqc_only = PostQuantumCryptographyUnit()
```

### 2. خطط للمستقبل

```python
from zyracrypt.advanced_features.hybrid_pqc_enhanced import HybridPQCEngine

# مثال قابل للتشغيل: عمر البيانات المتوقع يحدد المستوى
data_lifetime_years = 15  # أرشيف قانوني يبقى 15 سنة

# للبيانات التي ستبقى مشفرة > 10 سنوات استخدم مستوى أمان أعلى
security_level = 256 if data_lifetime_years > 10 else 192
engine = HybridPQCEngine(security_level=security_level)
print(f"مستوى الأمان المختار: {security_level} بت")
```

### 3. احتفظ بنسخ احتياطية من المفاتيح

```python
# ✅ احفظ المفاتيح بشكل آمن ومنفصل
import json

def backup_keys(public_keys, private_keys, backup_file):
    keys_data = {
        'public': {
            'classical': public_keys.classical_public.hex(),
            'pq': public_keys.pq_public.hex()
        },
        'private': {
            'classical': private_keys.classical_private.hex(),
            'pq': private_keys.pq_private.hex()
        }
    }
    
    with open(backup_file, 'w') as f:
        json.dump(keys_data, f)
```

---

**التالي**: [أمثلة عملية](06-examples.md)
