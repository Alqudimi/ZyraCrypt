# دليل الميزات المتقدمة

## مقدمة

يوفر ZyraCrypt مجموعة من الميزات المتقدمة التي تلبي احتياجات الأمان على مستوى المؤسسات، بما في ذلك التوقيعات العتبية، الحوسبة متعددة الأطراف، والأمان المعزز ضد الهجمات الجانبية.

## 1. التوقيعات العتبية (Threshold Signatures)

التوقيعات العتبية تتطلب عدد معين من المشاركين للتوقيع على رسالة.

### مشاركة السر بطريقة شامير (Shamir's Secret Sharing)

```python
from zyracrypt.advanced_features.threshold_multisig_enhanced import ShamirSecretSharing

# إنشاء كائن مشاركة السر
sss = ShamirSecretSharing()

# السر الأصلي (مثلاً مفتاح تشفير — الحد الأقصى لحقل المشاركة 32 بايت)
import os
secret = os.urandom(32)

# تقسيم السر إلى 5 أجزاء، يحتاج 3 منها لإعادة البناء
threshold = 3
total_shares = 5

shares = sss.split_secret(secret, threshold, total_shares)

print(f"تم إنشاء {len(shares)} جزء من السر")
for i, share in enumerate(shares, 1):
    print(f"الجزء {i}: {share.value[:20].hex()}...")

# إعادة بناء السر باستخدام 3 أجزاء فقط
reconstructed_secret = sss.reconstruct_secret(shares[:3])

print(f"\nالسر الأصلي: {secret.hex()}")
print(f"السر المعاد بناؤه: {reconstructed_secret.hex()}")
print(f"متطابقان: {secret == reconstructed_secret}")
```

### التوقيع العتبي بـ ECDSA

```python
from zyracrypt.advanced_features.threshold_multisig_enhanced import ThresholdECDSA

# إنشاء نظام التوقيع العتبي
threshold_ecdsa = ThresholdECDSA()

# المشاركون
participants = ["علي", "محمد", "فاطمة", "أحمد", "خديجة"]

# إنشاء زوج مفاتيح عتبي (3 من 5)
keypair = threshold_ecdsa.generate_threshold_keypair(
    threshold=3,
    total_participants=5,
    participants=participants
)

print(f"نظام توقيع عتبي: {keypair.threshold} من {keypair.total_shares}")
print(f"معرّف المفتاح: {keypair.key_id}")

# الرسالة للتوقيع
message = "معاملة مالية: تحويل 10000 ريال".encode("utf-8")

# كل مشارك ينشئ توقيع جزئي
partial_signatures = []

print("\nإنشاء التوقيعات الجزئية:")
for i, participant in enumerate(participants[:threshold]):
    partial_sig = threshold_ecdsa.create_partial_signature(
        keypair=keypair,
        share_id=i + 1,
        message=message,
        participant_id=participant
    )
    partial_signatures.append(partial_sig)
    print(f"  ✓ {participant}: توقيع جزئي تم إنشاؤه")

# دمج التوقيعات الجزئية
final_signature = threshold_ecdsa.combine_partial_signatures(
    keypair=keypair,
    partial_signatures=partial_signatures,
    message=message
)

print(f"\nحالة التوقيع النهائي: {final_signature.signature_status.value}")

# التحقق من التوقيع
is_valid = threshold_ecdsa.verify_threshold_signature(
    keypair=keypair,
    signature=final_signature,
    message=message
)

print(f"التوقيع صحيح: {is_valid} ✓")
```

### نظام التوقيع المتعدد (Multisig)

```python
from zyracrypt.advanced_features.threshold_multisig_enhanced import (
    MultisigManager, ThresholdScheme
)

# إنشاء مدير التوقيعات المتعددة
multisig_manager = MultisigManager()

# إنشاء نظام multisig
participants = ["مدير_مالي", "مدير_تنفيذي", "محاسب", "مراجع", "مدير_عام"]

multisig_keypair = multisig_manager.create_multisig_setup(
    participants=participants,
    threshold=3,  # يحتاج 3 توقيعات
    scheme=ThresholdScheme.THRESHOLD_ECDSA
)

print(f"نظام Multisig تم إنشاؤه: {multisig_keypair.key_id}")

# الحصول على حالة النظام
status = multisig_manager.get_multisig_status(multisig_keypair.key_id)
print(f"العتبة: {status['threshold']}")
print(f"عدد المشاركين: {len(status['participants'])}")
print(f"المشاركون: {', '.join(status['participants'])}")
```

## 2. الحوسبة الآمنة متعددة الأطراف (MPC)

### الأمكنة الآمنة (Secure Enclaves)

```python
from zyracrypt.advanced_features.secure_mpc_enclaves import (
    SecureEnclave, EnclaveType
)

# إنشاء مكان آمن برمجي
enclave = SecureEnclave(EnclaveType.SOFTWARE_ENCLAVE)

print(f"معرّف المكان الآمن: {enclave.enclave_id}")
print(f"النوع: {enclave.enclave_type.value}")

# تخزين سر في المكان الآمن
secret_key = "مفتاح-سري-للغاية".encode("utf-8")
success = enclave.store_secret("master_key", secret_key)
print(f"تم تخزين السر: {success}")

# استرجاع السر
retrieved_secret = enclave.retrieve_secret("master_key")
print(f"السر متطابق: {retrieved_secret == secret_key}")

# تنفيذ حساب آمن داخل المكان الآمن
def secure_hash(data: bytes) -> bytes:
    import hashlib
    return hashlib.sha256(data).digest()

success = enclave.secure_computation(
    function=secure_hash,
    input_key="master_key",
    output_key="key_hash",
)

# الحصول على شهادة المكان الآمن
attestation = enclave.get_attestation()
print(f"\nشهادة المكان الآمن:")
print(f"  المعرّف: {attestation['enclave_id']}")
print(f"  القياس: {attestation['measurement'][:40]}...")
print(f"  الوقت: {attestation['created_at']}")

# تنظيف
enclave.clear_secrets()
```

### منسق الحوسبة متعددة الأطراف

```python
from zyracrypt.advanced_features.secure_mpc_enclaves import (
    MPCCoordinator, MPCParticipant, MPCProtocol
)
import os

# إنشاء منسق MPC
coordinator = MPCCoordinator()

# تسجيل المشاركين
participants_list = ["طرف_1", "طرف_2", "طرف_3", "طرف_4"]

for participant_id in participants_list:
    participant = MPCParticipant(
        participant_id=participant_id,
        public_key=os.urandom(32),
        capabilities=[MPCProtocol.SECRET_SHARING, MPCProtocol.HOMOMORPHIC_ENCRYPTION]
    )
    coordinator.register_participant(participant)
    print(f"تم تسجيل: {participant_id}")

# إنشاء حساب MPC
function_spec = {
    'function': 'threshold_decryption',
    'threshold': 3,
    'algorithm': 'AES-256-GCM'
}

computation_id = coordinator.create_computation(
    protocol=MPCProtocol.SECRET_SHARING,
    function_spec=function_spec,
    required_participants=participants_list[:3]
)

print(f"\nمعرّف الحساب: {computation_id}")

# الحصول على حالة الحساب
status = coordinator.get_computation_status(computation_id)
print(f"البروتوكول: {status['protocol']}")
print(f"الحالة: {status['status']}")
print(f"المشاركون: {len(status['participants'])}")
```

### توليد المفاتيح الموزعة

```python
from zyracrypt.advanced_features.secure_mpc_enclaves import SecureKeyGeneration

# إنشاء مولد مفاتيح آمن
key_gen = SecureKeyGeneration()

# توليد مفتاح موزع بين الأطراف
participants = ["بنك_أ", "بنك_ب", "بنك_ج", "بنك_د"]

computation_id = key_gen.distributed_key_generation(
    participants=participants,
    threshold=3,  # يحتاج 3 أطراف للاستخدام
    key_type='ecdsa'
)

print(f"معرّف توليد المفتاح: {computation_id}")

# الحصول على معلومات المفتاح
key_info = key_gen.get_key_info(computation_id)
print(f"\nمعلومات المفتاح الموزع:")
print(f"  المشاركون: {', '.join(key_info['participants'])}")
print(f"  الحالة: {key_info['generation_status']}")
print(f"  تم الإنشاء: {key_info['created_at']}")
print(f"  متاح للتوقيع: {key_info['available_for_signing']}")
```

### التوقيع الآمن الموزع (Secure Signing)

بعد توليد المفتاح الموزع، يمكن لأطراف الحساب توقيع رسالة توقيعًا عتبيًا دون أن
يجمع أي طرف المفتاح الكامل — `secure_signing` ينقل مشاركة كل مشارك مُدرج إلى
حساب توقيع جديد داخل المكان الآمن للمنسق، يعيد بناء المفتاح عبر XOR، ثم يطابقه
مع **التزام المفتاح** (`sha256(key)` الذي سجّله `distributed_key_generation`
وقت التوليد) قبل إصدار التوقيع.

> **عقد التوقيع** (منذ 2026-12-22): المخطط التجريبي XOR هو N-of-N، لذا ينجح
> التوقيع فقط عندما تشمل قائمة التوقيع **كل** مشاركي الحساب الأصلي. قائمة
> جزئية، أو مشاركة عبثت، أو التزام مفقود — كلها تفشل بهدوء وتعيد `None`
> (لا توقيع بلا تحقق إعادة البناء).

```python
from zyracrypt.advanced_features.secure_mpc_enclaves import SecureKeyGeneration

key_gen = SecureKeyGeneration()

participants = ["بنك_أ", "بنك_ب", "بنك_ج", "بنك_د"]
computation_id = key_gen.distributed_key_generation(
    participants=participants,
    threshold=3,
    key_type='ecdsa'
)

# التوقيع العتبي: القائمة يجب أن تضم كل مشاركي الحساب (مخطط XOR هو N-of-N)
signature = key_gen.secure_signing(
    computation_id,
    "موافقة التحويل رقم 42".encode("utf-8"),
    participants,
)
print(f"نوع التوقيع: {type(signature).__name__}")
print(f"طول التوقيع: {len(signature)} بايت")  # 32

# قائمة جزئية لا تعيد بناء المفتاح => فشل هادئ (تعيد None)
sig_partial = key_gen.secure_signing(
    computation_id, "msg".encode("utf-8"), participants[:2]
)
print(f"قائمة جزئية: {sig_partial}")  # None
```

> **ملاحظة 2.10.0**: كانت الدالة تعيد `None` دائمًا بسبب قراءة المشاركات
> من مكان آمن لا يُكتب أبدًا، وكان `create_computation` يرفض أي مواصفة تحمل
> `bytes` (رسالة التوقيع) مع `TypeError`. كلا العطلين أُصلحا.
> **ملاحظة 2026-12-22**: قبل هذا التحسين كانت المشاركات تنقل بفهرس 1 فقط
> فكان التوقيع يعمل مع أول مشارك تحديدًا، وكانت المجموعات الجزئية قد تنتج
> "توقيعًا" بلا تحقق إعادة البناء — أصبح التوقيع الآن مُتحقَّقًا بالتزام
> المفتاح ويعمل مع كل الأطراف. انظر CHANGELOG [Unreleased].

## 3. المقاومة للهجمات الجانبية

### العمليات ذات الوقت الثابت

```python
from zyracrypt.advanced_features.side_channel_protection import SideChannelGuard

# إنشاء حارس القنوات الجانبية (المقارنات الآمنة دوال كائن)
guard = SideChannelGuard()

# مقارنة آمنة بوقت ثابت
data1 = "سر-تشفيري-123456".encode("utf-8")
data2 = "سر-تشفيري-123456".encode("utf-8")
data3 = "سر-مختلف-789012".encode("utf-8")

# مقارنة متطابقة
is_equal = guard.secure_compare(data1, data2)
print(f"البيانات متطابقة: {is_equal}")

# مقارنة مختلفة
is_different = guard.secure_compare(data1, data3)
print(f"البيانات مختلفة: {not is_different}")
```

### توليد أرقام عشوائية آمنة

```python
from zyracrypt.advanced_features.side_channel_protection import SideChannelGuard

guard = SideChannelGuard()

# توليد بيانات عشوائية آمنة (الحجم بالبايت وسيطة إلزامية)
random_key = guard.secure_random(32)
random_nonce = guard.secure_random(12)

print(f"مفتاح عشوائي: {random_key.hex()}")
print(f"Nonce عشوائي: {random_nonce.hex()}")

# التأكد من أن البيانات مختلفة
another_random = guard.secure_random(32)
print(f"البيانات مختلفة: {random_key != another_random}")
```

### مسح الذاكرة الآمن

```python
from zyracrypt.advanced_features.side_channel_protection import ConstantTimeOperations

# بيانات حساسة في الذاكرة
sensitive_data = bytearray("كلمة-مرور-سرية-جداً".encode("utf-8"))
print(f"قبل المسح: {len(sensitive_data)} بايت")

# مسح آمن من الذاكرة (صفّر بوقت ثابت)
ConstantTimeOperations.secure_zero(sensitive_data)
print(f"تم المسح بنجاح: {all(byte == 0 for byte in sensitive_data)}")
```

### الحماية من هجمات التوقيت

```python
from zyracrypt.advanced_features.side_channel_protection import timing_safe

@timing_safe
def sensitive_operation(password: str) -> bool:
    """عملية حساسة محمية من هجمات التوقيت"""
    correct_password = "كلمة-المرور-الصحيحة"
    
    # هذه المقارنة محمية تلقائياً
    return password == correct_password

# الاستخدام
result1 = sensitive_operation("كلمة-خاطئة")
result2 = sensitive_operation("كلمة-المرور-الصحيحة")

print(f"محاولة خاطئة: {result1}")
print(f"محاولة صحيحة: {result2}")
```

## 4. مرونة الخوارزميات (Algorithm Agility)

### استخدام سجل الخوارزميات

```python
from zyracrypt.core_cryptography.algorithm_agility_versioning import (
    get_algorithm_registry, AlgorithmType, SecurityLevel
)

# الحصول على سجل الخوارزميات
registry = get_algorithm_registry()

# الحصول على الخوارزمية الموصى بها
recommended = registry.get_recommended_algorithm(
    algorithm_type=AlgorithmType.SYMMETRIC_ENCRYPTION,
    security_level=SecurityLevel.LEVEL_256
)

print(f"الخوارزمية الموصى بها:")
print(f"  المعرّف: {recommended.algorithm_id}")
print(f"  الاسم: {recommended.name}")
print(f"  الحالة: {recommended.status.value}")

# الخوارزميات المهجورة وخلفاؤها المخطط له
deprecated = registry.get_deprecated_algorithms()
print(f"الخوارزميات المهجورة: {len(deprecated)}")
for algo in deprecated:
    print(f"  - {algo.algorithm_id} -> البديل: {algo.replacement_algorithm}")
```

### التشفير الإصداري

```python
from zyracrypt.core_cryptography.algorithm_agility_versioning import create_versioned_encryption

# إنشاء تشفير مع إدارة الإصدارات
versioned_crypto = create_versioned_encryption()

# تشفير البيانات مع مفتاح تغليف (تشفير مغلف — لا يخرج مفتاح البيانات صريحًا أبدًا)
data = "بيانات مهمة للحفظ طويل الأمد".encode("utf-8")
wrapping_key = "secret-held-by-the-caller".encode("utf-8")
encrypted_data = versioned_crypto.encrypt(data, wrapping_key=wrapping_key)

print(f"إصدار التنسيق: {encrypted_data['format_version']}")
assert "key" not in encrypted_data  # لا يوجد مفتاح صريح داخل المغلف

# السياق مخزَّن كسلسلة bytes (JSON مُسلسل) — نفكّه لقراءة تفاصيل الخوارزمية
context = versioned_crypto.deserialize_context(encrypted_data['context'])
print(f"الخوارزمية: {context.algorithm_spec.name}")

# فك التشفير (يدعم إصدارات متعددة) — يتطلب نفس مفتاح التغليف
decrypted_data = versioned_crypto.decrypt(encrypted_data, wrapping_key=wrapping_key)
print(f"البيانات الأصلية: {decrypted_data.decode('utf-8')}")
```

**مهم — إدارة المفاتيح:** منذ هذا الإصدار، تُغلَّف مفتاح تشفير البيانات (DEK)
بـ AES-256-GCM تحت `HKDF-SHA256(wrapping_key)` عند تمرير `wrapping_key` إلى
`encrypt()`، ولا يحتوي المغلف الناتج على أي مفتاح صريح — هذا هو الأسلوب
الصحيح للتخزين أو الإرسال. أما استدعاء `encrypt()` بدون `wrapping_key`
فتعيد المفتاح الصريح داخل الـ dict (للاستخدام داخل نفس العملية فقط) ويُصدر
تحذير `UserWarning`. أي عبث في `wrapped_key` أو مفتاح تغليف خاطئ يفشل بـ
`InvalidTag`، ومحاولة فك مغلف مُغلَّف بدون تمرير `wrapping_key` ترفض بـ
`ValueError`.

### إدارة الترحيل

```python
from zyracrypt.core_cryptography.algorithm_agility_versioning import create_migration_manager

# إنشاء مدير الترحيل
migration_manager = create_migration_manager()

# فحص الحاجة للترحيل (نفس البيانات المُشفّرة أعلاه)
needs_migration, reason = migration_manager.check_migration_needed(encrypted_data)

if needs_migration:
    print(f"يحتاج للترحيل: {reason}")

    # تنفيذ الترحيل (فك ثم إعادة تشفير بالخوارزمية البديلة)
    # ملاحظة: مرر نفس مفتاح التغليف المستخدم في التشفير الأصلي
    migrated_data = migration_manager.migrate_encrypted_data(
        encrypted_data, wrapping_key=wrapping_key
    )
    print(f"إصدار التنسيق بعد الترحيل: {migrated_data['format_version']}")
else:
    print("لا يحتاج للترحيل")
```

### سلوك الإهمال والمنع عند فك التشفير

عند فك بيانات مُشفّرة، يفحص المكتبة حالة الخوارزمية في السجل:

- **خوارزمية مُهمَلة (DEPRECATED)**: يكتمل فك التشفير بنجاح، لكن تُصدر تحذير
  `DeprecationWarning` يوصي بالانتقال إلى الخوارزمية البديلة — استخدم
  `AlgorithmMigrationManager` لإعادة التشفير.
- **خوارزمية محظورة (PROHIBITED) أو غير موجودة في السجل**: يُرفض فك التشفير
  مع `ValueError` بغضّ النظر عن صحة المفتاح.

كما أن رسائل التشخيص الداخلية (نتائج الترحيل الجماعي، أخطاء تحميل البيانات)
تمر الآن عبر وحدة `logging` القياسية بدل الطباعة إلى stdout، ويعيد مدير
التغليف (`EnvelopeEncryptionManager`) تراجعًا إلى مفتاح محلي مع تحذير
`RuntimeWarning` إذا تعذّر الوصول إلى KMS.

### مدير الخوارزميات المعزَّز (EnhancedAlgorithmManager)

فوق مرونة الخوارزميات يقدّم `EnhancedAlgorithmManager` (من
`zyracrypt.core_cryptography.enhanced_algorithm_manager`) محرك توصية
يقيّم المرشحين بدرجات أداء وأمان ويوصي بالأفضل لكل غرض ومستوى، ويرسم مخططات
هجينة، ويستطيع أن يشفر فعليًا «بالتوصية». المستويات: `LOW` / `MEDIUM` /
`HIGH` / `QUANTUM_RESISTANT`، والأغراض تشمل التشفير وتبادل المفاتيح
والتوقيع والمصادقة.

سلم التوافر (بعد إصلاح 2.14.2): محرك التوصية والمسارات الكلاسيكية تعمل
دائمًا؛ مخطط المستوى المقاوم للكم (`create_hybrid_encryption_scheme`) يعمل
حتى بلا `liboqs` لأنه تخطيط نقي؛ أما التشفير الكمي الفعلي فيتطلب الباكند
(`pip install zyracrypt[pqc]`) — بدونه يتدهور الثلاثي `pqc_kem`/`pqc_sig`/
`pqc_hybrid` جماعيًا إلى `None` ويرفع المسار الكمي `ImportError` بتلميح
التثبيت بدل الانهيار، بينما تبقى المسارات الكلاسيكية متاحة للجميع.

```python
from zyracrypt.core_cryptography.enhanced_algorithm_manager import (
    CryptographicPurpose, EnhancedAlgorithmManager, SecurityLevel,
)

mgr = EnhancedAlgorithmManager()

# 1) توصية بمستوى أمان عالٍ — تعمل في كل بيئة
rec = mgr.recommend_algorithm(
    CryptographicPurpose.DATA_ENCRYPTION, SecurityLevel.HIGH
)
print(f"موصى به: {rec.algorithm} ({rec.key_size} بت) — {rec.rationale}")
print(f"الدرجة الكلية: {rec.overall_score:.2f}")   # أداء ×0.3 + أمان ×0.7

# 2) تشفير فعلي بالخوارزمية الموصى بها (مسار كلاسيكي)
result = mgr.encrypt_with_recommended_algorithm("بيانات حساسة".encode(), SecurityLevel.HIGH)
print(result["method"], result["algorithm"])        # Symmetric AES-GCM

# 3) مخطط مقاوم للكم — تخطيط يعمل بلا أي باكند
qr = mgr.create_hybrid_encryption_scheme(SecurityLevel.QUANTUM_RESISTANT)
print(qr["components"])   # Kyber1024 + Dilithium5 + AES-GCM + HKDF-SHA256

# 4) مقارنة الخوارزميات المتاحة لغرض معين
for r in mgr.get_algorithm_comparison(CryptographicPurpose.DIGITAL_SIGNATURE):
    print(f"{r.algorithm}: {r.overall_score:.2f}")
```

عند تثبيت الباكند (`zyracrypt[pqc]`) يصبح الثلاثي جاهزًا ويعمل المسار الكمي
فعليًا — يولّد KEM بالخوارزمية الموصى بها نفسها ويغلّف بها (توليد المفتاح
والتغليف بنفس الخوارزمية دائمًا). للمزيد من التفاصيل راجع
[مرجع API](07-api-reference.md).

## 5. التشفير من نهاية إلى نهاية للمجموعات

المدير الصحيح لهذه الميزة هو `GroupE2EEncryption` من وحدة
`group_e2e_encryption`، ويحتاج إلى `KeyManager` و`EncryptionFramework`
من الحزمة نفسها (الأمثلة القديمة التي استوردت `GroupE2EManager` كانت
تشير إلى صنف غير موجود — صُحّحت في 2.3.1 وجرى التحقق من كل سطر بالتنفيذ).

```python
from zyracrypt.advanced_features.group_e2e_encryption import GroupE2EEncryption
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
from zyracrypt.key_management.key_manager import KeyManager

# يحتاج المدير إلى مدير مفاتيح وإطار تشفير
manager = GroupE2EEncryption(KeyManager(), EncryptionFramework())

# إنشاء مجموعة — المُنشئ يصبح العضو الأول
info = manager.create_group("group-1", "alice", b"alice-public-key")
print(info["status"])        # created
print(info["member_count"])  # 1
print(info["key_version"])   # 1

# تشفير رسالة للمجموعة — يعيد مغلّفًا يحمل المُرسل وعدّاد الرسائل
encrypted = manager.encrypt_group_message("group-1", "alice", b"hello team")
print(sorted(encrypted.keys()))
# ['ciphertext', 'group_id', 'iv', 'key_version', 'message_counter',
#  'sender_id', 'tag', 'timestamp']

# فك التشفير — أي عضو حالي في المجموعة يملك مفتاح المجموعة
plaintext = manager.decrypt_group_message(encrypted, "alice")
print(plaintext.decode("utf-8"))  # hello team

# إضافة عضو جديد (يمرَّر مفتاحه العام ليربط بالمجموعة)
result = manager.add_member_to_group("group-1", "bob", b"bob-public-key", "alice")
print(result["status"], result["member_count"])  # added 2

# إزالة عضو — يبطل مفتاح المجموعة الحالي ويولّد إصدارًا جديدًا
removed = manager.remove_member_from_group("group-1", "bob", "alice")
info = manager.get_group_info("group-1")
print(info["member_count"], info["key_version"])  # 1 2
```

**سلوك مهم:** إزالة أي عضو ترفع `key_version` — الرسائل المشفرة بمفتاح
إصدار سابق لا تُفك بعد التدوير، والرسالة الجديدة تحمل `key_version`
الجديد في المغلف. محاولة التشفير من طرف ليس عضوًا، أو فك رسالة لمجموعة
غير موجودة، ترفع `ValueError`.

## 6. الإنكار المعقول — الطبقة المخفية (Plausible Deniability)

تسمح هذه الميزة بإخفاء حمولة حقيقية مشفرة داخل بيانات مزيفة تبدو بريئة تمامًا. من ينظر إلى الملف الناتج يرى البيانات المزيفة فقط (نص واضح)، ولا وجود للحملة الحقيقية إلا لمَن يملك المفتاح وطول البيانات المزيفة.

> **تحديث 2.2.0:** الطبقة المخفية أصبحت **مصادقة بالكامل** — كانت في الإصدارات السابقة تُفك بصمت إلى بيانات تالفة عند العبث. الآن تُستخدم HKDF-SHA256 لتقسيم مفتاحك إلى مفتاحَي تشفير وMAC مستقلين، وHMAC-SHA256 فوق `IV || ciphertext` يُتحقق منه بمقارنة زمن-ثابت. أي تعديل على أي جزء (الـ IV، النص المشفر، أو الـ MAC) يُرفع فورًا كـ `ValueError`.

**تنسيق السلك:** `fake_data | iv (16 بايت) | ciphertext (AES-CBC + PKCS7) | mac (32 بايت)`

**مثال كامل قابل للتشغيل:**

```python
import os
from zyracrypt.core_cryptography import PlausibleDeniability

pd = PlausibleDeniability()
key = os.urandom(32)                    # 16/24/32 بايت — أو SimpleCrypt.generate_key()

# البيانات المزيفة (تبقى بنص واضح — لا تضع أسرارًا فيها)
fake = "قائمة مشتريات عادية جداً: حليب، خبز، شاي".encode("utf-8")

# إنشاء الطبقة المخفية
combined = pd.create_hidden_layer(
    real_data="هذه البيانات الحقيقية لا يراها أحد بدون المفتاح".encode("utf-8"),
    fake_data=fake,
    key=key,
)
# بنية الناتج: fake | iv | ciphertext | mac

# الكشف لاحقاً — يتطلب نفس المفتاح وطول البيانات المزيفة
real = pd.reveal_hidden_layer(combined, key, fake_data_length=len(fake))
print(real.decode("utf-8"))
```

**العبث يُكتشف وليس يُفك بصمت:**

```python
tampered = combined[:-1] + bytes([combined[-1] ^ 0x01])   # قلب آخر بت في الـ MAC

try:
    pd.reveal_hidden_layer(tampered, key, len(fake))
except ValueError as e:
    print("مرفوض:", e)   # "Hidden layer authentication failed: wrong key or tampered data."
```

**ملاحظات أمنية:**

- البيانات المزيفة تُخزن بنص واضح **بقصد** — يجب أن تبدو حقيقية؛ لا تضع فيها أسرارًا.
- كل استدعاء `create_hidden_layer` ينتج ناتجًا مختلفًا (IV عشوائي لكل مرة) حتى مع نفس المدخلات — هذا يمنع مطابقة الأنماط، ويعني أيضًا أنك لا تستطيع التحقق من تطابق طبقتين بمقارنتهما.
- **توافق الإصدارات:** البيانات المُنتجة بنسخة 2.1.0 من `create_hidden_layer` لن تُكشف مع 2.2.0 — أعد تشفيرها بهذا الإصدار.
- المفتاح يجب أن يكون 16 أو 24 أو 32 بايت؛ أي طول آخر يرفع `ValueError`.

## 7. التشفير التدفقي للملفات الضخمة (Streaming)

للتشفير المحلَّق بالكامل (`SimpleCrypt`) حد عملي: يعالج الرسالة كلها في الذاكرة دفعة واحدة. للملفات الضخمة — أرشيفات، صور أقراص، نسخ احتياطية — توفّر `StreamingEncryption` تشفيرًا مصادقًا مقسّمًا إلى مقاطع بذاكرة ثابتة: يُقرأ المدخل ويُكتب المخرج مقطعًا مقطعًا (افتراضيًا 1 MiB لكل مقطع) بغض النظر عن حجم الملف. الصياغة الناتجة `ZCS v1` ذاتية الوصف، وكل مقطع مستقل مصادق عليه بحيث يُرفض أي عبث أو إعادة ترتيب أو اقتطاع — بما في ذلك اقتطاع الملف إلى ترويسته وحدها — بخطأ صريح بدل إخراج بيانات جزئية تبدو سليمة.

**المبادئ الأمنية للصياغة:**

- **nonce مستقل لكل مقطع:** يُشتق عبر HKDF-SHA256 من المفتاح تحت بذرة عشوائية 16 بايت تُولَّد من جديد لكل رسالة، مع مؤشر المقطع في معلومات الاشتقاق — فلا يُعاد استخدام nonce أبدًا حتى عبر تريليونات الرسالات بنفس المفتاح.
- **ربط كامل بالـ AAD:** يُربط كل مقطع بالترويسة الكاملة (الخوارزمية، حجم المقطع، البذرة) وبمؤشره وبعلامة "المقطع الأخير" — لا تبديل مقاطع، لا حذف، لا اقتطاع.
- **نهاية بلا لبس:** التدفق يُغلق دائمًا بمقطع أخير (فارغ إن كان النص مضبوطًا على حد المقاطع)، فالاقتطاع في المنتصف يُكتشف حتمًا.
- **خيارا مفتاح:** مفتاح خام 256 بت، أو كلمة مرور عبر `from_password` (scrypt بملح عشوائي جديد لكل رسالة يُخزَّن في الترويسة).

**مثال تشفير ملف ضخم:**

```python
import os
from zyracrypt import StreamingEncryption

key_32_bytes = os.urandom(32)                    # مفتاح خام 256 بت
enc = StreamingEncryption(key_32_bytes)
meta = enc.encrypt_file("backup.tar", "backup.tar.zcs")
print(meta["chunks"], "chunks,", meta["plaintext_bytes"], "bytes")

dec = StreamingEncryption(key_32_bytes).decrypt_file("backup.tar.zcs", "backup.tar.out")
print(dec["plaintext_bytes"], "bytes, every chunk authenticated")
```

**مثال تدفقات غير قابلة للبحث (شبكة، أنابيب):**

```python
import io
from zyracrypt import StreamingEncryption

enc = StreamingEncryption.from_password("a long unique passphrase")

# مثال قابل للتشغيل: مصدر ومقصد في الذاكرة — استبدلهما بالمقبس/الأنبوب لديك
payload = b"network frame data " * 1000
source = io.BytesIO(payload)
sink = io.BytesIO()

meta = enc.encrypt_stream(source, sink, chunk_size=1024 * 1024)
print(meta["chunks"], "chunks encrypted in-memory")
```

`encrypt_stream`/`decrypt_stream` يكفيهما `read` و`write` فقط — لا يشترطان القابلية للبحث، فيعملان على المقابس والأنابيب مباشرة.

**ملاحظات أمنية:**

- لا تُعِد استخدام المفتاح نفسه بين سياقات ثقة مختلفة؛ كأي مفتاح متماثل، وزّعه عبر قناة آمنة (أو اشتققه من كلمة مرور بـ KDF المناسب).
- حجم المقطع صغير يعني مقاطع أكثر وبطء أعلى قليلًا (مصادقة لكل مقطع)؛ الافتراضي 1 MiB مناسب لمعظم الحالات.
- فشل فك التشفير (`StreamAuthenticationError`/`StreamFormatError`) يعني بيانات معدّلة أو تالفة أو مفتاحًا خاطئًا. لا تثق بأي مخرج جزئي: المقاطع التي أُصِدقت قبل نقطة الفشل تكون قد كُتبت بالفعل، ولذلك يحذف `decrypt_file` ملف الإخراج الجزئي تلقائيًا عند أي فشل — وإن استخدمت `decrypt_stream` مباشرة فابدأ الكتابة في ملف مؤقت وانتقل إليه النهائي بعد نجاح كامل التدفق.

## 8. التوافق مع Fernet (FernetEnvelope)

**منذ 2.8.0.** عندما تحتاج أن يقرأ نظام آخر بياناتك المشفرة — أو أن يقرأ أنت بيانات نظامٍ آخر — ومكوّن ذلك النظام يتكلم Fernet، استخدم `FernetEnvelope`. الغلاف يفوّض كل عملية تشفيرية لـ `cryptography.fernet.Fernet` نفسها، فالرموز الناتجة مواصفاتٌ قياسية بالضبط: AES-128-CBC مع حشو PKCS7 و HMAC-SHA256 (تحقق قبل التشفير)، IV جديد وطابع زمني UTC في كل رمز. لا بنية خاصة ولا اختصارات — رمزٌ ينتجه الغلاف يفكه أي Fernet قياسي، ورمزٌ ينتجه Fernet القياسي يفكه الغلاف.

### لماذا لا يكفي Fernet الخام؟

`cryptography.fernet` ممتاز، لكنه يتطلب مفتاحًا جاهزًا بصيغة base64url ولا يقدم شيئًا لاشتقاق ذلك المفتاح من كلمة مرور، ويعيد الطابع الزمني عددَ ثوانٍ خامًا. `FernetEnvelope` يسد هاتين الفجوتين مع الحفاظ على التوافق الكامل:

```python
from zyracrypt import FernetEnvelope
from cryptography.fernet import Fernet as RawFernet

# 1) مفتاح من كلمة مرور عبر scrypt — يعيد المفتاح والملح معًا
key, salt = FernetEnvelope.key_from_password("correct horse battery staple")
# احفظ الملح بجانب الرمز: إعادة الاشتقاق مستحيلة بلا الملح

env = FernetEnvelope(key)
token = env.encrypt(b"invoice #42: total = 199.99 USD")

# 2) الطرف الآخر — أي تنفيذ Fernet قياسي — يفك الرمز عاديًا
assert RawFernet(key).decrypt(token) == b"invoice #42: total = 199.99 USD"

# 3) والعكس: الغلاف يفك رموزًا أُنتجت بـ Fernet القياسي على المفتاح المشترك نفسه
peer_token = RawFernet(key).encrypt(b"reply from the standard side")
assert env.decrypt(peer_token) == b"reply from the standard side"
```

في السيناريو الواقعي يأتي المفتاح المشترك من الطرف الآخر، والاستهلاك يتم بنفس الصيغة:

```python
# استيراد رمزٍ أُنتج خارج ZyraCrypt — المرر هو مفتاح Fernet المشترك نفسه
shared_key = RawFernet.generate_key()          # في الواقع يأتي من الطرف الآخر
peer_token = RawFernet(shared_key).encrypt(b"hello from the outside world")

mine = FernetEnvelope(shared_key)
assert mine.decrypt(peer_token) == b"hello from the outside world"

# الطابع الزمني كتاريخ واعٍ بتوقيت UTC بدل عدد الثواني الخام
ts = mine.extract_timestamp(peer_token)
assert ts.tzinfo is not None
```

### المفاتيح الخام والمدة الزمنية (TTL)

`__init__` يقبل — إلى جانب نص base64url — مادة مفتاح خام بطول 32 بايت بالضبط (أول 16 بايت للتوقيع وآخر 16 للتشفير) ويشفرها إلى الصيغة المتوقعة تلقائيًا. دلالات الفشل مطابقة لـ `cryptography.fernet` عمدًا: مفتاح خاطئ، عبث، رمز تالف، أو انتهاء `ttl` — كلها ترفع `cryptography.fernet.InvalidToken`، فتعمل شيفرة معالجة الأخطاء القائمة لديك دون تعديل:

```python
from cryptography.fernet import InvalidToken

key, _ = FernetEnvelope.key_from_password("correct horse battery staple")
env = FernetEnvelope(key)
token = env.encrypt(b"session payload")

try:
    env.decrypt(token, ttl=60)        # يقبل رموزًا أحدث من دقيقة
except InvalidToken:
    pass                              # انتهت الصلاحية → عالجها كجلسة منتهية
```

### متى تستخدمه ومتى لا؟

| الحالة | الخيار الأنسب |
|---|---|
| تبادل رموز مع أنظمة Fernet قائمة | `FernetEnvelope` |
| اشتقاق مفتاح Fernet من كلمة مرور | `FernetEnvelope.key_from_password` |
| بيانات جديدة داخل منظومة ZyraCrypt وحدها | حاويات المكتبة (`SimpleCrypt` / AES-256-GCM) — مفاتيح أطول وسياسة كلمات مرور موحدة |
| ملفات ضخمة | `StreamingEncryption` / `encrypt_stream` — Fernet يحمّل الرسالة كاملة في الذاكرة |

ملاحظة أمنية: AES-128 في Fernet معيارٌ راسخ وبقي صالحًا حتى اليوم، لكن إن لم تكن مضطرًا للتوافق فحاويات AES-256-GCM في المكتبة تمنحك هوامش أوسع وربط بيانات إضافية (AAD) بلا تكلفة توافق.

## أفضل الممارسات

### 1. استخدام التوقيعات العتبية

```python
# ✅ استخدم عتبات مناسبة
# للمعاملات المالية: 3 من 5 أو 4 من 7
# للعمليات الحرجة: 5 من 7 أو 7 من 10

# ❌ لا تستخدم عتبات ضعيفة
# threshold = 1  # خطير! عضو واحد فقط
```

### 2. حماية الأمكنة الآمنة

```python
from zyracrypt.advanced_features.side_channel_protection import SideChannelGuard

guard = SideChannelGuard()

# ✅ تحقق من شهادة المكان الآمن
attestation = enclave.get_attestation()
assert attestation["enclave_id"] == enclave.enclave_id  # مطابقة المعرّف
assert "measurement" in attestation and attestation["measurement"]      # القياس موجود

# ✅ استخدم مقارنات وقت ثابت لمقارنة الأسرار
secret1 = "قيمة-سرية".encode("utf-8")
secret2 = "قيمة-سرية".encode("utf-8")
is_valid = guard.secure_compare(secret1, secret2)

# ✅ امسح الأسرار بعد الانتهاء
enclave.clear_secrets()

# ❌ لا تستخدم == لمقارنة الأسرار
# if secret1 == secret2:  # عرضة لهجمات التوقيت!
```

### 3. استخدام المقارنات الآمنة

```python
from zyracrypt.advanced_features.side_channel_protection import SideChannelGuard

guard = SideChannelGuard()

# ✅ استخدم مقارنات وقت ثابت للأسرار
secret1 = "قيمة-سرية-أ".encode("utf-8")
secret2 = "قيمة-سرية-أ".encode("utf-8")
is_valid = guard.secure_compare(secret1, secret2)

# ❌ لا تستخدم == للأسرار
# if secret1 == secret2:  # عرضة لهجمات التوقيت!
```

---

**التالي**: [التشفير ما بعد الكم](05-post-quantum.md)
