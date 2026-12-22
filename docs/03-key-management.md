# دليل إدارة المفاتيح

## مقدمة

إدارة المفاتيح الصحيحة هي أساس أي نظام تشفير آمن. يوفر ZyraCrypt أدوات متقدمة لتوليد المفاتيح، تخزينها، تدويرها، وإدارتها بشكل آمن.

## توليد المفاتيح

### 1. توليد مفاتيح عشوائية

```python
import os

# توليد مفتاح عشوائي آمن
key_256_bit = os.urandom(32)  # 256 بت
key_128_bit = os.urandom(16)  # 128 بت

print(f"مفتاح 256 بت: {key_256_bit.hex()}")
```

### 2. اشتقاق المفاتيح من كلمات المرور

#### استخدام Argon2 (الأفضل)

```python
from zyracrypt.key_management.key_generator import KeyGenerator
import os

# إنشاء مولد المفاتيح
key_gen = KeyGenerator()

# كلمة المرور (تُمرَّر كبايتات)
password = "كلمة-مرور-قوية-جداً-2024!".encode("utf-8")

# الملح: عشوائي ولكل مفتاح، ويُحفظ مع البيانات المشفرة
salt = os.urandom(16)

# اشتقاق المفتاح باستخدام Argon2
key = key_gen.derive_key_argon2(password, salt, length=32)  # 32 بايت

print(f"المفتاح المشتق: {key.hex()}")
```

#### استخدام Scrypt

```python
# اشتقاق المفتاح باستخدام Scrypt (ملح جديد لكل مفتاح)
salt_scrypt = os.urandom(16)
key_scrypt = key_gen.derive_key_scrypt(password, salt_scrypt)  # n=16384, r=8, p=1 افتراضيًا

print(f"مفتاح Scrypt: {key_scrypt.hex()}")
```

#### استخدام PBKDF2

```python
# اشتقاق المفتاح باستخدام PBKDF2 (ملح جديد لكل مفتاح)
salt_pbkdf2 = os.urandom(16)
key_pbkdf2 = key_gen.derive_key_pbkdf2(password, salt_pbkdf2, iterations=100_000)

print(f"مفتاح PBKDF2: {key_pbkdf2.hex()}")
```

### 3. اشتقاق المفاتيح المتقدم مع Enhanced KDF

```python
from zyracrypt.key_management.enhanced_kdf_password import (
    EnhancedKDF, KDFAlgorithm, SecurityProfile
)

# إنشاء KDF محسّن
kdf = EnhancedKDF()

# اشتقاق مفتاح بملف أمني محدد
derived_material = kdf.derive_key(
    password="كلمة-مرور-معقدة-123!@#",
    algorithm=KDFAlgorithm.ARGON2ID,
    security_profile=SecurityProfile.INTERACTIVE  # للتطبيقات التفاعلية
)

# الحصول على المفتاح المشتق
key = derived_material.key
salt = derived_material.salt
algorithm = derived_material.algorithm

print(f"المفتاح المشتق: {key.hex()}")
print(f"الخوارزمية: {algorithm.value}")
```

## تخزين المفاتيح الآمن

### 1. التخزين البسيط

```python
from zyracrypt.key_management.secure_key_store import SecureKeyStore
import os

# إنشاء مخزن مفاتيح (ملف JSON ذري مع فحص سلامة عند التحميل)
key_store = SecureKeyStore("my_keystore.json")

# تخزين مفتاح
key_id = "database_encryption_key"
key_data = os.urandom(32)

key_store.store_key(key_id, key_data)

# استرجاع المفتاح
retrieved_key = key_store.get_key(key_id)
print(f"المفتاح المسترجع: {retrieved_key.hex()}")

# حذف المفتاح
key_store.delete_key(key_id)
```

### 2. التخزين مع التشفير بالمغلف (Envelope Encryption)

```python
from zyracrypt.key_management.envelope_encryption_kms import (
    EnvelopeEncryptionManager, 
    KeyStorageLevel
)

# إنشاء مدير التشفير بالمغلف
manager = EnvelopeEncryptionManager()

# توليد مفتاح تشفير البيانات (DEK)
key_id, wrapped_key = manager.generate_data_encryption_key(
    purpose="user_data_encryption",
    algorithm="AES-256-GCM",
    security_level=KeyStorageLevel.STANDARD
)

print(f"معرّف المفتاح: {key_id}")
print(f"الخوارزمية: {wrapped_key.metadata.algorithm}")
print(f"مستوى الأمان: {wrapped_key.metadata.security_level.value}")

# تشفير البيانات باستخدام المفتاح المغلف
sensitive_data = "بيانات حساسة جداً للحماية".encode("utf-8")
encrypted_data = manager.encrypt_with_wrapped_key(wrapped_key, sensitive_data)

# فك التشفير
decrypted_data = manager.decrypt_with_wrapped_key(wrapped_key, encrypted_data)
print(f"البيانات: {decrypted_data.decode('utf-8')}")
```

**سلوك KMS:** إذا كان `boto3` مثبتًا لكن تعذّر الوصول إلى AWS KMS (لا
اعتمادات أو انقطاع)، يتراجع المدير تلقائيًا إلى مفتاح رئيسي محلي ويُصدر
تحذير `RuntimeWarning` — تعامل معه صراحةً إن كان سلوك التراجع غير مقبول في
بيئتك. وإن لم يكن `boto3` مثبتًا أصلًا فالتراجع صامت ومباشر.

### 3. هرمية المفاتيح عبر `EnvelopeKeyManager`

بينما يغلف `EnvelopeEncryptionManager` البيانات مباشرة، يوفر
`EnvelopeKeyManager` (في `zyracrypt.key_management.kms_provider`) هرمية
مفاتيح كاملة: **مفتاح الجذر (KMS/HSM) ← مفتاح تشفير المفاتيح KEK ←
مفاتيح تشفير البيانات DEK** — كل DEK يُخزَّن مغلفًا فقط، ولا تترك مادة
مفتاح خامًا في المخزن أبدًا.

```python
from zyracrypt.key_management.kms_provider import (
    EnvelopeKeyManager,
    KeyPurpose,
    LocalDevKMSProvider,
)

# مزود KMS محلي للتطوير (للإنتاج: مزود KMS/HSM حقيقي)
kms = LocalDevKMSProvider("./dev_kms_keys.json")
manager = EnvelopeKeyManager(
    kms_provider=kms, storage_path="./envelope_keys.json"
)

# توليد مفتاح بيانات: يُغلف تلقائيًا بمفتاح KEK الرئيسي
dek_id = manager.generate_dek("AES-256", metadata={"service": "orders"})

# الاستقرار المنذ 2.10.1: بناء المدير وكل generate_dek يعيد استخدام
# KEK رئيسي واحدًا — معرّفه مخزّن على manager.master_kek_id
kek_id_before = manager.master_kek_id
dek_id_2 = manager.generate_dek("AES-256", metadata={"service": "billing"})
assert manager.master_kek_id == kek_id_before  # KEK مستقر — لم يُولّد مفتاح جديد

# استرجاع مادة المفتاح الخام (فك التغليف عبر المزود)
dek = manager.get_dek(dek_id)
print(f"طول المفتاح: {len(dek)}")  # 32

# تدوير مفتاح بيانات (معرّف جديد بمادة جديدة مغلفة)
new_id = manager.rotate_dek(dek_id)
print(f"المعرف الجديد يختلف: {new_id != dek_id}")  # True

# تدوير المفتاح الرئيسي: إعادة تغليف كل المفاتيح بـ KEK جديد
# دون كشف أي DEK مطلقًا (الفك وإعادة التغليف في الذاكرة)
new_kek_id = kms.generate_key(
    "AES-256",
    KeyPurpose.KEY_WRAPPING,
    {"description": "Rotated KEK", "role": "master_kek"},
)
rewrapped = manager.rewrap_keys(manager.master_kek_id, new_kek_id)
print(f"المفاتيح المعاد تغليفها: {len(rewrapped)}")  # عدد مفاتيح KEK القديم

# ميتاداتا وقائمة المفاتيح (دون مادة المفتاح)
meta = manager.get_key_metadata(dek_id_2)
print(f"الخوارزمية: {meta.algorithm}")  # AES-256
for entry in manager.list_keys():
    print(f"المفتاح: {entry['key_id'][:8]}… استخدامات: {entry['usage_count']}")

# حذف آمن (كتابة أصفار فوق المادة المغلفة قبل الحذف)
print(f"حُذف: {manager.delete_key(new_id)}")  # True
```

> **سلوك KEK الرئيسي (منذ 2.10.1، وموسَّع ليعبر النسخ):** كان
> `_ensure_master_kek` يولّد مفتاحًا رئيسيًا جديدًا في كل استدعاء لأن بحثه
> لا يمكن أن يطابق أبدًا (يبحث في `wrapped_keys` عن وصف لا يُسجَّل هناك).
> صُحح بتخزين معرّف KEK على مستوى النسخة وإعادة التحقق منه من مخزن المزود،
> ثم أُضيفت خطوة إعادة استخدام من مخزن المزود نفسه: نسخة جديدة من المدير
> على المزود ذاته تعيد استخدام مفتاح `role: master_kek` الموجود —
> مُفضِّلةً KEK الذي تشير إليه مفاتيح DEK المخزّنة، ثم الأقدم زمنيًا —
> فلا تتولد مفاتيح رئيسية جديدة مع كل بناء. يُولَّد KEK جديد فقط حين لا
> يوجد ما يُعاد استخدامه (لا ذاكرة مؤقتة، ولا إدخال `Master KEK` تراثي،
> ولا مفتاح في مخزن المزود — كالمزودات البعيدة بلا مخزن قابل للاستعلام).

> ⚠️ **تحذير:** `LocalDevKMSProvider` للتطوير فقط — المفاتيح تُحفظ
> base64 في ملف JSON محلي. استخدم مزود KMS/HSM حقيقيًا في الإنتاج.

### 4. مخزن المفاتيح الآمن مع ميتاداتا

```python
from zyracrypt.key_management.envelope_encryption_kms import SecureKeyStore

# إنشاء مخزن محسّن
secure_store = SecureKeyStore("production_keys")

# تخزين مفتاح مع معلومات كاملة
key_id = "api_encryption_key_v1"
secure_store.store_key(key_id, wrapped_key)

# قائمة جميع المفاتيح
all_keys = secure_store.list_keys()
for key in all_keys:
    print(f"المفتاح: {key}")

# تحميل مفتاح
loaded_key = secure_store.load_key(key_id)
print(f"تم تحميل المفتاح: {loaded_key.metadata.key_id}")

# الحصول على معلومات المفتاح من ميتاداتا الغلاف
info = manager.get_key_info(loaded_key)
print(f"الغرض: {info['purpose']}")
print(f"الإصدار: {info['version']}")
```

## تدوير المفاتيح (Key Rotation)

تدوير المفاتيح بشكل منتظم هو ممارسة أمنية مهمة:

```python
from zyracrypt.key_management.envelope_encryption_kms import EnvelopeEncryptionManager

manager = EnvelopeEncryptionManager()

# توليد المفتاح الحالي وتشفير البيانات به
old_key_id, old_wrapped_key = manager.generate_data_encryption_key(
    purpose="user_data_encryption"
)
encrypted_data = manager.encrypt_with_wrapped_key(
    old_wrapped_key, "بيانات حساسة".encode("utf-8")
)

# تدوير المفتاح
new_key_id, new_wrapped_key = manager.rotate_key(old_wrapped_key)

print(f"المفتاح القديم: {old_key_id} (إصدار {old_wrapped_key.metadata.version})")
print(f"المفتاح الجديد: {new_key_id} (إصدار {new_wrapped_key.metadata.version})")

# إعادة تشفير البيانات بالمفتاح الجديد
def re_encrypt_data(old_encrypted_data, old_key, new_key):
    # فك التشفير بالمفتاح القديم
    plaintext = manager.decrypt_with_wrapped_key(old_key, old_encrypted_data)
    
    # إعادة التشفير بالمفتاح الجديد
    new_encrypted = manager.encrypt_with_wrapped_key(new_key, plaintext)
    
    return new_encrypted

# استخدام الدالة
new_encrypted_data = re_encrypt_data(
    encrypted_data, 
    old_wrapped_key, 
    new_wrapped_key
)
```

### التدوير في المخزن البسيط: `SecureKeyStore.rotate(...)`

لتدوير المفاتيح في مخزن JSON البسيط (`key_management/secure_key_store.py`) استخدم `rotate`: يستبدل مادة المفتاح **ذرّيًا** (كتابة مؤقتة ثم استبدال — انقطاع العملية لا يفسد المخزن)، ويحفظ الإصدار السابق في سجل محدود (`keep_history`، افتراضي 1) بحيث تبقى البيانات المشفرة بالإصدار القديم قابلة لفك التشفير وإعادة التشفير خلال نافذة الهجرة، ويحفظ مستوى قوة المفتاح عند التوليد التلقائي (بايتات عشوائية بنفس الطول)، ويمكن تحديث الصلاحية مع كل تدوير أو الإبقاء عليها.

```python
from zyracrypt import SecureKeyStore, SimpleCrypt

store = SecureKeyStore("./my_keys.json")
store.store_key("db-key", SimpleCrypt.generate_key())

# تدوير تلقائي: مادة جديدة بنفس الطول + إصدار سابق محفوظ
meta = store.rotate("db-key", keep_history=1)
print(meta["version"], meta["previous_versions"])        # 2 [1]

new_key = store.get_key("db-key")                        # المادة الحالية
old_key = store.get_key_version("db-key", 1)             # نافذة الهجرة

# تدوير بمادة محددة وبصلاحية جديدة
store.rotate("db-key", new_key=SimpleCrypt.generate_key(), expiration_days=90)

# إزالة نافذة الهجرة بعد إعادة تشفير كل البيانات
store.rotate("db-key", keep_history=0)
```

> **قاعدة الهجرة الآمنة:** أثناء النافذة استخدم `get_key(key_id)` للبيانات الجديدة و`get_key_version(key_id, 1)` للبيانات القديمة فقط، وبعد إعادة تشفير كل شيء أعد التدوير بـ `keep_history=0` لتصفح السجل نهائيًا.

> **الانتهاء والنافذة:** فرض الصلاحية موحّد على كل المسارات — `get_key` و`get_key_version` للإصدار الحالي يرفضان مفتاحًا منتهيًا بخطأ واضح، بينما تبقى الإصدارات التاريخية قابلة للاسترجاع خلال نافذة الهجرة بغضّ النظر عن الانتهاء (هذا مقصود: الهدف إعادة تشفير البيانات القديمة). ملف المخزن نفسه يُتحقق من صحته عند التحميل؛ الملف التالف أو المعبث يفشل فورًا بخطأ `ValueError` واضح بدل أخطاء غامضة لاحقة.

## إدارة كلمات المرور

### 1. التحقق من قوة كلمة المرور

```python
from zyracrypt.key_management.enhanced_kdf_password import PasswordValidator

validator = PasswordValidator()

# كلمات مرور للاختبار
passwords = [
    "123456",                          # ضعيفة جداً
    "password",                        # ضعيفة
    "MyPassword2024",                  # متوسطة
    "MyV3ry$tr0ng-P@ssw0rd!2024"      # قوية
]

for pwd in passwords:
    result = validator.validate_password(pwd)
    
    print(f"\nكلمة المرور: {pwd}")
    print(f"صالحة: {result['valid']}")
    print(f"درجة القوة: {result['strength_score']}/100")
    print(f"الإنتروبيا: {result['entropy_bits']:.1f} بت")
    
    if not result['valid']:
        print(f"الأخطاء: {', '.join(result['errors'])}")
```

### 2. توليد كلمات مرور آمنة

```python
from zyracrypt.key_management.enhanced_kdf_password import PasswordValidator

validator = PasswordValidator()

# توليد كلمة مرور قوية (الرموز تُضمَّن افتراضيًا)
strong_password = validator.generate_secure_password(length=24, include_symbols=True)

print(f"كلمة مرور تم توليدها: {strong_password}")

# التحقق من القوة
validation = validator.validate_password(strong_password)
print(f"درجة القوة: {validation['strength_score']}/100")
print(f"الإنتروبيا: {validation['entropy_bits']:.1f} بت")
```

### 3. تخزين كلمات المرور

```python
from zyracrypt.key_management.enhanced_kdf_password import SecurePasswordStore

# إنشاء مخزن كلمات المرور
password_store = SecurePasswordStore()

# تخزين كلمة مرور (المخزن يرفض كلمات المرور الضعيفة — تحتاج حروفًا كبيرة وأرقامًا وإنتروبيا كافية)
user_password = "User-Secret-2024!"
hashed_password = password_store.hash_password(user_password)

print(f"Hash المخزن: {hashed_password[:50]}...")

# التحقق من كلمة المرور
is_correct = password_store.verify_password(user_password, hashed_password)
print(f"كلمة المرور صحيحة: {is_correct}")

# محاولة خاطئة
is_wrong = password_store.verify_password("wrong-password", hashed_password)
print(f"كلمة مرور خاطئة: {is_wrong}")
```

## إدارة المفاتيح الكاملة

### استخدام KeyManager الموحد

```python
from zyracrypt.key_management.key_manager import KeyManager
import os

# إنشاء مدير المفاتيح الموحد
key_manager = KeyManager()

# اشتقاق مفتاح من كلمة مرور (Argon2 — ملح عشوائي لكل مفتاح)
password = "كلمة-مرور-رئيسية-2024!"
salt = os.urandom(16)
derived_key = key_manager.derive_key_from_password(
    password=password,
    salt=salt,
    kdf_type="Argon2",
    length=32,
)

# تخزين المفتاح في مخزن آمن
from zyracrypt.key_management.secure_key_store import SecureKeyStore

key_store = SecureKeyStore("master_keys.json")
key_id = "master_encryption_key"
key_store.store_key(key_id, derived_key)

# استرجاع واستخدام المفتاح
encryption_key = key_store.get_key(key_id)

# استخدام المفتاح للتشفير
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework

framework = EncryptionFramework()
plaintext = "بيانات سرية".encode("utf-8")
algo, iv, ciphertext, tag = framework.encrypt(plaintext, encryption_key, "AES-GCM")
```

## أفضل الممارسات

### ✅ افعل هذا

```python
# 1. استخدم Argon2 لاشتقاق المفاتيح من كلمات المرور
import os
from zyracrypt.key_management.key_generator import KeyGenerator

key_gen = KeyGenerator()
password = "كلمة-مرور-رئيسية-قوية".encode("utf-8")
salt = os.urandom(16)
key = key_gen.derive_key_argon2(password, salt, length=32)

# 2. احفظ الملح مع البيانات المشفرة (هنا بصيغة hex)
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework

framework = EncryptionFramework()
algo, iv, ciphertext, tag = framework.encrypt(
    "بيانات سرية".encode("utf-8"), key, "AES-GCM"
)
stored_data = {
    'salt': salt.hex(),
    'ciphertext': ciphertext.hex(),
    'iv': iv.hex(),
    'tag': tag.hex(),
    'algorithm': algo,
}

# 3. دوّر المفاتيح بانتظام (كل 90 يوم مثلاً) — انظر قسم تدوير المفاتيح أعلاه

# 4. استخدم مستويات تخزين مختلفة حسب الحساسية
from zyracrypt.key_management.envelope_encryption_kms import (
    EnvelopeEncryptionManager,
    KeyStorageLevel,
)

manager = EnvelopeEncryptionManager()
high_security_key_id, high_security_key = manager.generate_data_encryption_key(
    purpose="financial_data",
    security_level=KeyStorageLevel.FIPS_VALIDATED,
)
```

### ❌ لا تفعل هذا

```python
# 1. لا تخزن كلمات المرور كنص عادي
password = "my_password"  # ❌ خطير!

# 2. لا تستخدم مفاتيح ضعيفة
weak_key = b"1234"  # ❌ قصير جداً!

# 3. لا تعيد استخدام الملح
salt = b"same_salt_always"  # ❌ يجب أن يكون عشوائي!

# 4. لا تخزن المفاتيح في الكود
API_KEY = "hardcoded_key_123"  # ❌ خطير جداً!
```

## سيناريوهات عملية

### سيناريو 1: تطبيق ويب مع تشفير البيانات

```python
from zyracrypt.key_management.key_manager import KeyManager
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
import os

class UserDataEncryptor:
    def __init__(self, master_password):
        self.key_manager = KeyManager()
        self.framework = EncryptionFramework()
        
        # اشتقاق مفتاح رئيسي (ملح عشوائي يُحفظ مع بيانات كل مستخدم في الإنتاج)
        salt = os.urandom(16)
        self.master_key = self.key_manager.derive_key_from_password(
            password=master_password,
            salt=salt,
            kdf_type="Argon2",
            length=32,
        )
    
    def encrypt_user_data(self, user_id, data):
        # تشفير بيانات المستخدم
        algo, iv, ciphertext, tag = self.framework.encrypt(
            data.encode('utf-8'),
            self.master_key,
            "AES-GCM"
        )
        
        return {
            'user_id': user_id,
            'algorithm': algo,
            'iv': iv.hex(),
            'ciphertext': ciphertext.hex(),
            'tag': tag.hex()
        }
    
    def decrypt_user_data(self, encrypted_data):
        # فك تشفير بيانات المستخدم
        decrypted = self.framework.decrypt(
            encrypted_data['algorithm'],
            self.master_key,
            bytes.fromhex(encrypted_data['iv']),
            bytes.fromhex(encrypted_data['ciphertext']),
            bytes.fromhex(encrypted_data['tag'])
        )
        
        return decrypted.decode('utf-8')

# الاستخدام
encryptor = UserDataEncryptor("master-password-2024!")
encrypted = encryptor.encrypt_user_data("user_123", "بيانات حساسة")
decrypted = encryptor.decrypt_user_data(encrypted)
```

---

**التالي**: [الميزات المتقدمة](04-advanced-features.md)
