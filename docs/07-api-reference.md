# مرجع API الكامل

## مقدمة

هذا المرجع الشامل لجميع الوحدات والدوال في مكتبة ZyraCrypt.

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

#### `generate_password(length=24, alphabet=None) -> str` (static)

توليد كلمة مرور عشوائية آمنة تشفيريًا (افتراضيًا URL-safe).

#### `generate_key() -> bytes` (static)

توليد مفتاح عشوائي 256-بت (32 بايت).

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

## core_cryptography

### EncryptionFramework

الواجهة الرئيسية للتشفير وفك التشفير.

#### `__init__()`

```python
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
algo, iv, ciphertext, tag = framework.encrypt(
    b"بيانات سرية", 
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
    real_data=b"البيانات الحقيقية السرية",
    fake_data=b"قائمة مشتريات: حليب، خبز، شاي",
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
real = pd.reveal_hidden_layer(combined, key, fake_data_length=len(fake))

# أي عبث يُكتشف:
combined_tampered = combined[:-1] + bytes([combined[-1] ^ 1])
pd.reveal_hidden_layer(combined_tampered, key, len(fake))
# -> ValueError: Hidden layer authentication failed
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
key_manager = KeyManager()
```

**الخصائص:**
- `key_generator`: مولد المفاتيح
- `key_store`: مخزن المفاتيح
- `key_exchange`: تبادل المفاتيح

---

### KeyGenerator

توليد واشتقاق المفاتيح.

#### `derive_key_from_password(password, algorithm="argon2", key_length=32, salt=None)`

اشتقاق مفتاح من كلمة مرور.

**المعاملات:**
- `password` (str): كلمة المرور
- `algorithm` (str): الخوارزمية ("argon2", "scrypt", "pbkdf2")
- `key_length` (int): طول المفتاح بالبايتات
- `salt` (bytes, optional): الملح (يتم توليده تلقائياً)

**القيمة المرجعة:**
- dict: {'key': bytes, 'salt': bytes, 'algorithm': str}

---

### EnhancedKDF

اشتقاق مفاتيح محسّن.

#### `derive_key(password, algorithm, security_profile=SecurityProfile.INTERACTIVE)`

اشتقاق مفتاح مع ملف أمني.

**المعاملات:**
- `password` (str): كلمة المرور
- `algorithm` (KDFAlgorithm): الخوارزمية
- `security_profile` (SecurityProfile): الملف الأمني

**القيمة المرجعة:**
- DerivedKeyMaterial

**الثوابت:**

```python
class KDFAlgorithm(Enum):
    ARGON2ID = "argon2id"
    SCRYPT = "scrypt"
    PBKDF2_SHA256 = "pbkdf2_sha256"
    PBKDF2_SHA512 = "pbkdf2_sha512"
    HKDF = "hkdf"

class SecurityProfile(Enum):
    INTERACTIVE = "interactive"      # للتطبيقات التفاعلية
    MODERATE = "moderate"            # للخوادم
    SENSITIVE = "sensitive"          # للبيانات الحساسة
    PARANOID = "paranoid"           # لأقصى أمان
```

#### `verify_derived_key(password, derived_material)`

التحقق من كلمة المرور.

---

### PasswordValidator

التحقق من قوة كلمات المرور.

#### `validate_password(password, min_length=12)`

التحقق من قوة كلمة المرور.

**القيمة المرجعة:**
```python
{
    'valid': bool,
    'strength': str,  # 'weak', 'fair', 'good', 'strong', 'very_strong'
    'score': int,     # 0-100
    'errors': list
}
```

#### `generate_secure_password(length=16, use_symbols=True, use_numbers=True, use_uppercase=True, use_lowercase=True)`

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
class KeyStorageLevel(Enum):
    STANDARD = "standard"                    # Software-based encryption
    HSM_BACKED = "hsm_backed"                # Hardware Security Module
    FIPS_VALIDATED = "fips_validated"        # FIPS 140-2 Level 3
    QUANTUM_RESISTANT = "quantum_resistant"  # Post-quantum algorithms
```

#### `encrypt_with_wrapped_key(wrapped_key, plaintext)`

تشفير باستخدام مفتاح مغلف.

#### `decrypt_with_wrapped_key(wrapped_key, ciphertext)`

فك تشفير باستخدام مفتاح مغلف.

#### `rotate_key(old_wrapped_key)`

تدوير المفتاح.

**القيمة المرجعة:**
- tuple: (new_key_id, new_wrapped_key)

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

### SecureEnclave

المكان الآمن للحسابات.

#### `__init__(enclave_type=EnclaveType.SOFTWARE_ENCLAVE)`

```python
enclave = SecureEnclave(EnclaveType.SOFTWARE_ENCLAVE)
```

**الثوابت:**

```python
class EnclaveType(Enum):
    SOFTWARE_ENCLAVE = "software"
    HARDWARE_ENCLAVE = "hardware"
    TEE_ENCLAVE = "tee"  # Trusted Execution Environment
```

#### `store_secret(secret_id, secret_data)`

تخزين سر في المكان الآمن.

#### `retrieve_secret(secret_id)`

استرجاع سر.

#### `secure_computation(computation_function, input_secret_id, output_secret_id)`

تنفيذ حساب آمن.

#### `get_attestation()`

الحصول على شهادة المكان الآمن.

#### `clear_secrets()`

مسح جميع الأسرار.

---

### HybridPQCEngine

التشفير الهجين الكمي.

#### `__init__(security_level=SecurityLevel.LEVEL_128)`

```python
engine = HybridPQCEngine(security_level=128)
```

**الثوابت:**

```python
class SecurityLevel(IntEnum):
    LEVEL_128 = 128
    LEVEL_192 = 192
    LEVEL_256 = 256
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

توليد مفاتيح توقيع هجينة.

#### `hybrid_sign(private_keys, message)`

توقيع هجين.

**القيمة المرجعة:**
- HybridSignature

#### `hybrid_verify(public_keys, message, signatures)`

التحقق من التوقيع الهجين.

#### `get_algorithm_info()`

معلومات الخوارزميات.

---

### SideChannelGuard

الحماية من الهجمات الجانبية.

#### `constant_time_compare(a, b)` (static)

مقارنة آمنة بوقت ثابت.

```python
is_equal = SideChannelGuard.constant_time_compare(secret1, secret2)
```

#### `secure_random(length)` (static)

توليد بيانات عشوائية آمنة.

```python
random_bytes = SideChannelGuard.secure_random(32)
```

#### `secure_zero_memory(data)` (static)

مسح آمن من الذاكرة.

```python
SideChannelGuard.secure_zero_memory(sensitive_data)
```

---

## post_quantum_cryptography

### PostQuantumCryptographyUnit

وحدة التشفير الكمي.

#### `generate_keypair_kem(algorithm)`

توليد مفاتيح KEM.

**المعاملات:**
- `algorithm` (str): "Kyber512", "Kyber768", "Kyber1024"

**القيمة المرجعة:**
- tuple: (public_key, private_key)

#### `encapsulate_kem(algorithm, public_key)`

تغليف مفتاح.

**القيمة المرجعة:**
- tuple: (encapsulated_key, shared_secret)

#### `decapsulate_kem(algorithm, private_key, encapsulated_key)`

فك تغليف مفتاح.

**القيمة المرجعة:**
- bytes: shared_secret

#### `generate_keypair_signature(algorithm)`

توليد مفاتيح التوقيع.

**المعاملات:**
- `algorithm` (str): "Dilithium2", "Dilithium3", "Dilithium5"

#### `sign(algorithm, signing_key, message)`

توقيع رسالة.

#### `verify(algorithm, verifying_key, message, signature)`

التحقق من توقيع.

---

## specialized_security

### FileEncryptionManager

إدارة تشفير الملفات.

#### `encrypt_file(input_path, output_path, key)`

تشفير ملف.

#### `decrypt_file(encrypted_path, output_path, key)`

فك تشفير ملف.

---

### SecureSessionManager

إدارة الجلسات الآمنة.

#### `create_session(user_data, expiry_minutes=60)`

إنشاء جلسة.

**القيمة المرجعة:**
- str: session_token

#### `get_session(session_token)`

الحصول على بيانات الجلسة.

#### `delete_session(session_token)`

حذف جلسة.

---

## data_protection

### DataProtectionManager

تجهيز البيانات للتشفير واستعادتها بعد فك التشفير: تحويل الأنواع (str/dict/bytes) إلى bytes، وطبقة تشويش اختيارية (obfuscation) قبل التشفير.

#### `prepare_data_for_encryption(data, obfuscation_key=None) -> tuple[bytes, str]`

تحويل البيانات إلى bytes جاهزة للتشفير، مع وصف نوعها الأصلي لإعادة البناء لاحقًا.

**المعاملات:**
- `data` (str | bytes | dict): البيانات الأصلية
- `obfuscation_key` (bytes, optional): مفتاح تشويش إضافي (XOR) قبل التشفير

**القيمة المرجعة:**
- tuple: (processed_bytes, original_type)

#### `restore_data_after_decryption(processed_data, original_type, obfuscation_key=None)`

إعادة بناء البيانات الأصلية بعد فك التشفير (العكس الدقيق لـ `prepare_data_for_encryption`).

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
@dataclass
class WrappedKey:
    metadata: KeyMetadata
    encrypted_key: bytes
    key_encryption_key_id: str
```

### ThresholdKeypair

```python
@dataclass
class ThresholdKeypair:
    key_id: str
    threshold: int
    total_participants: int
    shares: List[SecretShare]
    public_verification_key: bytes
```

### HybridKeyMaterial

```python
@dataclass
class HybridKeyMaterial:
    classical_shared_secret: bytes
    pq_shared_secret: bytes
    combined_shared_secret: bytes
    algorithm_info: Dict[str, Any]
```

---

**التالي**: [أفضل الممارسات الأمنية](08-security-best-practices.md)
