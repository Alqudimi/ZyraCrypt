# دليل التشفير الأساسي

## مقدمة

يوفر ZyraCrypt مجموعة شاملة من خوارزميات التشفير المتماثل وغير المتماثل. في هذا الدليل، سنتعلم كيفية استخدام الوظائف الأساسية للتشفير.

## التشفير المتماثل (Symmetric Encryption)

التشفير المتماثل يستخدم نفس المفتاح للتشفير وفك التشفير.

### 1. التشفير باستخدام AES-GCM

AES-GCM هو معيار التشفير الأكثر أماناً وشيوعاً:

```python
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework

# إنشاء كائن التشفير
framework = EncryptionFramework()

# المفتاح (يجب أن يكون 32 بايت لـ AES-256)
key = b"ZyraCrypt-Example-Key-32-Bytes!!"  # المفتاح يجب أن يكون 32 بايت بالضبط لـ AES-256

# البيانات للتشفير
plaintext = "رسالة سرية جداً".encode("utf-8")

# التشفير
algorithm, iv, ciphertext, tag = framework.encrypt(
    plaintext, 
    key, 
    "AES-GCM"
)

print(f"الخوارزمية: {algorithm}")
print(f"IV: {iv.hex()}")
print(f"النص المشفر: {ciphertext.hex()}")
print(f"العلامة (Tag): {tag.hex()}")

# فك التشفير
decrypted = framework.decrypt(algorithm, key, iv, ciphertext, tag)
print(f"النص الأصلي: {decrypted.decode('utf-8')}")
```

### 2. التشفير باستخدام ChaCha20-Poly1305

ChaCha20 هو خوارزمية حديثة وسريعة جداً:

```python
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework

framework = EncryptionFramework()

# مفتاح 32 بايت
key = b"ZyraCrypt-Example-Key-32-Bytes!!"  # مفتاح 32 بايت بالضبط لـ ChaCha20-Poly1305
plaintext = "بيانات مهمة للحماية".encode("utf-8")

# التشفير بـ ChaCha20
algorithm, nonce, ciphertext, _ = framework.encrypt(
    plaintext, 
    key, 
    "ChaCha20"
)

# فك التشفير
decrypted = framework.decrypt(algorithm, key, nonce, ciphertext)
print(f"البيانات: {decrypted.decode('utf-8')}")
```

### 3. الاختيار التلقائي للخوارزمية

يمكن للمكتبة اختيار الخوارزمية الأفضل تلقائياً:

```python
# استخدم "auto" للاختيار التلقائي
algorithm, iv, ciphertext, tag = framework.encrypt(
    plaintext, 
    key, 
    "auto"  # الاختيار التلقائي
)

# المكتبة ستختار الأفضل حسب حجم البيانات
```

## التشفير غير المتماثل (Asymmetric Encryption)

يستخدم زوج من المفاتيح: عام وخاص.

### 1. التشفير بـ RSA

```python
from zyracrypt.core_cryptography.asymmetric_encryption import AsymmetricEncryption

# إنشاء كائن التشفير غير المتماثل
asymmetric = AsymmetricEncryption()

# توليد زوج مفاتيح RSA
private_key, public_key = asymmetric.generate_rsa_key_pair(key_size=2048)

# البيانات للتشفير (يجب أن تكون صغيرة لـ RSA)
data = "رسالة قصيرة".encode("utf-8")

# التشفير بالمفتاح العام
ciphertext = asymmetric.encrypt_rsa_oaep(public_key, data)

# فك التشفير بالمفتاح الخاص
decrypted = asymmetric.decrypt_rsa_oaep(private_key, ciphertext)
print(f"البيانات الأصلية: {decrypted.decode('utf-8')}")
```

### 2. التوقيع الرقمي بـ ECDSA

```python
from zyracrypt.core_cryptography.asymmetric_encryption import AsymmetricEncryption

asymmetric = AsymmetricEncryption()

# توليد زوج مفاتيح ECC (منحنى P-256 افتراضيًا)
private_key, public_key = asymmetric.generate_ecc_key_pair()

# الرسالة للتوقيع
message = "وثيقة مهمة تحتاج توقيع".encode("utf-8")

# التوقيع
signature = asymmetric.sign_ecc(private_key, message)
print(f"التوقيع: {signature.hex()}")

# التحقق من التوقيع
is_valid = asymmetric.verify_ecc(public_key, message, signature)
print(f"التوقيع صحيح: {is_valid}")
```

### 3. تبادل المفاتيح بـ ECDH

```python
from zyracrypt.key_management.key_exchange import KeyExchange

key_exchange = KeyExchange()

# الطرف الأول (أليس)
alice_private, alice_public = key_exchange.generate_ecdh_key_pair()

# الطرف الثاني (بوب)
bob_private, bob_public = key_exchange.generate_ecdh_key_pair()

# أليس تحسب المفتاح المشترك
alice_shared = key_exchange.derive_shared_secret_ecdh(
    alice_private, 
    bob_public
)

# بوب يحسب نفس المفتاح المشترك
bob_shared = key_exchange.derive_shared_secret_ecdh(
    bob_private, 
    alice_public
)

# يجب أن يكون المفتاحان متطابقين
print(f"المفاتيح متطابقة: {alice_shared == bob_shared}")
```

## التشفير مع بيانات إضافية مرتبطة (AEAD)

يمكنك إضافة بيانات إضافية غير مشفرة لكن محمية:

```python
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework

framework = EncryptionFramework()

key = b"ZyraCrypt-Example-Key-32-Bytes!!"  # مفتاح 32 بايت بالضبط
plaintext = "محتوى سري".encode("utf-8")
associated_data = "معلومات-هوية-المرسل".encode("utf-8")  # غير مشفرة لكن محمية

# التشفير مع البيانات الإضافية
algorithm, iv, ciphertext, tag = framework.encrypt(
    plaintext, 
    key, 
    "AES-GCM",
    associated_data=associated_data
)

# فك التشفير (يجب تقديم نفس البيانات الإضافية)
decrypted = framework.decrypt(
    algorithm, 
    key, 
    iv, 
    ciphertext, 
    tag,
    associated_data=associated_data
)
```

## أفضل الممارسات

### 1. توليد المفاتيح الآمنة

```python
import os

# استخدم os.urandom لتوليد مفاتيح عشوائية آمنة
key_32_bytes = os.urandom(32)  # لـ AES-256
key_16_bytes = os.urandom(16)  # لـ AES-128
```

### 2. إدارة IV/Nonce

```python
# ⚠️ لا تفعل هذا:
# iv = b"same_iv_always"  # خطأ! لا تعيد استخدام IV

# ✅ افعل هذا:
# كل عملية تشفير تولد IV جديد تلقائياً
```

### 3. حفظ البيانات المشفرة

```python
import json
import base64

# حفظ النتائج
encrypted_data = {
    'algorithm': algorithm,
    'iv': base64.b64encode(iv).decode('utf-8'),
    'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
    'tag': base64.b64encode(tag).decode('utf-8')
}

# حفظ في ملف
with open('encrypted.json', 'w') as f:
    json.dump(encrypted_data, f)

# قراءة من ملف
with open('encrypted.json', 'r') as f:
    loaded_data = json.load(f)
    
# فك التشفير — يجب تقديم نفس البيانات الإضافية المرتبطة بالضبط
associated_data = "معلومات-هوية-المرسل".encode("utf-8")
decrypted = framework.decrypt(
    loaded_data['algorithm'],
    key,
    base64.b64decode(loaded_data['iv']),
    base64.b64decode(loaded_data['ciphertext']),
    base64.b64decode(loaded_data['tag']),
    associated_data=associated_data
)
```

## مقارنة الخوارزميات

| الخوارزمية | السرعة | الأمان | الاستخدام المفضل |
|-----------|--------|--------|------------------|
| AES-256-GCM | سريع جداً | عالي جداً | البيانات الحساسة |
| ChaCha20-Poly1305 | أسرع | عالي جداً | الأجهزة المحمولة |
| RSA-2048 | بطيء | عالي | تشفير المفاتيح |
| ECDSA | سريع | عالي جداً | التوقيعات |

## الأخطاء الشائعة وحلولها

### خطأ: Invalid key size

```python
import os

# ❌ خطأ
key = b"short"  # قصير جداً

# ✅ صحيح
key = os.urandom(32)  # 32 بايت لـ AES-256
```

### خطأ: Invalid tag

```python
# ❌ تعديل البيانات المشفرة يسبب فشل التحقق
ciphertext_modified = ciphertext + b"hack"

# ✅ استخدم البيانات الأصلية دون تعديل
```

## أمثلة متقدمة

### تشفير ملف كامل

```python
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
import os

def encrypt_file(input_path, output_path, key):
    framework = EncryptionFramework()
    
    # قراءة الملف
    with open(input_path, 'rb') as f:
        plaintext = f.read()
    
    # التشفير
    algorithm, iv, ciphertext, tag = framework.encrypt(
        plaintext, key, "AES-GCM"
    )
    
    # حفظ النتائج
    with open(output_path, 'wb') as f:
        # حفظ الميتاداتا أولاً
        f.write(algorithm.encode('utf-8').ljust(20))
        f.write(len(iv).to_bytes(4, 'big'))
        f.write(iv)
        f.write(tag)
        f.write(ciphertext)
    
    print(f"تم تشفير {input_path} إلى {output_path}")

# الاستخدام
key = os.urandom(32)
encrypt_file('document.pdf', 'document.pdf.enc', key)
```

---

**التالي**: [إدارة المفاتيح](03-key-management.md)
