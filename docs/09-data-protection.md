# دليل حماية البيانات والمعالجة الآمنة

## مقدمة

يوفر ZyraCrypt مجموعة شاملة من أدوات حماية البيانات التي تشمل الضغط، الإخفاء، المعالجة الآمنة للذاكرة، وإدارة أنواع البيانات المختلفة.

## وحدة الضغط (CompressionUnit)

### الوظائف الأساسية

```python
from zyracrypt.data_protection.compression_unit import CompressionUnit

# إنشاء وحدة الضغط
compressor = CompressionUnit()

# البيانات الأصلية
data = ("بيانات كبيرة جداً تحتاج للضغط ".encode("utf-8")) * 100

print(f"حجم البيانات الأصلية: {len(data)} بايت")

# ضغط البيانات
compressed_data = compressor.compress_data(data)
print(f"حجم البيانات المضغوطة: {len(compressed_data)} بايت")
print(f"نسبة الضغط: {(1 - len(compressed_data)/len(data)) * 100:.1f}%")

# فك الضغط
decompressed_data = compressor.decompress_data(compressed_data)
print(f"البيانات متطابقة: {data == decompressed_data}")
```

### مستويات الضغط

```python
# الوحدة تستخدم zlib بمستوى داخلي واحد — الضغط حتمي ومتكرر
compressed_again = compressor.compress_data(data)

# الحتمية: نفس الدخل يعطي نفس الخرج دائمًا
print(f"ضغط حتمي: {compressed_again == compressor.compress_data(data)}")

# دورة كاملة بلا فقد
assert compressor.decompress_data(compressed_again) == data
print(f"دورة الضغط/فك الضغط كاملة بلا فقد: {len(data)} بايت ← {len(compressed_again)} بايت ← {len(data)} بايت")
```

## وحدة الإخفاء (DataObfuscationUnit)

### الإخفاء باستخدام XOR

```python
from zyracrypt.data_protection.data_obfuscation_unit import DataObfuscationUnit

# إنشاء وحدة الإخفاء
obfuscator = DataObfuscationUnit()

# البيانات الأصلية
plaintext = "معلومات حساسة تحتاج للإخفاء".encode("utf-8")

# مفتاح الإخفاء (يجب أن يكون عشوائي)
import os
obfuscation_key = os.urandom(32)

# إخفاء البيانات
obfuscated = obfuscator.obfuscate_data(plaintext, obfuscation_key)
print(f"البيانات المخفية: {obfuscated.hex()[:60]}...")

# إلغاء الإخفاء
revealed = obfuscator.deobfuscate_data(obfuscated, obfuscation_key)
print(f"البيانات الأصلية: {revealed.decode('utf-8')}")
```

### الجمع بين الإخفاء والتشفير

```python
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework

framework = EncryptionFramework()
obfuscator = DataObfuscationUnit()

# البيانات الحساسة
sensitive_data = "بيانات سرية للغاية".encode("utf-8")

# الطبقة الأولى: الإخفاء
obfuscation_key = os.urandom(32)
obfuscated_data = obfuscator.obfuscate_data(sensitive_data, obfuscation_key)

# الطبقة الثانية: التشفير
encryption_key = os.urandom(32)
algo, iv, ciphertext, tag = framework.encrypt(
    obfuscated_data, 
    encryption_key, 
    "AES-GCM"
)

print("تم تطبيق طبقتين من الحماية:")
print(f"  1. إخفاء XOR")
print(f"  2. تشفير AES-GCM")

# فك الحماية بالترتيب العكسي
decrypted = framework.decrypt(algo, encryption_key, iv, ciphertext, tag)
original = obfuscator.deobfuscate_data(decrypted, obfuscation_key)

print(f"البيانات الأصلية: {original.decode('utf-8')}")
```

## مدير حماية البيانات (DataProtectionManager)

### المعالجة الشاملة للبيانات

```python
from zyracrypt.data_protection.data_protection_manager import DataProtectionManager
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
import os

# إنشاء مدير حماية البيانات
protection_manager = DataProtectionManager()
framework = EncryptionFramework()

# البيانات المعقدة
data = {
    'user_id': '12345',
    'name': 'أحمد محمد',
    'email': 'ahmad@example.com',
    'balance': 10000.50,
    'transactions': [
        {'id': 1, 'amount': 500},
        {'id': 2, 'amount': 1500}
    ]
}

# 1) التحضير: تسلسل + ضغط + إخفاء — يعيد البايتات ونوعها الأصلي
obfuscation_key = os.urandom(32)
prepared_data, original_type = protection_manager.prepare_data_for_encryption(
    data, obfuscation_key
)
print(f"النوع الأصلي: {original_type}")
print(f"البيانات المحضّرة: {len(prepared_data)} بايت")

# 2) التشفير فوق المحضّر
encryption_key = os.urandom(32)
algo, iv, ciphertext, tag = framework.encrypt(prepared_data, encryption_key, "AES-GCM")

# 3) فك التشفير ثم الاستعادة (فك الإخفاء + فك الضغط + فك التسلسل)
decrypted = framework.decrypt(algo, encryption_key, iv, ciphertext, tag)
recovered_data = protection_manager.restore_data_after_decryption(
    decrypted, original_type, obfuscation_key
)

print(f"البيانات متطابقة: {data == recovered_data}")
```

### خطوات المعالجة

```python
import json
import os

# 1. التسلسل (Serialization)
serialized = json.dumps(data).encode('utf-8')
print(f"1. التسلسل: {len(serialized)} بايت")

# 2. الضغط
compressed = protection_manager.compression_unit.compress_data(serialized)
print(f"2. الضغط: {len(compressed)} بايت ({(1-len(compressed)/len(serialized))*100:.1f}% توفير)")

# 3. الإخفاء
obfuscation_key = os.urandom(32)
obfuscated = protection_manager.data_obfuscation_unit.obfuscate_data(compressed, obfuscation_key)
print(f"3. الإخفاء: {len(obfuscated)} بايت")

# 4. التشفير
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
framework = EncryptionFramework()
encryption_key = os.urandom(32)
algo, iv, ciphertext, tag = framework.encrypt(obfuscated, encryption_key, "AES-GCM")
print(f"4. التشفير: {len(ciphertext)} بايت")
```

## مدير أنواع البيانات (DataTypeManager)

### اكتشاف وتحويل أنواع البيانات

```python
from zyracrypt.data_protection.data_type_manager import DataTypeManager

type_manager = DataTypeManager()

# اكتشاف نوع البيانات
text_data = "نص عادي"
binary_data = b"\x00\x01\x02\x03"
json_data = '{"key": "value"}'
xml_data = '<root><item>data</item></root>'

print(f"نص: {type_manager.detect_data_type(text_data.encode('utf-8'))}")
print(f"ثنائي: {type_manager.detect_data_type(binary_data)}")
print(f"JSON: {type_manager.detect_data_type(json_data.encode('utf-8'))}")
print(f"XML: {type_manager.detect_data_type(xml_data.encode('utf-8'))}")
```

### التسلسل وفك التسلسل

```python
# تسلسل الأنواع المدعومة: str وbytes وdict وXML — استخدم get_type_name لاسم النوع
from xml.etree.ElementTree import Element, SubElement  # nosec B405 — بناء كائن فقط

xml_root = Element('data')
SubElement(xml_root, 'value').text = 'test'

data_types = {
    'string': 'مرحباً بالعالم',
    'bytes': b'\xDE\xAD\xBE\xEF',
    'dict': {'name': 'أحمد', 'age': 30},
    'xml': xml_root,
}

for name, data in data_types.items():
    original_type = type_manager.get_type_name(data)
    # تسلسل
    serialized = type_manager.serialize(data)
    print(f"\n{name} ({original_type}):")
    print(f"  مسلسل: {serialized[:50]}...")
    
    # فك التسلسل
    deserialized = type_manager.deserialize(serialized, original_type)
    print(f"  متطابق: {data == deserialized}")

# الأنواع غير المدعومة (مثل list) ترفع TypeError — التقطها صراحةً
try:
    type_manager.serialize([1, 2, 3])
except TypeError as exc:
    print(f"\nlist غير مدعوم كما هو متوقع: {exc}")
```

## المعالجة الآمنة للذاكرة (SecureMemoryHandling)

### مسح البيانات الحساسة

```python
from zyracrypt.data_protection.secure_memory_handling import SecureMemoryHandling

memory_handler = SecureMemoryHandling()

# بيانات حساسة في الذاكرة
password = bytearray("كلمة-مرور-سرية-جداً".encode("utf-8"))
api_key = bytearray(b"sk_live_1234567890abcdef")
encryption_key = bytearray(os.urandom(32))

print("قبل المسح:")
print(f"  كلمة المرور: {password}")
print(f"  مفتاح API: {api_key}")
print(f"  مفتاح التشفير: {encryption_key.hex()[:40]}...")

# استخدام البيانات...
# ...

# مسح آمن من الذاكرة
memory_handler.zeroize_data(password)
memory_handler.zeroize_data(api_key)
memory_handler.zeroize_data(encryption_key)

print("\nبعد المسح:")
print(f"  كلمة المرور: {password}")
print(f"  مفتاح API: {api_key}")
print(f"  مفتاح التشفير: {encryption_key.hex()}")

# التحقق من المسح الكامل
assert all(b == 0 for b in password), "لم يتم مسح كلمة المرور بالكامل!"
assert all(b == 0 for b in api_key), "لم يتم مسح مفتاح API بالكامل!"
assert all(b == 0 for b in encryption_key), "لم يتم مسح مفتاح التشفير بالكامل!"

print("\n✓ تم مسح جميع البيانات الحساسة من الذاكرة")
```

### استخدام مدير السياق

```python
from zyracrypt.data_protection.secure_memory_handling import SecureMemoryHandling

class SecureDataContext:
    def __init__(self, data):
        self.data = bytearray(data)
        self.handler = SecureMemoryHandling()
    
    def __enter__(self):
        return self.data
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.handler.zeroize_data(self.data)
        print("✓ تم مسح البيانات تلقائياً")

# الاستخدام
with SecureDataContext("معلومات سرية".encode("utf-8")) as secure_data:
    print(f"داخل السياق: {secure_data}")
    # ... استخدم البيانات

print(f"خارج السياق: {secure_data}")  # تم المسح
```

## حالات الاستخدام العملية

### 1. حماية ملفات التكوين

```python
from zyracrypt.data_protection.data_protection_manager import DataProtectionManager
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
from zyracrypt.key_management.key_generator import KeyGenerator
import os
import json

# ملف تكوين حساس
config = {
    'database': {
        'host': 'db.example.com',
        'port': 5432,
        'username': 'admin',
        'password': 'super_secret_password',
        'database': 'production_db'
    },
    'api_keys': {
        'stripe': 'sk_live_xxxxxxxxxxxxxxxx',
    },
}

# اشتقاق مفتاح من كلمة مرور (ملح عشوائي يُحفظ مع الملف المحمي)
protection_manager = DataProtectionManager()
master_password = "Config-Master-2024!".encode("utf-8")
salt = os.urandom(16)
key_gen = KeyGenerator()
encryption_key = key_gen.derive_key_argon2(master_password, salt, length=32)

# حفظ التكوين المحمي: تحضير (تسلسل+ضغط+إخفاء) ثم تشفير
obfuscation_key = os.urandom(32)
prepared, original_type = protection_manager.prepare_data_for_encryption(
    config, obfuscation_key
)
algo, iv, ciphertext, tag = EncryptionFramework().encrypt(
    prepared, encryption_key, "AES-GCM"
)

protected_file = {
    'salt': salt.hex(),
    'obfuscation_key': obfuscation_key.hex(),
    'original_type': original_type,
    'algo': algo, 'iv': iv.hex(),
    'ciphertext': ciphertext.hex(), 'tag': tag.hex(),
}
with open('config.protected', 'w') as f:
    json.dump(protected_file, f)

print("✓ تم حفظ ملف التكوين المحمي")

# قراءة التكوين: فك التشفير ثم الاستعادة
with open('config.protected') as f:
    loaded = json.load(f)

enc_key2 = key_gen.derive_key_argon2(
    master_password, bytes.fromhex(loaded['salt']), length=32
)
prepared2 = EncryptionFramework().decrypt(
    loaded['algo'], enc_key2,
    bytes.fromhex(loaded['iv']),
    bytes.fromhex(loaded['ciphertext']),
    bytes.fromhex(loaded['tag']),
)
recovered_config = protection_manager.restore_data_after_decryption(
    prepared2, loaded['original_type'], bytes.fromhex(loaded['obfuscation_key'])
)

print(f"✓ تم استرجاع التكوين: {recovered_config['database']['host']}")
```

### 2. معالجة آمنة لبيانات المستخدمين

```python
from zyracrypt.data_protection.data_protection_manager import DataProtectionManager
from zyracrypt.data_protection.secure_memory_handling import SecureMemoryHandling

class SecureUserDataProcessor:
    def __init__(self, encryption_key):
        self.protection_manager = DataProtectionManager()
        self.memory_handler = SecureMemoryHandling()
        self.encryption_key = bytearray(encryption_key)
    
    def process_sensitive_data(self, user_data):
        """معالجة بيانات المستخدم بشكل آمن"""
        try:
            # تحضير البيانات: تسلسل + ضغط + إخفاء (قبل تشفيرها والتخزين)
            protected, original_type = self.protection_manager.prepare_data_for_encryption(
                user_data,
                bytes(self.encryption_key),
            )
            
            # حفظ في قاعدة البيانات (مع نوعها الأصلي للاستعادة لاحقًا)
            self.save_to_database(protected, original_type)
            
            return True
        finally:
            # مسح البيانات الحساسة من الذاكرة
            if isinstance(user_data.get('password'), str):
                pwd_bytes = bytearray(user_data['password'].encode('utf-8'))
                self.memory_handler.zeroize_data(pwd_bytes)
    
    def save_to_database(self, data, original_type):
        # حفظ في قاعدة البيانات
        pass
    
    def __del__(self):
        # مسح مفتاح التشفير عند حذف الكائن
        self.memory_handler.zeroize_data(self.encryption_key)

# الاستخدام
key = os.urandom(32)
processor = SecureUserDataProcessor(key)

user_data = {
    'username': 'ahmad',
    'email': 'ahmad@example.com',
    'password': 'user_password_123',
    'credit_card': '1234-5678-9012-3456'
}

processor.process_sensitive_data(user_data)
print("✓ تم معالجة بيانات المستخدم بأمان")
```

### 3. نظام تخزين آمن متعدد الطبقات

```python
from zyracrypt.data_protection.data_protection_manager import DataProtectionManager
from zyracrypt.data_protection.compression_unit import CompressionUnit
from zyracrypt.data_protection.data_obfuscation_unit import DataObfuscationUnit
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework
import os

class MultiLayerSecureStorage:
    def __init__(self):
        self.compressor = CompressionUnit()
        self.obfuscator = DataObfuscationUnit()
        self.framework = EncryptionFramework()
    
    def store(self, data, encryption_key, obfuscation_key):
        """تخزين بيانات مع حماية متعددة الطبقات"""
        # الطبقة 1: ضغط
        compressed = self.compressor.compress_data(data)
        print(f"✓ الضغط: {len(data)} → {len(compressed)} بايت")
        
        # الطبقة 2: إخفاء
        obfuscated = self.obfuscator.obfuscate_data(compressed, obfuscation_key)
        print(f"✓ الإخفاء: تطبيق XOR")
        
        # الطبقة 3: تشفير
        algo, iv, ciphertext, tag = self.framework.encrypt(
            obfuscated,
            encryption_key,
            "AES-GCM"
        )
        print(f"✓ التشفير: {algo}")
        
        return {
            'algorithm': algo,
            'iv': iv,
            'ciphertext': ciphertext,
            'tag': tag
        }
    
    def retrieve(self, protected_data, encryption_key, obfuscation_key):
        """استرجاع البيانات المحمية"""
        # فك الطبقة 3: التشفير
        obfuscated = self.framework.decrypt(
            protected_data['algorithm'],
            encryption_key,
            protected_data['iv'],
            protected_data['ciphertext'],
            protected_data['tag']
        )
        print(f"✓ فك التشفير")
        
        # فك الطبقة 2: الإخفاء
        compressed = self.obfuscator.deobfuscate_data(obfuscated, obfuscation_key)
        print(f"✓ فك الإخفاء")
        
        # فك الطبقة 1: الضغط
        data = self.compressor.decompress_data(compressed)
        print(f"✓ فك الضغط: {len(data)} بايت")
        
        return data

# الاستخدام
storage = MultiLayerSecureStorage()

# بيانات كبيرة
large_data = "بيانات مهمة جداً تحتاج لحماية قصوى ".encode("utf-8") * 1000

# مفاتيح
encryption_key = os.urandom(32)
obfuscation_key = os.urandom(32)

print("تخزين البيانات:")
protected = storage.store(large_data, encryption_key, obfuscation_key)

print("\nاسترجاع البيانات:")
retrieved = storage.retrieve(protected, encryption_key, obfuscation_key)

print(f"\nالنتيجة: البيانات متطابقة = {large_data == retrieved}")
```

## أفضل الممارسات

### ✅ افعل هذا

```python
# 1. استخدم الضغط قبل التشفير
from zyracrypt.data_protection.compression_unit import CompressionUnit

compressor = CompressionUnit()
data = "بيانات كبيرة...".encode("utf-8") * 100
compressed = compressor.compress_data(data)   # أصغر حجماً

# 2. امسح البيانات الحساسة من الذاكرة
from zyracrypt.data_protection.secure_memory_handling import SecureMemoryHandling

memory_handler = SecureMemoryHandling()
sensitive = bytearray("سري".encode("utf-8"))
# ... استخدام
memory_handler.zeroize_data(sensitive)

# 3. استخدم طبقات حماية متعددة للبيانات الحساسة جداً (انظر مثال MultiLayerSecureStorage أعلاه)
```

### ❌ لا تفعل هذا

```python
# ❌ لا تضغط بيانات عشوائية (لن تنضغط)
random_data = os.urandom(1024)
compressed = compressor.compress_data(random_data)  # نفس الحجم تقريبًا!

# ❌ لا تترك بيانات حساسة في الذاكرة
password = "كلمة-مرور"  # سيبقى في الذاكرة!

# ❌ لا تستخدم نفس مفتاح الإخفاء لكل البيانات
obfuscation_key = b"same_key"  # خطير!
```

## الخلاصة

وحدات حماية البيانات في ZyraCrypt توفر:
- **الضغط**: تقليل حجم البيانات قبل التشفير
- **الإخفاء**: طبقة إضافية من الحماية
- **إدارة الأنواع**: معالجة سلسة لأنواع البيانات المختلفة
- **الأمان في الذاكرة**: مسح آمن للبيانات الحساسة

استخدم هذه الأدوات معاً لبناء نظام حماية بيانات قوي ومتعدد الطبقات.

---

**التالي**: [الأمان المتخصص](10-specialized-security.md)
