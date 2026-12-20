# دليل البداية والتثبيت

## مرحباً بك في ZyraCrypt 🔒

ZyraCrypt هي مكتبة تشفير متقدمة ومؤسسية مصممة لتوفير أعلى مستويات الأمان في تطبيقات Python. توفر المكتبة مجموعة شاملة من الأدوات التشفيرية الحديثة بما في ذلك التشفير الكمي المستقبلي.

## المتطلبات الأساسية

قبل البدء، تأكد من توفر المتطلبات التالية:

- **Python**: الإصدار 3.10 أو أحدث
- **pip**: مدير الحزم (يأتي مع Python)
- **نظام التشغيل**: Linux, macOS, أو Windows

## التثبيت

### الطريقة الأولى: التثبيت من المصدر

```bash
# استنساخ المستودع
git clone https://github.com/yourusername/zyracrypt.git
cd zyracrypt

# التثبيت في وضع التطوير
pip install -e .
```

### الطريقة الثانية: التثبيت مع أدوات التطوير

```bash
# تثبيت المكتبة مع أدوات الاختبار
pip install -e ".[dev]"
```

## التحقق من التثبيت

بعد التثبيت، يمكنك التحقق من نجاح العملية:

```bash
# افتح Python Shell ثم جرب الاستيراد
python3 -c "from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework; framework = EncryptionFramework(); print('تم التثبيت بنجاح!')"
```

## التبعيات المثبتة تلقائياً

عند تثبيت ZyraCrypt، يتم تثبيت التبعيات الأساسية التالية تلقائياً:

| المكتبة | الإصدار الأدنى | الوصف |
|---------|----------------|--------|
| cryptography | ≥50.0.0 | المكتبة الأساسية للتشفير |
| pynacl | ≥1.5.0 | تشفير حديث (NaCl) |
| argon2-cffi | ≥23.1.0 | تشفير كلمات المرور بـ Argon2 |
| defusedxml | ≥0.7.1 | تحليل XML الآمن |

الميزات الاختيارية تأتي عبر الإضافات (extras) ولا تُثبَّت تلقائياً — منذ
جولة التغليف 2026-12-21 أصبحت `pillow` اختيارية تمامًا (لا يحتاجها سوى
التخفّي LSB في الصور):

| الإضافة | الوصف |
|---------|--------|
| `pip install "zyracrypt[pqc]"` | التشفير الكمي المستقبلي (liboqs) |
| `pip install "zyracrypt[stego]"` | التخفّي LSB في الصور (يجلب pillow) |
| `pip install "zyracrypt[api]"` | واجهة الويب للتشفير الطرف-للطرف (flask) |
| `pip install "zyracrypt[database]"` | دعم قواعد البيانات |
| `pip install "zyracrypt[email]"` | أدوات التحقق من البريد الإلكتروني |
| `pip install "zyracrypt[all]"` | كل الميزات الاختيارية |

## المثال الأول: التشفير البسيط

لنبدأ بمثال بسيط لتشفير وفك تشفير البيانات:

```python
from zyracrypt.core_cryptography.encryption_framework import EncryptionFramework

# إنشاء كائن التشفير
framework = EncryptionFramework()

# المفتاح (32 بايت لـ AES-256)
key = b"ZyraCrypt-Example-Key-32-Bytes!!"  # المفتاح يجب أن يكون 32 بايت بالضبط لـ AES-256

# البيانات المراد تشفيرها
data = "معلومات سرية للغاية".encode("utf-8")

# عملية التشفير
algorithm, iv, ciphertext, tag = framework.encrypt(data, key, "AES-GCM")
print(f"تم التشفير باستخدام: {algorithm}")

# فك التشفير
decrypted = framework.decrypt(algorithm, key, iv, ciphertext, tag)
print(f"البيانات المفككة: {decrypted.decode('utf-8')}")
```

## الخطوات القادمة

الآن بعد أن قمت بتثبيت المكتبة بنجاح، يمكنك:

1. **التعرف على التشفير الأساسي**: اقرأ [دليل التشفير الأساسي](02-basic-encryption.md)
2. **إدارة المفاتيح**: تعلم كيفية إدارة المفاتيح بأمان في [دليل إدارة المفاتيح](03-key-management.md)
3. **الميزات المتقدمة**: استكشف الميزات المتقدمة في [دليل الميزات المتقدمة](04-advanced-features.md)
4. **أمثلة عملية**: شاهد أمثلة كاملة في [دليل الأمثلة](06-examples.md)

## تشغيل الاختبارات

للتحقق من أن كل شيء يعمل بشكل صحيح:

```bash
python test_advanced_features.py
```

يجب أن ترى نتيجة تشير إلى نجاح 6 من 7 اختبارات (85.7%).

## هيكل المشروع

```
zyracrypt/
├── core_cryptography/          # خوارزميات التشفير الأساسية
├── key_management/             # إدارة المفاتيح
├── advanced_features/          # الميزات المتقدمة
├── data_protection/            # حماية البيانات
├── specialized_security/       # الأمان المتخصص
└── post_quantum_cryptography/  # التشفير الكمي
```

## الحصول على المساعدة

إذا واجهت أي مشاكل:

1. راجع [مرجع API الكامل](07-api-reference.md)
2. اطلع على [الأمثلة العملية](06-examples.md)
3. راجع [أفضل الممارسات الأمنية](08-security-best-practices.md)

## ملاحظات مهمة

⚠️ **تحذيرات أمنية:**

- استخدم دائماً مفاتيح عشوائية آمنة بالطول المناسب
- لا تعيد استخدام نفس IV/Nonce مع نفس المفتاح
- احفظ المفاتيح بشكل آمن وقم بتدويرها بانتظام
- حافظ على تحديث المكتبات باستمرار

---

**تم الإنشاء بواسطة Alqudimi Systems**
