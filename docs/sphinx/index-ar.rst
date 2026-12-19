.. raw:: html

   <div dir="rtl" lang="ar">

ZyraCrypt — تشفير بمستوى المؤسسات، ببساطة
=========================================

**اللغة:** العربية | `English <index.html>`_

ZyraCrypt مكتبة تشفير بايثون شاملة توفّر خدمات تشفير متقدمة: التشفير المتماثل
وغير المتماثل، التشفير ما بعد الكمّومي، إدارة المفاتيح، التوقيعات العتبية،
المناطق الآمنة، وواجهة مبسّطة بنداء واحد (:class:`~zyracrypt.SimpleCrypt`)
تخفي كل التفاصيل خلف كلمة مرور واحدة.

- **المؤلف / المشرف**: عبدالعزيز محمد القديمي
- **الرخصة**: MIT
- **بايثون**: 3.10 – 3.13
- **PyPI**: https://pypi.org/project/zyracrypt/
- **المصدر**: https://github.com/Alqudimi/ZyraCrypt

|badge_version| |badge_python| |badge_ci|

.. |badge_version| image:: https://img.shields.io/pypi/v/zyracrypt
   :alt: إصدار PyPI
.. |badge_python| image:: https://img.shields.io/pypi/pyversions/zyracrypt
   :alt: إصدارات بايثون
.. |badge_ci| image:: https://img.shields.io/github/actions/workflow/status/Alqudimi/ZyraCrypt/ci.yml?branch=main&label=CI
   :alt: حالة CI

التثبيت
-------

.. code-block:: bash

   pip install --upgrade zyracrypt

بداية سريعة — الطريقة السهلة (SimpleCrypt)
------------------------------------------

كلمة مرور واحدة وثلاثة نداءات. صيغة الحاوية تصف نفسها وتحمل ملحًا ورقمًا
عشوائيين جديدين لكل رسالة.

.. code-block:: python

   from zyracrypt import SimpleCrypt

   crypt = SimpleCrypt("كلمة-مرور-قوية-جدا")

   # نص (يُدرع بـ base64 — آمن للتخزين في أي مكان)
   blob = crypt.encrypt_text("رسالة سرية للغاية")
   assert crypt.decrypt_text(blob) == "رسالة سرية للغاية"

   # بايتات خام
   data = crypt.encrypt_bytes(b"\x00\x01\x02")
   assert crypt.decrypt_bytes(data) == b"\x00\x01\x02"

   # ملفات (الأصل لا يُمس؛ الناتج يحمل لاحقة .zc)
   crypt.encrypt_file("report.pdf")       # -> report.pdf.zc
   crypt.decrypt_file("report.pdf.zc")    # -> report.pdf

كلمة مرور خاطئة؟ بيانات عبث بها؟ تحصل على استثناء واضح — أبدًا لا بيانات
مشوّهة بصمت (:class:`~zyracrypt.simple.WrongPasswordError`,
:class:`~zyracrypt.simple.CorruptedDataError`).

بداية سريعة — الطريقة الكلاسيكية (EncryptionFramework)
------------------------------------------------------

أنت تتحكم بالمفتاح وبالخوارزمية وبالبيانات المرتبطة:

.. code-block:: python

   from zyracrypt import EncryptionFramework

   framework = EncryptionFramework()
   key = b"your-32-byte-key-here-for-aes256"   # 32 بايت = AES-256
   payload = b"Sensitive information"

   algo, iv, ciphertext, tag = framework.encrypt(payload, key, "AES-GCM")
   recovered = framework.decrypt(algo, key, iv, ciphertext, tag)
   assert recovered == payload

تشخيص البيئة
------------

تأكد أن تثبيتك سليم بأمر واحد (الإصدارات، الخوارزميات الخلفية، OpenSSL،
liboqs، واختبارات ذاتية حقيقية للتشفير):

.. code-block:: bash

   zyracrypt doctor

ماذا يوجد بالداخل
-----------------

* **core_cryptography** — :class:`~zyracrypt.EncryptionFramework`، مرونة
  الخوارزميات مع أغلفة مُصنّرة بالإصدارات، التشفير الانسيابي، التشفير غير
  المتماثل، الإنكار المعقول.
* **key_management** — دوال اشتقاق المفاتيح (Argon2id / scrypt / PBKDF2)،
  مولّدات المفاتيح، مخازن المفاتيح الآمنة، تبادل المفاتيح، التشفير المغلَّف
  مع مزوّدي KMS.
* **data_protection** — الضغط، التخفّي، التعامل الآمن مع الذاكرة، إدارة
  أنواع البيانات.
* **advanced_features** — الهجينة ما بعد الكمّومية، IBE، المناطق الآمنة
  وMPC، التوقيعات العتبية والتوقيع المتعدد، الحماية من القنوات الجانبية،
  التحصين الأمني، تشفير المجموعات طرف-إلى-طرف (مع REST API اختياري عبر
  Flask)، وأدوات البلوكتشين.
* **post_quantum_cryptography** — Kyber KEM وتوقيعات Dilithium.
* **specialized_security** — مدير تشفير الملفات، الحذف الآمن، الجلسات
  الآمنة، التخفّي داخل الصور.

الأدلة بالعربية
---------------

* «الدليل الشامل» (GUIDE_AR.md) و«دليل CLI» (docs/16-cli-guide-ar.md)
  و«دليل SimpleCrypt» (docs/17-simplecrypt-guide-ar.md) و«خارطة الطريق»
  (docs/ROADMAP-ar.md) كلها في مجلد `docs بالمستودع
  <https://github.com/Alqudimi/ZyraCrypt/tree/main/docs>`_.
* ملف README بالعربية: `README_AR.md
  <https://github.com/Alqudimi/ZyraCrypt/blob/main/README_AR.md>`_.

المرجع البرمجي الكامل لكل صنف ودالة عامة هو صفحة `المرجع البرمجي
<api.html>`_ (بالإنجليزية).

.. raw:: html

   </div>
