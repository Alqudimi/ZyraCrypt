ZyraCrypt — enterprise-grade cryptography, made simple
======================================================

**Language:** English | `العربية <index-ar.html>`_

ZyraCrypt is a comprehensive Python cryptographic library providing advanced
encryption services: symmetric and asymmetric encryption, post-quantum
cryptography, key management, threshold signatures, secure enclaves, and a
one-call beginner API (:class:`~zyracrypt.SimpleCrypt`) that hides every
detail behind a password.

- **Author / maintainer**: Abdulaziz Mohammed Alqudimi
- **License**: MIT
- **Python**: 3.10 – 3.13
- **PyPI**: https://pypi.org/project/zyracrypt/
- **Source**: https://github.com/Alqudimi/ZyraCrypt

|badge_version| |badge_python| |badge_ci|

.. |badge_version| image:: https://img.shields.io/pypi/v/zyracrypt
   :alt: PyPI version
.. |badge_python| image:: https://img.shields.io/pypi/pyversions/zyracrypt
   :alt: Python versions
.. |badge_ci| image:: https://img.shields.io/github/actions/workflow/status/Alqudimi/ZyraCrypt/ci.yml?branch=main&label=CI
   :alt: CI status

Installation
------------

.. code-block:: bash

   pip install --upgrade zyracrypt

Quick start — the easy way (SimpleCrypt)
----------------------------------------

One password, three calls. The container format is self-describing and
carries its own random salt and nonce for every message.

.. code-block:: python

   from zyracrypt import SimpleCrypt

   crypt = SimpleCrypt("my-very-strong-password")

   # Text (armored as base64 — safe to store anywhere)
   blob = crypt.encrypt_text("Top secret message")
   assert crypt.decrypt_text(blob) == "Top secret message"

   # Raw bytes
   data = crypt.encrypt_bytes(b"\x00\x01\x02")
   assert crypt.decrypt_bytes(data) == b"\x00\x01\x02"

   # Files (original is left untouched; result gets a .zc suffix)
   crypt.encrypt_file("report.pdf")       # -> report.pdf.zc
   crypt.decrypt_file("report.pdf.zc")    # -> report.pdf

Wrong password? Tampered data? You get a clear exception — never silent
garbage (:class:`~zyracrypt.simple.WrongPasswordError`,
:class:`~zyracrypt.simple.CorruptedDataError`).

Quick start — the classic way (EncryptionFramework)
---------------------------------------------------

You control the key, the algorithm, and the associated data:

.. code-block:: python

   from zyracrypt import EncryptionFramework

   framework = EncryptionFramework()
   key = b"your-32-byte-key-here-for-aes256"   # 32 bytes = AES-256
   payload = b"Sensitive information"

   algo, iv, ciphertext, tag = framework.encrypt(payload, key, "AES-GCM")
   recovered = framework.decrypt(algo, key, iv, ciphertext, tag)
   assert recovered == payload

What is inside
--------------

* **core_cryptography** — :class:`~zyracrypt.EncryptionFramework`,
  algorithm agility with versioned envelopes, streaming encryption,
  asymmetric encryption, plausible deniability.
* **key_management** — KDFs (Argon2id / scrypt / PBKDF2), key generators,
  secure key stores, key exchange, envelope encryption with KMS providers.
* **data_protection** — compression, obfuscation, secure memory handling,
  data-type management.
* **advanced_features** — post-quantum hybrids, IBE, secure enclaves and
  MPC, threshold signatures and multisig, side-channel protection,
  security hardening, group end-to-end encryption (with an optional Flask
  REST API), blockchain helpers.
* **post_quantum_cryptography** — Kyber KEM and Dilithium signatures.
* **specialized_security** — file encryption manager, secure deletion,
  secure sessions, steganography.

Guides, deployment notes, troubleshooting and the CLI manual live in the
`markdown documentation <https://github.com/Alqudimi/ZyraCrypt/tree/main/docs>`_
inside the repository (``docs/00`` through ``docs/18``); the machine-generated
reference for every public class and function is the :doc:`API reference <api>`.

.. toctree::
   :maxdepth: 2
   :caption: Reference

   api

.. toctree::
   :maxdepth: 1
   :caption: العربية

   index-ar

Indices and tables
------------------

* :ref:`genindex`
* :ref:`modindex`
* :ref:`search`
