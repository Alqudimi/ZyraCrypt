"""Group End-to-End Encryption Module.

يوفر تشفير من طرف إلى طرف للمحادثات الجماعية مشابه لما يستخدمه تيليجرام وواتساب
"""

import json
import os
import time
from typing import cast

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..core_cryptography.encryption_framework import EncryptionFramework
from ..key_management.key_manager import KeyManager

# HKDF ``info`` binding for the ECIES group-key wrap so derived wrap keys can
# never collide with keys derived for other purposes.
_GROUP_KEY_WRAP_INFO = b"zyracrypt group-key wrap v1"


class GroupE2EEncryption:
    """نظام تشفير المجموعات من طرف إلى طرف.

    يستخدم مفاتيح مشتركة للمجموعة مع إدارة آمنة للأعضاء
    """

    def __init__(self, key_manager: KeyManager, encryption_framework: EncryptionFramework) -> None:
        """Initialize group end-to-end encryption.

        Args:
            key_manager: KeyManager used to generate and store group keys.
            encryption_framework: EncryptionFramework used for message encryption.
        """
        self.key_manager = key_manager
        self.encryption_framework = encryption_framework
        self.groups: dict[str, dict] = {}  # معلومات المجموعات
        self.member_keys: dict[str, dict] = {}  # مفاتيح الأعضاء

    def create_group(self, group_id: str, creator_id: str, creator_public_key) -> dict:
        """إنشاء مجموعة جديدة مع تشفير من طرف إلى طرف."""
        # إنشاء مفتاح المجموعة الرئيسي
        group_master_key = os.urandom(32)  # 256-bit key

        # إنشاء معرف فريد للمجموعة
        group_info = {
            "group_id": group_id,
            "creator_id": creator_id,
            "created_at": time.time(),
            "members": {creator_id: {"joined_at": time.time(), "public_key": creator_public_key}},
            "group_master_key": group_master_key,
            "key_version": 1,
            "message_counter": 0,
        }

        self.groups[group_id] = group_info

        return {"group_id": group_id, "status": "created", "member_count": 1, "key_version": 1}

    def add_member_to_group(
        self, group_id: str, new_member_id: str, new_member_public_key, inviter_id: str
    ) -> dict:
        """إضافة عضو جديد إلى المجموعة."""
        if group_id not in self.groups:
            raise ValueError(f"المجموعة {group_id} غير موجودة")

        group = self.groups[group_id]

        # التحقق من أن المدعو موجود في المجموعة
        if inviter_id not in group["members"]:
            raise ValueError("المدعو ليس عضواً في المجموعة")

        # إضافة العضو الجديد
        group["members"][new_member_id] = {
            "joined_at": time.time(),
            "public_key": new_member_public_key,
            "invited_by": inviter_id,
        }

        # تحديث إصدار المفتاح (اختياري - للأمان الإضافي)
        # في التطبيقات الحقيقية، قد نرغب في تجديد مفتاح المجموعة عند إضافة أعضاء جدد

        return {
            "group_id": group_id,
            "new_member_id": new_member_id,
            "status": "added",
            "member_count": len(group["members"]),
        }

    def remove_member_from_group(self, group_id: str, member_id: str, remover_id: str) -> dict:
        """إزالة عضو من المجموعة وتجديد مفتاح المجموعة للأمان."""
        if group_id not in self.groups:
            raise ValueError(f"المجموعة {group_id} غير موجودة")

        group = self.groups[group_id]

        # التحقق من الصلاحيات
        if remover_id not in group["members"]:
            raise ValueError("المُزيل ليس عضواً في المجموعة")

        if member_id not in group["members"]:
            raise ValueError("العضو المراد إزالته ليس في المجموعة")

        # إزالة العضو
        del group["members"][member_id]

        # تجديد مفتاح المجموعة للأمان (Forward Secrecy)
        group["group_master_key"] = os.urandom(32)
        group["key_version"] += 1

        return {
            "group_id": group_id,
            "removed_member_id": member_id,
            "status": "removed",
            "member_count": len(group["members"]),
            "new_key_version": group["key_version"],
        }

    def encrypt_group_message(self, group_id: str, sender_id: str, message: bytes) -> dict:
        """تشفير رسالة للمجموعة."""
        if group_id not in self.groups:
            raise ValueError(f"المجموعة {group_id} غير موجودة")

        group = self.groups[group_id]

        if sender_id not in group["members"]:
            raise ValueError("المرسل ليس عضواً في المجموعة")

        # استخدام مفتاح المجموعة الرئيسي
        group_key = group["group_master_key"]

        # إنشاء مفتاح فريد للرسالة باستخدام HKDF
        message_counter = group["message_counter"]
        group["message_counter"] += 1

        # اشتقاق مفتاح الرسالة
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=f"group_{group_id}_msg_{message_counter}".encode(),
            backend=default_backend(),
        )
        message_key = hkdf.derive(group_key)

        # تشفير الرسالة باستخدام AES-GCM
        iv, ciphertext, tag = self.encryption_framework.symmetric_enc.encrypt_aes_gcm(
            message_key, message
        )

        encrypted_message = {
            "group_id": group_id,
            "sender_id": sender_id,
            "message_counter": message_counter,
            "key_version": group["key_version"],
            "iv": iv,
            "ciphertext": ciphertext,
            "tag": tag,
            "timestamp": time.time(),
        }

        return encrypted_message

    def decrypt_group_message(self, encrypted_message: dict, recipient_id: str) -> bytes:
        """فك تشفير رسالة المجموعة."""
        group_id = encrypted_message["group_id"]

        if group_id not in self.groups:
            raise ValueError(f"المجموعة {group_id} غير موجودة")

        group = self.groups[group_id]

        if recipient_id not in group["members"]:
            raise ValueError("المستقبل ليس عضواً في المجموعة")

        # التحقق من إصدار المفتاح
        if encrypted_message["key_version"] != group["key_version"]:
            raise ValueError("إصدار مفتاح الرسالة لا يتطابق مع إصدار مفتاح المجموعة الحالي")

        # استخدام مفتاح المجموعة الرئيسي
        group_key = group["group_master_key"]

        # اشتقاق مفتاح الرسالة
        message_counter = encrypted_message["message_counter"]
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=f"group_{group_id}_msg_{message_counter}".encode(),
            backend=default_backend(),
        )
        message_key = hkdf.derive(group_key)

        # فك تشفير الرسالة
        plaintext = self.encryption_framework.symmetric_enc.decrypt_aes_gcm(
            message_key,
            encrypted_message["iv"],
            encrypted_message["ciphertext"],
            encrypted_message["tag"],
        )

        return plaintext

    def get_group_info(self, group_id: str) -> dict:
        """الحصول على معلومات المجموعة."""
        if group_id not in self.groups:
            raise ValueError(f"المجموعة {group_id} غير موجودة")

        group = self.groups[group_id]

        return {
            "group_id": group_id,
            "creator_id": group["creator_id"],
            "created_at": group["created_at"],
            "member_count": len(group["members"]),
            "members": list(group["members"].keys()),
            "key_version": group["key_version"],
            "message_counter": group["message_counter"],
        }

    def export_group_key_for_member(self, group_id: str, member_id: str, member_public_key) -> dict:
        """Export the current group master key wrapped for one member.

        The payload (group master key, key version, group id) is sealed with
        AES-256-GCM under a fresh wrap key. The wrap key itself reaches the
        member through real public-key cryptography, so only the holder of
        the member private key can unwrap it:

        - EC public key (any named curve) -> ECIES: ephemeral ECDH +
          HKDF-SHA256 derives the wrap key; the ephemeral public key (DER)
          travels in the result under ``ephemeral_public_key``.
        - RSA public key -> envelope: a fresh AES-256 wrap key is encrypted
          with RSA-OAEP (MGF1/SHA-256) and travels under
          ``encrypted_wrap_key``.

        Args:
            group_id: Identifier of an existing group.
            member_id: Identifier of the receiving member.
            member_public_key: The member public key as a PEM or DER byte
                string (``bytes``/``str``) or an already-loaded
                ``cryptography`` public key object.

        Returns:
            Dict with ``scheme`` (``"ecies-p256"`` or
            ``"rsa-oaep-envelope"``), ``iv``, ``ciphertext``, ``tag`` and the
            scheme-specific ``ephemeral_public_key`` or ``encrypted_wrap_key``
            field. No secret travels in plaintext.

        Raises:
            ValueError: The group or member does not exist, or the supplied
                public key cannot be recognised as an EC/RSA public key.
        """
        if group_id not in self.groups:
            raise ValueError(f"المجموعة {group_id} غير موجودة")

        group = self.groups[group_id]

        if member_id not in group["members"]:
            raise ValueError("العضو ليس في المجموعة")

        public_key = _load_member_public_key(member_public_key)

        group_key_data = {
            "group_master_key": group["group_master_key"].hex(),
            "key_version": group["key_version"],
            "group_id": group_id,
        }
        group_key_json = json.dumps(group_key_data).encode()

        if isinstance(public_key, rsa.RSAPublicKey):
            wrap_key = os.urandom(32)
            encrypted_wrap_key = public_key.encrypt(
                wrap_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
            scheme = "rsa-oaep-envelope"
            scheme_fields: dict = {"encrypted_wrap_key": encrypted_wrap_key}
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            ephemeral_private = ec.generate_private_key(public_key.curve)
            shared_secret = ephemeral_private.exchange(ec.ECDH(), public_key)
            wrap_key = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=None,
                info=_GROUP_KEY_WRAP_INFO,
                backend=default_backend(),
            ).derive(shared_secret)
            scheme = "ecies-p256"
            scheme_fields = {
                "ephemeral_public_key": ephemeral_private.public_key().public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
                )
            }
        else:  # pragma: no cover - _load_member_public_key only returns EC/RSA
            raise ValueError("نوع المفتاح العام غير مدعوم؛ المتوقّع مفتاح EC أو RSA")

        iv, ciphertext, tag = self.encryption_framework.symmetric_enc.encrypt_aes_gcm(
            wrap_key, group_key_json
        )

        return {"scheme": scheme, "iv": iv, "ciphertext": ciphertext, "tag": tag, **scheme_fields}


def _load_member_public_key(
    member_public_key: bytes | str | ec.EllipticCurvePublicKey | rsa.RSAPublicKey
) -> ec.EllipticCurvePublicKey | rsa.RSAPublicKey:
    """Normalise a member public key to a ``cryptography`` key object.

    Args:
        member_public_key: A PEM/DER byte string (``bytes`` or ``str``) or an
            already-loaded ``EllipticCurvePublicKey`` / ``RSAPublicKey``.

    Returns:
        The loaded public key object.

    Raises:
        ValueError: The input is not a recognisable EC or RSA public key.
    """
    if isinstance(member_public_key, (ec.EllipticCurvePublicKey, rsa.RSAPublicKey)):
        return member_public_key
    if isinstance(member_public_key, str):
        member_public_key = member_public_key.encode("utf-8")
    if not isinstance(member_public_key, (bytes, bytearray)):
        raise ValueError(
            "member_public_key must be PEM/DER bytes, a str, or a loaded "
            "EC/RSA public key object"
        )
    data = bytes(member_public_key)
    for loader in (serialization.load_pem_public_key, serialization.load_der_public_key):
        try:
            key = loader(data)
        except (ValueError, TypeError):
            continue
        if isinstance(key, (ec.EllipticCurvePublicKey, rsa.RSAPublicKey)):
            return key
        raise ValueError("نوع المفتاح العام غير مدعوم؛ المتوقّع مفتاح EC أو RSA")
    raise ValueError("member_public_key is not a recognisable PEM/DER public key")


def decrypt_exported_group_key(encrypted_key_data: dict, member_private_key) -> dict:
    """Unwrap a group key payload produced by ``export_group_key_for_member``.

    Reverses the wrap on the member side: RSA-OAEP envelopes are opened with
    the member RSA private key, ECIES payloads with the member EC private
    key (ephemeral ECDH + the same HKDF ``info`` binding), then the
    AES-256-GCM payload is decrypted and parsed from JSON.

    Args:
        encrypted_key_data: The dict returned by ``export_group_key_for_member``
            (base64-decoded back to ``bytes`` when it travelled over JSON).
        member_private_key: The member private key corresponding to the
            public key used for the export (EC or RSA).

    Returns:
        The unwrapped payload dict: ``group_master_key`` (hex), ``key_version``
        and ``group_id``.

    Raises:
        ValueError: Unknown wrap scheme or malformed payload.
        InvalidSignature / InvalidTag-family errors: wrong private key or
            tampered fields surface as the underlying cryptography exceptions.
    """
    scheme = encrypted_key_data.get("scheme")
    if scheme == "rsa-oaep-envelope":
        if not isinstance(member_private_key, rsa.RSAPrivateKey):
            raise ValueError("scheme rsa-oaep-envelope requires an RSA private key")
        wrap_key = member_private_key.decrypt(
            encrypted_key_data["encrypted_wrap_key"],
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None
            ),
        )
    elif scheme == "ecies-p256":
        if not isinstance(member_private_key, ec.EllipticCurvePrivateKey):
            raise ValueError("scheme ecies-p256 requires an EC private key")
        ephemeral_public = serialization.load_der_public_key(
            encrypted_key_data["ephemeral_public_key"]
        )
        # load_der_public_key returns the general key union; the caller pinned
        # the scheme to an EC key above, and .exchange() dispatches dynamically.
        shared_secret = member_private_key.exchange(
            ec.ECDH(), ephemeral_public  # type: ignore[arg-type]
        )
        wrap_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=_GROUP_KEY_WRAP_INFO,
            backend=default_backend(),
        ).derive(shared_secret)
    else:
        raise ValueError(f"unknown wrap scheme: {scheme!r}")

    from ..core_cryptography.symmetric_encryption import SymmetricEncryption

    plaintext = SymmetricEncryption().decrypt_aes_gcm(
        wrap_key,
        encrypted_key_data["iv"],
        encrypted_key_data["ciphertext"],
        encrypted_key_data["tag"],
    )
    return cast(dict, json.loads(plaintext.decode()))


class GroupKeyDistribution:
    """نظام توزيع المفاتيح للمجموعات.

    يدير توزيع مفاتيح المجموعة بشكل آمن للأعضاء الجدد
    """

    def __init__(self, group_encryption: GroupE2EEncryption) -> None:
        """Initialize key distribution on top of a group encryption instance.

        Args:
            group_encryption: GroupE2EEncryption used to encrypt distributed keys.
        """
        self.group_encryption = group_encryption

    def distribute_group_key_to_new_member(
        self, group_id: str, new_member_id: str, distributor_id: str
    ) -> dict:
        """توزيع مفتاح المجموعة للعضو الجديد."""
        # الحصول على معلومات المجموعة
        group_info = self.group_encryption.get_group_info(group_id)

        # التحقق من أن الموزع عضو في المجموعة
        if distributor_id not in group_info["members"]:
            raise ValueError("الموزع ليس عضواً في المجموعة")

        # التحقق من أن العضو الجديد في المجموعة
        if new_member_id not in group_info["members"]:
            raise ValueError("العضو الجديد ليس في المجموعة")

        # تصدير مفتاح المجموعة للعضو الجديد
        member_public_key = self.group_encryption.groups[group_id]["members"][new_member_id][
            "public_key"
        ]
        encrypted_key_data = self.group_encryption.export_group_key_for_member(
            group_id, new_member_id, member_public_key
        )

        return {
            "group_id": group_id,
            "new_member_id": new_member_id,
            "encrypted_key_data": encrypted_key_data,
            "status": "key_distributed",
        }


class GroupMessageHistory:
    """إدارة تاريخ رسائل المجموعة مع الحفاظ على التشفير."""

    def __init__(self) -> None:
        """Initialize an empty in-memory message history."""
        self.message_history: dict[str, list[dict]] = {}

    def store_encrypted_message(self, group_id: str, encrypted_message: dict) -> None:
        """حفظ الرسالة المشفرة في التاريخ."""
        if group_id not in self.message_history:
            self.message_history[group_id] = []

        self.message_history[group_id].append(encrypted_message)

    def get_group_message_history(self, group_id: str, limit: int = 50) -> list[dict]:
        """الحصول على تاريخ رسائل المجموعة."""
        if group_id not in self.message_history:
            return []

        # إرجاع آخر الرسائل
        return self.message_history[group_id][-limit:]

    def clear_group_history(self, group_id: str) -> None:
        """مسح تاريخ رسائل المجموعة."""
        if group_id in self.message_history:
            del self.message_history[group_id]
