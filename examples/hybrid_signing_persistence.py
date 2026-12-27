#!/usr/bin/env python3
"""Hybrid signing across processes: save, reload, and sign again.

Hybrid signatures need the live classical EC object, which normally exists
only in the process that generated the keys. The persistence API stores BOTH
halves of the signing keypair in one passphrase-encrypted bundle (AES-256-GCM
under an scrypt-derived key, fresh salt + nonce per save, file mode 0600),
so signing can resume in another process or on another machine.

Run:  python examples/hybrid_signing_persistence.py
"""

import os
import tempfile
from pathlib import Path

from zyracrypt.advanced_features.hybrid_pqc_enhanced import (
    HybridPQCEngine,
    load_hybrid_signature_keypair,
    save_hybrid_signature_keypair,
)
from zyracrypt.simple import WrongPasswordError

PASSPHRASE = "correct-horse-battery-staple"


def main() -> None:
    """Generate, save, reload and re-verify one hybrid signing keypair."""
    # 1. Generate a hybrid signing keypair at security level 128 and sign.
    #    Hybrid signing needs a post-quantum backend (quantcrypt on Linux
    #    via the `pqc` extra); without one, exit with guidance instead of
    #    a traceback (clean-venv user test, 2026-12-28).
    try:
        signer = HybridPQCEngine(security_level=128)
    except RuntimeError as exc:
        print(f"SKIP: {exc}")
        print('Hybrid signing needs a post-quantum backend: pip install "zyracrypt[pqc]"')
        return
    sig_public, sig_private = signer.generate_hybrid_signature_keypair()
    message = b"shipment order #42"
    signatures = signer.hybrid_sign(sig_private, message)
    print("signed at level 128:", signer.hybrid_verify(sig_public, message, signatures))

    with tempfile.TemporaryDirectory() as workdir:
        bundle = Path(workdir) / "signer-keypair.zck"

        # 2. Save BOTH halves to one encrypted bundle (created mode 0600).
        save_hybrid_signature_keypair(bundle, sig_public, sig_private, PASSPHRASE)
        print("bundle mode:", oct(bundle.stat().st_mode & 0o777))

        # Re-saving over an existing bundle is tightened to 0600 as well.
        os.chmod(bundle, 0o644)
        save_hybrid_signature_keypair(bundle, sig_public, sig_private, PASSPHRASE)
        print("after overwrite :", oct(bundle.stat().st_mode & 0o777))

        # 3. "Another process": load the pair back and sign again. The loaded
        #    private half includes the live classical object, so signing works.
        loaded_public, loaded_private = load_hybrid_signature_keypair(bundle, PASSPHRASE)
        sig2 = signer.hybrid_sign(loaded_private, message)
        print("re-signed after load:", signer.hybrid_verify(loaded_public, message, sig2))

        # 4. Signatures are level-agnostic: a 128-level signature verifies
        #    under an engine configured at a different level.
        verifier = HybridPQCEngine(security_level=256)
        print("verified at level 256:", verifier.hybrid_verify(sig_public, message, signatures))

        # 5. Wrong passphrase -> WrongPasswordError (never silent garbage).
        try:
            load_hybrid_signature_keypair(bundle, "wrong-passphrase")
        except WrongPasswordError:
            print("wrong passphrase rejected with WrongPasswordError")


if __name__ == "__main__":
    main()
