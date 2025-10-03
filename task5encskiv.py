#!/usr/bin/env python3
"""
task5encskiv.py — Encrypt a .skiv file to <name>_skiv.enc using recipient EC public key (Task 5)

ECIES-style: ECDH (secp384r1) + HKDF(SHA256) -> AES-GCM.

Usage:
  python3 task5_enc_skiv.py --skiv alice2.skiv --recipient-pub keystore/recipients/nigelec_ku.pem --out alice2_skiv.enc
"""
import argparse, base64, json, textwrap
from pathlib import Path
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

def load_pub(path: Path):
    return serialization.load_pem_public_key(path.read_bytes(), backend=default_backend())

def main():
    ap = argparse.ArgumentParser(description="Encrypt .skiv for a recipient (ECIES)")
    ap.add_argument("--skiv", required=True, help="Input .skiv")
    ap.add_argument("--recipient-pub", required=True, help="Recipient EC public key (PEM)")
    ap.add_argument("--out", required=True, help="Output _skiv.enc")
    args = ap.parse_args()

    recip_pub = load_pub(Path(args.recipient_pub))

    # Generate ephemeral key pair
    eph_priv = ec.generate_private_key(ec.SECP384R1(), default_backend())
    eph_pub = eph_priv.public_key()

    # Shared secret via ECDH
    shared = eph_priv.exchange(ec.ECDH(), recip_pub)

    # Derive symmetric key with HKDF
    aead_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"SKIVENC v1",
        backend=default_backend()
    ).derive(shared)

    # Read plaintext SKIV
    plaintext = Path(args.skiv).read_bytes()
    nonce = os.urandom(12)

    # Encrypt with AES-GCM
    ct = AESGCM(aead_key).encrypt(nonce, plaintext, None)

    # Store ephemeral public key so recipient can derive same secret
    eph_pub_pem = eph_pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()

    blob = {
        "eph_pub_pem": eph_pub_pem,
        "nonce": base64.b64encode(nonce).decode(),
        "ct": base64.b64encode(ct).decode()
    }

    raw = json.dumps(blob).encode()
    b64 = base64.b64encode(raw).decode()
    body = "\n".join(textwrap.wrap(b64, 64))

    Path(args.out).write_text(
        f"-----BEGIN SKIVENC-----\n{body}\n-----END SKIVENC-----\n"
    )
    print(f"[OK] Wrote {args.out}")

if __name__ == "__main__":
    main()
