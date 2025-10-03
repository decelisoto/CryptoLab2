

import argparse, base64, json, re
from pathlib import Path
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def load_priv(path: Path, password: str | None):
    pwd = None if password is None else password.encode()
    return serialization.load_pem_private_key(path.read_bytes(), password=pwd, backend=default_backend())

def main():
    ap = argparse.ArgumentParser(description="Decrypt _skiv.enc back to .skiv (ECIES)")
    ap.add_argument("--skiv-enc", required=True, help="Input _skiv.enc")
    ap.add_argument("--my-priv", required=True, help="Your EC private key (PEM)")
    ap.add_argument("--out", required=True, help="Output .skiv")
    ap.add_argument("--password", help="Password for your private key (if encrypted)")
    args = ap.parse_args()

    # 1) Parse SKIVENC PEM → JSON blob
    text = Path(args.skiv_enc).read_text()
    m = re.search(r"-----BEGIN SKIVENC-----(.*?)-----END SKIVENC-----", text, re.S)
    if not m:
        raise SystemExit("Missing SKIVENC block")
    b64 = "".join(m.group(1).strip().splitlines())
    blob = json.loads(base64.b64decode(b64).decode())

    # 2) Load my EC private key & sender's ephemeral public key
    my_priv = load_priv(Path(args.my_priv), args.password)
    eph_pub = serialization.load_pem_public_key(blob["eph_pub_pem"].encode(), backend=default_backend())

    # 3) ECDH → HKDF → AES-GCM decrypt
    shared = my_priv.exchange(ec.ECDH(), eph_pub)
    aead_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"SKIVENC v1",
                    backend=default_backend()).derive(shared)

    nonce = base64.b64decode(blob["nonce"])
    ct    = base64.b64decode(blob["ct"])
    skiv_bytes = AESGCM(aead_key).decrypt(nonce, ct, None)

    Path(args.out).write_bytes(skiv_bytes)
    print(f"[OK] Wrote {args.out}")

if __name__ == "__main__":
    main()
