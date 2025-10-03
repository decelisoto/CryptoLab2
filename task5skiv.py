""" 

Input: key and IV in hex (so you don't have to change your CryptoLab1 code).
Output: <name>.skiv containing PEM blocks:

-----BEGIN SKEY-----
<base64 key>
-----END SKEY-----
-----BEGIN IV-----
<base64 iv>
-----END IV-----

Usage:
  python3 task5_write_skiv.py --key-hex <hex> --iv-hex <hex> --out alice2.skiv
"""
import argparse, base64, binascii, textwrap
from pathlib import Path

def pem_block(name: str, raw: bytes) -> str:
    b64 = base64.b64encode(raw).decode()
    body = "\n".join(textwrap.wrap(b64, 64))
    return f"-----BEGIN {name}-----\n{body}\n-----END {name}-----\n"

def main():
    ap = argparse.ArgumentParser(description="Create a .skiv file from hex key/iv")
    ap.add_argument("--key-hex", required=True, help="Symmetric key (hex)")
    ap.add_argument("--iv-hex", required=True, help="IV/nonce (hex)")
    ap.add_argument("--out", required=True, help="Output .skiv filename")
    args = ap.parse_args()

    try:
        key = binascii.unhexlify(args.key_hex)
        iv  = binascii.unhexlify(args.iv_hex)
    except binascii.Error as e:
        raise SystemExit(f"Invalid hex: {e}")

    skiv = pem_block("SKEY", key) + pem_block("IV", iv)
    Path(args.out).write_text(skiv)
    print(f"[OK] Wrote {args.out}")

if __name__ == "__main__":
    main()
