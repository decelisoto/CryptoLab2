from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.exceptions import InvalidSignature
import base64, re, pathlib, sys

DATA_FILE = "alice2.txt"
SIG_FILE  = "alice2.txt.sig"
PUBKEY_PEM = "keystore/recipients/nigelec_ku.pem"   

def read_sig_bytes(path: pathlib.Path) -> bytes:
    """
    Accepts signature files in either:
      1) PEM-wrapped base64 with BEGIN/END SIGNATURE
      2) Raw base64 (no headers)
    Returns raw DER-encoded ECDSA signature bytes.
    """
    raw = path.read_bytes()
    try:
        text = raw.decode()
    except UnicodeDecodeError:
        return raw

    m = re.search(r"-----BEGIN SIGNATURE-----(.*?)-----END SIGNATURE-----", text, re.S)
    if m:
        b64 = "".join(m.group(1).strip().splitlines())
        return base64.b64decode(b64)

    b64 = "".join(text.strip().splitlines())
    try:
        return base64.b64decode(b64, validate=True)
    except Exception:
        raise ValueError("Signature file is neither PEM-wrapped nor valid base64.")

def sha256_digest(b: bytes) -> bytes:
    h = hashes.Hash(hashes.SHA256(), backend=default_backend())
    h.update(b)
    return h.finalize()

def main():
    data = pathlib.Path(DATA_FILE).read_bytes()
    digest = sha256_digest(data)

    sig = read_sig_bytes(pathlib.Path(SIG_FILE))

    public_key = serialization.load_pem_public_key(
        pathlib.Path(PUBKEY_PEM).read_bytes(),
        backend=default_backend()
    )

    # Verify ECDSA over prehashed SHA-256 digest
    public_key.verify(
        sig,
        digest,
        ec.ECDSA(utils.Prehashed(hashes.SHA256()))
    )
    print("Signature is valid.")

if __name__ == "__main__":
    try:
        main()
    except InvalidSignature:
        print("Signature is invalid.")
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(2)
