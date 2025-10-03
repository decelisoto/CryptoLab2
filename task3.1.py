from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import utils
from encodings.base64_codec import base64_encode

# Load and hash the data to be signed (from Task 1)
with open("alice2.txt", "rb") as data_file:  # Replace with the actual file path
    data = data_file.read()

digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
digest.update(data)
myhash = digest.finalize()

# Load the private key (from Task 2)
with open("keystore/decelisoto_ec_kr.pem", "rb") as key_file:  # Replace with the actual file path
    private_key = serialization.load_pem_private_key(
        key_file.read(),
        password=b"hello",
        backend=default_backend()
    )

# Sign the data with the private key
signature = private_key.sign(
    myhash,
    ec.ECDSA(utils.Prehashed(hashes.SHA256()))
)

# Base64 encode the signature
encoded_signature, _ = base64_encode(signature)

# Save the signature to a file with a .sig extension in PEM format
with open("alice2.mine.sig", "wb") as sig_file:  # Replace with the desired file path
    sig_file.write(b"-----BEGIN SIGNATURE-----\n")
    sig_file.write(encoded_signature + b"\n")
    sig_file.write(b"-----END SIGNATURE-----\n")