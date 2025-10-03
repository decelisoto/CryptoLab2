from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

# Set the backend
backend = default_backend()

# Generate a private key/public key pair for EC using the P384 curve
private_key = ec.generate_private_key(ec.SECP384R1(), backend)
public_key = private_key.public_key()

# Encode the private key for serialization and saving (encrypted)
password = 'hello'
pem_kr = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.BestAvailableEncryption(password.encode())
)

# Encode the public key for serialization and saving (not encrypted)
pem_ku = public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

# Save the private key to a file
kr_fname = "decelisoto_ec_kr.pem"
with open(kr_fname, 'wb') as file:
    file.write(pem_kr)

# Save the public key to a file
ku_fname = "decelisoto_ec_ku.pem"
with open(ku_fname, 'wb') as file:
    file.write(pem_ku)

# Reload the private key from the file
with open(kr_fname, 'rb') as file:
    private_key = serialization.load_pem_private_key(
        data=file.read(),
        password=password.encode(),
        backend=backend
    )

# Reload the public key from the file
with open(ku_fname, 'rb') as file:
    public_key = serialization.load_pem_public_key(
        data=file.read(),
        backend=backend
    )