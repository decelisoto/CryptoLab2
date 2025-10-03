from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes

backend = default_backend()

# Prompt for a message
data = bytearray(input("Enter a message: ").encode())

# List of hash algorithms
hash_algorithms = {
    "MD5": hashes.MD5(),
    "SHA1": hashes.SHA1(),
    "SHA256": hashes.SHA256(),
    "SHA384": hashes.SHA384(),
    "SHA512": hashes.SHA512()
}

print("\nOriginal data:", data.decode())

# Compute and display the hash for each algorithm
for name, algorithm in hash_algorithms.items():
    hasher = hashes.Hash(algorithm, backend)
    hasher.update(data)
    digest = hasher.finalize()
    print(f"{name} digest: {digest.hex()}")
