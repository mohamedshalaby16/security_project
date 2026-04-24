import hashlib

def derive_key(master_password):
    # SHA-256 always outputs 32 bytes, which is exactly what AES-256 needs
    return hashlib.sha256(master_password.encode()).digest()
