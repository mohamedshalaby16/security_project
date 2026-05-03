"""
ElGamal Key Management Module
Generates and manages ElGamal key pairs for digital signatures
Uses Diffie-Hellman shared params
"""

import json
import os
import secrets
import sys
from math import gcd

# add parent to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto.diffie_hellman import load_shared_params
from crypto.aes_utils import decrypt, encrypt
from crypto.hash_utils import derive_key
from crypto.math_utils import mod_inverse


def generate_elgamal_keypair(username):
    """
    generate ElGamal key pair for a user
    returns (public_key, private_key)
    
    public_key: (p, alpha, beta) - can be shared
    private_key: a - kept secret
    """
    # load shared params from diffie-hellman
    p, alpha = load_shared_params()
    
    # generate private key a (random number)
    a = secrets.randbelow(p - 3) + 2
    
    # compute public key beta = alpha^a mod p
    beta = pow(alpha, a, p)
    
    # public key for sharing
    public_key = {
        "p": p,
        "alpha": alpha,
        "beta": beta,
        "username": username
    }
    
    # private key (keep secret!)
    private_key = {
        "a": a,
        "p": p
    }
    
    return public_key, private_key


def _hash_to_int(message_hash):
    if isinstance(message_hash, bytes):
        return int.from_bytes(message_hash, "big")
    return int(message_hash)


def sign(message_hash, private_key):
    """
    Sign a SHA-256 hash using ElGamal digital signatures.
    """
    p = private_key["p"]
    a = private_key["a"]
    config_p, alpha = load_shared_params()

    if p != config_p:
        raise ValueError("Private key parameters do not match config parameters.")

    h = _hash_to_int(message_hash) % (p - 1)

    while True:
        k = secrets.randbelow(p - 3) + 2
        if gcd(k, p - 1) == 1:
            break

    r = pow(alpha, k, p)
    k_inverse = mod_inverse(k, p - 1)
    s = ((h - a * r) * k_inverse) % (p - 1)

    return r, s


def verify(message_hash, signature, public_key):
    """
    Verify an ElGamal digital signature over a SHA-256 hash.
    """
    p = public_key["p"]
    alpha = public_key["alpha"]
    beta = public_key["beta"]
    r, s = signature

    if not (0 < r < p):
        return False
    if not (0 <= s < p - 1):
        return False

    h = _hash_to_int(message_hash) % (p - 1)
    left = (pow(beta, r, p) * pow(r, s, p)) % p
    right = pow(alpha, h, p)

    return left == right


def protect_private_key(private_key, master_password):
    plaintext = json.dumps(private_key, sort_keys=True).encode()
    return {
        "format": "encrypted_elgamal_private_key",
        "algorithm": "AES-256-GCM",
        "encrypted_private_key": encrypt(plaintext, derive_key(master_password)),
    }


def unprotect_private_key(key_file_data, master_password=None):
    if key_file_data.get("format") != "encrypted_elgamal_private_key":
        # Backward compatibility for older local plaintext key files.
        return key_file_data

    if master_password is None:
        raise ValueError("Master password is required to unlock the private key.")

    plaintext = decrypt(key_file_data["encrypted_private_key"], derive_key(master_password))
    return json.loads(plaintext.decode())


def save_private_key(private_key, username, master_password=None):
    """
    save private key locally (protected)
    stored in vault folder
    """
    key_dir = "vault"
    os.makedirs(key_dir, exist_ok=True)
    
    key_path = os.path.join(key_dir, f"{username}_private.key")
    
    key_file_data = (
        protect_private_key(private_key, master_password)
        if master_password is not None
        else private_key
    )

    with open(key_path, "w") as f:
        json.dump(key_file_data, f, indent=2)
    
    return key_path


def export_public_key(public_key, username):
    """
    export public key for sharing with other users
    saved in export folder
    """
    export_dir = "export"
    os.makedirs(export_dir, exist_ok=True)
    
    key_path = os.path.join(export_dir, f"{username}_public.key")
    
    with open(key_path, "w") as f:
        json.dump(public_key, f, indent=2)
    
    return key_path


def initialize_user(username, master_password=None):
    """
    main function - initialize user with ElGamal keys
    generates key pair, saves private key, exports public key
    """
    print(f"Initializing ElGamal keys for user: {username}")
    
    # generate key pair
    public_key, private_key = generate_elgamal_keypair(username)
    
    # save private key (protected)
    private_path = save_private_key(private_key, username, master_password)
    print(f"  Private key saved to: {private_path}")
    
    # export public key (for sharing)
    public_path = export_public_key(public_key, username)
    print(f"  Public key exported to: {public_path}")
    
    print("  Key initialization complete!")
    
    return public_key, private_key


# --- test it ---
if __name__ == "__main__":
    # test with a user
    pub, priv = initialize_user("test_user")
    print(f"\nPublic key: {pub}")
    print(f"Private key: {priv}")
