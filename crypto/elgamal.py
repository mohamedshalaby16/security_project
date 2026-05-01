"""
ElGamal Key Management Module
Generates and manages ElGamal key pairs for digital signatures
Uses Diffie-Hellman shared params
"""

import json
import os
import sys

# add parent to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto.diffie_hellman import load_shared_params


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
    from crypto.diffie_hellman import is_prime
    import random
    a = random.randrange(2, p - 1)
    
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


def save_private_key(private_key, username):
    """
    save private key locally (protected)
    stored in vault folder
    """
    key_dir = "vault"
    os.makedirs(key_dir, exist_ok=True)
    
    key_path = os.path.join(key_dir, f"{username}_private.key")
    
    with open(key_path, "w") as f:
        json.dump(private_key, f)
    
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


def initialize_user(username):
    """
    main function - initialize user with ElGamal keys
    generates key pair, saves private key, exports public key
    """
    print(f"Initializing ElGamal keys for user: {username}")
    
    # generate key pair
    public_key, private_key = generate_elgamal_keypair(username)
    
    # save private key (protected)
    private_path = save_private_key(private_key, username)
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
