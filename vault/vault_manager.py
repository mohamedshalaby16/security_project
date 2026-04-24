import json
import os
from crypto.aes_utils import encrypt, decrypt

VAULT_PATH = "data/vault.json"

def load_vault(path=VAULT_PATH):
    if not os.path.exists(path):
        return {"encrypted_vault": None, "signature": None}
    with open(path, "r") as f:
        content = f.read().strip()
    if not content:
        return {"encrypted_vault": None, "signature": None}
    return json.loads(content)

def save_vault(vault, path=VAULT_PATH):
    with open(path, "w") as f:
        json.dump(vault, f, indent=2)

def get_credentials(vault, key):
    # Vault is empty on first use
    if vault["encrypted_vault"] is None:
        return []
    plaintext_bytes = decrypt(vault["encrypted_vault"], key)
    return json.loads(plaintext_bytes.decode())

def set_credentials(vault, key, credentials):
    plaintext_bytes = json.dumps(credentials).encode()
    vault["encrypted_vault"] = encrypt(plaintext_bytes, key)
    vault["signature"] = None  # Module 3 will replace this with a real signature after signing
    return vault
