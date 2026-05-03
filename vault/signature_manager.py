import json
import os

from crypto import elgamal
from vault.signature_format import (
    build_signature,
    hash_signed_vault_payload,
    read_signature,
)


PRIVATE_KEY_DIR = "vault"
PUBLIC_KEY_DIR = "export"


def _private_key_path(username):
    return os.path.join(PRIVATE_KEY_DIR, f"{username}_private.key")


def _public_key_path(username):
    return os.path.join(PUBLIC_KEY_DIR, f"{username}_public.key")


def _require_elgamal_function(function_name):
    function = getattr(elgamal, function_name, None)

    if function is None:
        raise NotImplementedError(
            f"crypto.elgamal.{function_name}() is required for vault signatures."
        )

    return function


def sign_vault(vault, private_key):
    sign = _require_elgamal_function("sign")
    payload_hash = hash_signed_vault_payload(vault)
    r, s = sign(payload_hash, private_key)
    vault["signature"] = build_signature(r, s)
    return vault


def verify_vault(vault, public_key):
    verify = _require_elgamal_function("verify")
    payload_hash = hash_signed_vault_payload(vault)
    signature = read_signature(vault)
    return verify(payload_hash, signature, public_key)


def load_private_key(username, master_password=None):
    path = _private_key_path(username)
    with open(path, "r") as f:
        key_file_data = json.load(f)
    return elgamal.unprotect_private_key(key_file_data, master_password)


def load_public_key(username):
    path = _public_key_path(username)
    with open(path, "r") as f:
        return json.load(f)


def initialize_signature_keys(username, master_password=None):
    return elgamal.initialize_user(username, master_password)


def sign_vault_for_user(vault, username, master_password=None):
    private_key = load_private_key(username, master_password)
    return sign_vault(vault, private_key)


def verify_vault_for_user(vault, username):
    if vault.get("encrypted_vault") is None:
        return True

    try:
        public_key = load_public_key(username)
        return verify_vault(vault, public_key)
    except (KeyError, TypeError, ValueError, FileNotFoundError):
        return False


def require_valid_vault_signature(vault, username):
    if not verify_vault_for_user(vault, username):
        raise ValueError("Vault signature verification failed. The vault may be tampered with.")

    return True


def sign_vault_file(path, username, master_password=None):
    with open(path, "r") as f:
        content = f.read().strip()

    vault = json.loads(content) if content else {"encrypted_vault": None, "signature": None}
    signed_vault = sign_vault_for_user(vault, username, master_password)

    with open(path, "w") as f:
        json.dump(signed_vault, f, indent=2)

    return signed_vault
