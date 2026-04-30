import hashlib
import json

SIGNATURE_ALGORITHM = "ElGamal"
SIGNED_VAULT_FIELD = "encrypted_vault"


def empty_vault():
    return {
        "encrypted_vault": None,
        "signature": None
    }


def canonical_json(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def get_signed_vault_payload(vault):
    encrypted_vault = vault.get(SIGNED_VAULT_FIELD)

    if encrypted_vault is None:
        raise ValueError("Cannot sign or verify an empty vault.")

    return canonical_json(encrypted_vault)


def hash_signed_vault_payload(vault):
    return hashlib.sha256(get_signed_vault_payload(vault)).digest()


def build_signature(r, s):
    return {
        "algorithm": SIGNATURE_ALGORITHM,
        "r": str(r),
        "s": str(s)
    }


def read_signature(vault):
    signature = vault.get("signature")

    if not signature:
        raise ValueError("Vault does not contain a signature.")

    if signature.get("algorithm") != SIGNATURE_ALGORITHM:
        raise ValueError("Unsupported vault signature algorithm.")

    return int(signature["r"]), int(signature["s"])
