from crypto import elgamal
from vault.signature_format import (
    build_signature,
    hash_signed_vault_payload,
    read_signature,
)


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
