import unittest

from crypto.elgamal import generate_elgamal_keypair
from vault.signature_manager import sign_vault, verify_vault


def sample_vault():
    return {
        "encrypted_vault": {
            "nonce": "test_nonce",
            "ciphertext": "test_ciphertext",
            "tag": "test_tag"
        },
        "signature": None
    }


class Module3SignatureTests(unittest.TestCase):
    def setUp(self):
        self.public_key, self.private_key = generate_elgamal_keypair("module3_test")

    def test_signed_vault_verifies(self):
        signed_vault = sign_vault(sample_vault(), self.private_key)

        self.assertTrue(verify_vault(signed_vault, self.public_key))

    def test_tampered_vault_fails_verification(self):
        signed_vault = sign_vault(sample_vault(), self.private_key)
        signed_vault["encrypted_vault"]["ciphertext"] = "tampered_ciphertext"

        self.assertFalse(verify_vault(signed_vault, self.public_key))

    def test_unsigned_vault_is_rejected(self):
        with self.assertRaises(ValueError):
            verify_vault(sample_vault(), self.public_key)


if __name__ == "__main__":
    unittest.main()
