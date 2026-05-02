import unittest

from crypto.elgamal import generate_elgamal_keypair, sign, verify


class Module1ElGamalTests(unittest.TestCase):
    def test_signed_hash_verifies(self):
        public_key, private_key = generate_elgamal_keypair("module1_test")
        message_hash = b"module1 test hash"

        signature = sign(message_hash, private_key)

        self.assertTrue(verify(message_hash, signature, public_key))

    def test_tampered_hash_fails_verification(self):
        public_key, private_key = generate_elgamal_keypair("module1_test")
        signature = sign(b"original hash", private_key)

        self.assertFalse(verify(b"tampered hash", signature, public_key))


if __name__ == "__main__":
    unittest.main()
