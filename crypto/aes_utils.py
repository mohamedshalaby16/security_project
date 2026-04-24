import base64
from Crypto.Cipher import AES

def encrypt(plaintext_bytes, key):
    # Create a new AES cipher in GCM mode (generates a random nonce automatically)
    cipher = AES.new(key, AES.MODE_GCM)

    # Encrypt and get the authentication tag
    ciphertext, tag = cipher.encrypt_and_digest(plaintext_bytes)

    # Return all 3 pieces needed for decryption, encoded as base64 strings for JSON storage
    return {
        "nonce":      base64.b64encode(cipher.nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "tag":        base64.b64encode(tag).decode()
    }

def decrypt(encrypted_dict, key):
    # Decode each piece back from base64
    nonce      = base64.b64decode(encrypted_dict["nonce"])
    ciphertext = base64.b64decode(encrypted_dict["ciphertext"])
    tag        = base64.b64decode(encrypted_dict["tag"])

    # Recreate the cipher using the same nonce
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    # Decrypt and verify the tag (raises ValueError if data was tampered with)
    return cipher.decrypt_and_verify(ciphertext, tag)
