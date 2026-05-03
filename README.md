# Secure Password Manager

Part 1 of the CMPS426 Security Course Project.

This project is a command-line password manager that stores encrypted credentials, signs vault contents with ElGamal digital signatures, verifies vault integrity before access, and supports secure export/import between users using a signed Diffie-Hellman key exchange.

## Requirements

- Python 3.10+
- PyCryptodome for AES-GCM only

Install dependencies:

```bash
pip install -r requirements.txt
```

## Run

Start the interactive CLI:

```bash
python main.py
```

Or open the simple desktop UI:

```bash
python ui.py
```

The CLI supports:

- Add credential
- Get credential
- List credentials
- Update credential
- Delete credential
- Verify vault signature
- Sign current vault
- Initialize signature keys
- Create receive session
- Export vault securely
- Import vault securely

## Demo Workflow

Use this sequence to demonstrate the required Part 1 workflow.

1. Initialize Alice:

```text
8. Initialize signature keys
Owner username: alice
Master password: alice-password
```

2. Initialize Bob:

```text
8. Initialize signature keys
Owner username: bob
Master password: bob-password
```

3. Store a credential for Alice:

```text
1. Add credential
Owner username: alice
Master password: alice-password
Website: example.com
Username: alice@example.com
Password: example-secret
```

4. Verify Alice's vault signature:

```text
6. Verify vault signature
Owner username: alice
```

Expected result:

```text
Vault signature is valid.
```

5. Retrieve Alice's credential:

```text
2. Get credential
Owner username: alice
Master password: alice-password
Website: example.com
```

6. Create Bob's receive session:

```text
9. Create receive session
Receiver username: bob
Receiver master password: bob-password
```

7. Export Alice's vault to Bob:

```text
10. Export vault securely
Sender username: alice
Receiver username: bob
Sender master password: alice-password
Export output path [export/vault_export.json]:
```

8. Import the vault as Bob:

```text
11. Import vault securely
Receiver username: bob
Receiver master password: bob-password
Export input path [export/vault_export.json]:
```

9. Retrieve the imported credential as Bob:

```text
2. Get credential
Owner username: bob
Master password: bob-password
Website: example.com
```

## Project Structure

```text
crypto/
  aes_utils.py          AES-GCM encryption/decryption
  diffie_hellman.py     From-scratch DH key generation/shared secret
  elgamal.py            From-scratch ElGamal keygen/sign/verify
  hash_utils.py         SHA-256 key derivation
  math_utils.py         Extended Euclidean algorithm/modular inverse

vault/
  credential_manager.py Add/get/list/update/delete operations
  signature_format.py   Canonical JSON and signature format helpers
  signature_manager.py  Vault signing and verification integration
  vault_manager.py      Per-user encrypted vault storage

export/
  export_manager.py     Signed DH exchange and vault export/import

main.py                 Interactive CLI
config.json             Shared public ElGamal/DH parameters
```

## Storage Layout

Each user has separate vault data by default:

```text
data/users/<username>/vault.json
```

Each encrypted vault contains:

- AES-GCM nonce
- AES-GCM ciphertext
- AES-GCM authentication tag
- ElGamal signature over the encrypted vault payload

The plaintext credential list is never written directly to disk.

ElGamal key files are stored as:

```text
vault/<username>_private.key
export/<username>_public.key
```

New private key files are encrypted with AES-256-GCM using a SHA-256 key derived from the user's master password. Public keys are intentionally shareable.

## Cryptographic Design

### AES-GCM Vault Encryption

The vault data key is:

```text
SHA-256(master_password)
```

The derived 32-byte key is used with `AES.new(key, AES.MODE_GCM)`. AES-GCM provides confidentiality and an authentication tag. A wrong master password or modified ciphertext causes decryption to fail.

### ElGamal Digital Signatures

ElGamal key generation, signing, and verification are implemented from scratch in `crypto/elgamal.py`.

The vault signature is computed over a canonical JSON serialization of the encrypted vault payload. The signature excludes the signature field itself, so whitespace and JSON key ordering do not affect verification.

Every credential modification re-encrypts and re-signs the vault. Every vault access verifies the signature before decrypting or displaying credentials.

### Diffie-Hellman Export

Diffie-Hellman key generation and shared-secret computation are implemented from scratch in `crypto/diffie_hellman.py`.

The export protocol uses ephemeral DH keys for each transfer. DH public keys are signed with each user's long-term ElGamal private key. Import/export aborts if any DH signature or payload signature verification fails.

The session key is:

```text
SHA-256(str(shared_secret))
```

The sender decrypts the local vault in memory, encrypts the credential data with the DH-derived session key, signs the export payload, and writes the export package. The receiver verifies the sender signature, decrypts with the same session key, re-encrypts with the receiver's master password, and signs the new local vault with the receiver's ElGamal key.

## Tamper Detection

Manual edits to the encrypted vault payload should make signature verification fail before credentials are shown. Manual edits to ciphertext, nonce, or tag should also make AES-GCM decryption fail.

## Tests

Run the included unit tests:

```bash
python -m unittest test_module1.py test_module3.py
```

The tests cover:

- ElGamal signing and verification
- Rejection of tampered hashes
- Vault signature verification
- Rejection of tampered vault payloads
- Rejection of unsigned vaults

## Notes and Challenges

- AES and SHA-256 are imported because the project allows ready-made implementations for them.
- ElGamal and Diffie-Hellman are implemented directly with modular arithmetic and Python's built-in `pow(base, exp, mod)`.
- Canonical JSON is used for stable signing and verification.
- Private keys need the master password for new encrypted key files. Older plaintext key files are still readable for compatibility, but final demos should regenerate keys with the current CLI.
- The submitted `config.json` contains shared public parameters used by both ElGamal and DH.
