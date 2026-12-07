# Secure Password Manager

A command-line password vault built on cryptography implemented from scratch. Credentials are encrypted with AES-GCM, the vault is signed with a hand-rolled **ElGamal** signature over a canonical JSON payload, and vaults can be transferred between users over a **signed Diffie-Hellman** key exchange that aborts on any verification failure.

The point of the project was not to build a better password manager. It was to implement the primitives rather than call them, and to make tampering provably detectable.

> **Demo:** _add a terminal GIF here showing a vault being signed, verified, tampered with, and rejected._

---

## What it does

**Integrity you can prove, not assume.** The vault is serialised to a canonical JSON form, hashed with SHA-256, and signed with ElGamal. Any single-bit change anywhere in the vault — a modified password, a reordered entry, an injected record — produces a different hash, fails verification, and blocks access. Canonicalisation matters here: without a deterministic serialisation, re-saving an unchanged vault would produce a different byte sequence and break its own signature.

**Secure transfer between users.** Exporting a vault from Alice to Bob runs a Diffie-Hellman exchange to derive a shared secret, with the exchanged public keys signed so Bob can confirm the vault actually came from Alice rather than from someone sitting in the middle. A SHA-256 derivation turns the shared secret into a session key, which encrypts the vault for transfer. Bob verifies before importing anything, and the protocol aborts outright on any failed check rather than degrading to an unverified path.

**Encrypted at rest, decrypted only in memory.** The master password never touches disk. It derives the AES-GCM key at runtime; the vault stores only ciphertext and the signature.

## Design

```
crypto/
  elgamal.py          keygen / sign / verify, from scratch
  diffie_hellman.py   key generation and shared-secret derivation
  math_utils.py       extended Euclidean algorithm, modular inverse
  aes_utils.py        AES-GCM wrapper
  hash_utils.py       SHA-256 key derivation

vault/
  credential_manager.py   add / get / list / update / delete
  signature_manager.py    vault signing and verification
  signature_format.py     canonical JSON + signature encoding
  vault_manager.py        vault load / persist

export/
  export_manager.py       signed DH session, secure export/import
```

PyCryptodome is used for AES-GCM only. ElGamal, Diffie-Hellman, the modular inverse and the key derivation are all implemented directly.

## Stack

Python 3.10+ · PyCryptodome (AES-GCM only)

## Running it

```bash
pip install -r requirements.txt
python main.py     # interactive CLI
python ui.py       # desktop UI
```

### Demo workflow

1. Initialise signature keys for `alice`, then for `bob` (option 8).
2. Add a credential to Alice's vault (option 1).
3. Verify Alice's vault signature (option 6) → `Vault signature is valid.`
4. Create Bob's receive session (option 9).
5. Export Alice's vault to Bob (option 10), then import it as Bob (option 11).
6. Retrieve the credential as Bob (option 2).

To watch the integrity check do its job, edit a single character inside `data/vault.json` by hand between steps 2 and 3, then run the verification again.

## My contribution

Four-person team project for a university security course. The work was split by module; **mine were Modules 3 and 4**, with Module 4 as lead responsibility.

**Module 3 — signature integration.** Computing the SHA-256 hash of the vault contents, defining and standardising the signed data format, wiring the ElGamal signing routine in so the vault is re-signed after every modification, verifying the signature before any vault access is granted, and handling the failure path — detecting tampering and alerting the user rather than failing open.

**Module 4 — the secure export protocol (lead).** Designing and implementing the end-to-end export/import protocol: generating the Diffie-Hellman key pairs, computing the shared secret, deriving the session key from it with SHA-256, encrypting the vault for transfer and decrypting it on the recipient side, folding signature verification into the key exchange itself, and ensuring the protocol aborts cleanly on any verification failure instead of continuing with an unauthenticated key.

Not my work: the from-scratch ElGamal implementation (Module 1) and the AES-GCM vault and credential operations (Module 2) were built by teammates. I consumed Module 1's `sign` / `verify` interface and Module 2's vault structure, and a fair amount of Module 3 was agreeing those interfaces across three people's code.

## Cryptanalysis challenges

The same course included a set of CTF challenges, solved and written up across the team. **Mine was the CBC padding-oracle attack.**

It recovers an encrypted secret from a live endpoint with no key, using nothing but the server's ability to distinguish valid padding from invalid. Working from byte position 15 down to 0, the attack modifies the preceding ciphertext block and submits it to the oracle, trying all 256 values per position until the padding validates — at which point `intermediate[i] = guess XOR padding_value`, and the plaintext follows from `plaintext[i] = intermediate[i] XOR original_previous[i]`, because CBC decryption XORs the AES output with the previous ciphertext block. Repeat per block until the whole plaintext falls out.

Implemented in Python against the live `/oracle` endpoint. It is the cleanest practical demonstration of why a padding error and an authentication error must be indistinguishable to an attacker.

## Limitations

This is a coursework implementation and **should not be used to store real credentials.** Hand-rolled cryptography is the textbook example of what not to ship: the implementations here are written for correctness and clarity, not constant time, and they have not been audited for side channels. Building the primitives was the point of the exercise, not a recommendation.
