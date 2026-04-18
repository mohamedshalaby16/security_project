**Team Task Distribution — Secure Password Manager Project (Part 1)**

## 1. Mohamed Khaled & Mostafa Samir — Security & Protocol Team (Modules 3 & 4)

### Responsibilities:

#### 🔹 Module 3: Digital Signatures Integration

* Compute SHA-256 hash of vault contents.
* Integrate ElGamal signature functions for signing the vault after any modification.
* Verify digital signature before allowing vault access.
* Handle invalid signature cases (tampering detection and user alert).
* Define and standardize the signed data format (encrypted vault structure).

#### 🔹 Module 4: Secure Vault Export (Lead Responsibility)

* Design and implement the **secure export/import protocol**.
* Implement Diffie-Hellman key exchange:

  * Generate DH key pairs
  * Compute shared secret
* Derive session key using SHA-256 from shared secret.
* Encrypt decrypted vault using session key before transfer.
* Decrypt received vault using session key on recipient side.
* Integrate signature verification during key exchange and data transfer.
* Ensure protocol aborts on any verification failure.

---

## 2. Mostafa Yasser — Cryptography Core (Module 1 + Support in 4)

### Responsibilities:

#### 🔹 Module 1: ElGamal Implementation (From Scratch)

* Generate ElGamal key pair (public/private).
* Implement:

  * Modular exponentiation
  * Modular inverse
  * Signature generation (r, s)
  * Signature verification
* Ensure secure private key storage and public key export.

#### 🔹 Support in Module 4:

* Provide reusable cryptographic functions:

  * `sign(hash)`
  * `verify(hash, signature, public_key)`
* Assist in signing and verifying Diffie-Hellman public keys during exchange.

---

## 3. Adam — Vault & Data Management (Module 2)

### Responsibilities:

#### 🔹 Module 2: Vault Encryption & Credential Management

* Implement AES-GCM encryption/decryption of the vault.
* Derive AES key using SHA-256 of master password.
* Design and maintain JSON structure for vault storage.
* Implement credential operations:

  * Add
  * Retrieve
  * Update
  * Delete
* Ensure vault is always encrypted at rest.
* Ensure decrypted data exists only in memory during operations.

---

## 4. Integration & Coordination Requirements (All Members)

* Agree on unified data formats:

  * Vault JSON structure
  * Signature format
  * Key formats

* Define clear function interfaces:

  * Signing and verification APIs
  * Encryption/decryption functions

* Perform incremental integration:

  1. Vault system (Module 2)
  2. Signature integration (Module 3)
  3. Key management (Module 1)
  4. Secure export/import (Module 4)

* Conduct joint testing for full workflow:

  * Setup → Store → Sign → Verify → Export → Import

---

## Objective

This division ensures:

* Balanced workload across team members
* Efficient use of strengths (cryptography, security, system design)
* Smooth integration between modules
* Strong contributions aligned with cybersecurity-focused CVs

---
