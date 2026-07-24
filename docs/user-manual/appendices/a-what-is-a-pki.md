# Appendix A: What Is a PKI

> **Educational appendix** — This document explains general PKI concepts. It does not describe Magrathea PKI Trust Engine product behavior, nor does it assert compliance with any certification scheme, regulatory framework, or public-trust baseline. Product-specific statements in this appendix cite the executable requirement or validated evidence that supports them. See the product documentation and the [Standards Compatibility Matrix](b-standards-compatibility.md) for verified product capabilities.

---

## A.1 Public-Key Infrastructure — Core Concepts

A **Public-Key Infrastructure (PKI)** is the set of policies, processes, hardware, software, and people needed to create, manage, distribute, use, store, and revoke digital certificates. At its heart, PKI answers a simple question: *"How do I know that this public key really belongs to the entity I'm communicating with?"*

PKI solves this by introducing a trusted third party — a **Certificate Authority (CA)** — that vouches for the binding between a public key and an identity.

### A.1.1 Trust Model

PKI trust is **hierarchical** by design:

```
Root CA
  └── Intermediate CA 1
        └── End-Entity Certificates (TLS server, client, code-signing)
  └── Intermediate CA 2
        └── End-Entity Certificates
```

- **Root CA**: Self-signed, trusted by all parties. Kept offline or in a Hardware Security Module (HSM) because its compromise destroys trust in the entire hierarchy.
- **Intermediate CA**: Issued by the Root CA. Holds a certificate that grants it authority to issue end-entity certificates. Can be online because revocation of an intermediate CA does not require rebuilding the root.
- **End-Entity Certificate**: Issued to a specific subject (server, client, application). The leaf certificate that is actually presented during TLS, code-signing, or document-signing.

**Cross-certification** and **mesh PKI** are alternative trust models used in federation scenarios, but the hierarchical model is dominant in both public Web PKI and enterprise private PKI.

---

## A.2 Digital Certificates — Anatomy

A digital certificate (X.509 v3 format) is a signed data structure that binds a public key to an identity. The core fields are:

| Field | Description | Example |
|---|---|---|
| **Subject** | The entity the certificate identifies | `CN=magrathea.local,O=Magrathea,C=IT` |
| **Issuer** | The CA that created and signed this certificate | `CN=Magrathea Root CA 2026,O=Magrathea,C=IT` |
| **Serial Number** | Unique identifier within the issuing CA's scope | `0xDEADBEEFCAFE` |
| **Not Before / Not After** | Validity period | `2026-01-01..2027-01-01` |
| **Public Key** | The public key being certified | RSA-4096, EC P-256, Ed25519 |
| **Signature Algorithm** | Algorithm used by the CA to sign the certificate | `sha256WithRSAEncryption`, `ecdsa-with-SHA256` |
| **Extensions** | Constraints, key usage, policies, and other metadata | See §A.2.1 |

### A.2.1 Critical Extensions

X.509 v3 extensions tell relying parties what the certificate is *allowed* to do:

- **Basic Constraints**: Marks a certificate as CA (`CA:TRUE`) or end-entity (`CA:FALSE`). A non-CA certificate cannot issue other certificates.
- **Key Usage**: Restricts the cryptographic operations:
  - `digitalSignature` — for signing (TLS, code-signing)
  - `keyEncipherment` — for RSA key transport in TLS
  - `keyAgreement` — for ECDH key agreement
  - `certSign` — for issuing certificates (CA only)
  - `crlSign` — for signing CRLs (CA only)
- **Extended Key Usage**: Refines the purpose:
  - `serverAuth` — TLS server
  - `clientAuth` — TLS client
  - `codeSigning` — Authenticode / macOS signing
  - `emailProtection` — S/MIME
- **Subject Alternative Names (SAN)**: DNS names, IP addresses, email addresses the certificate covers. **Required for TLS certificates since 2017** — common names are no longer authoritative.

---

## A.3 Cryptographic Keys — The Foundation

PKI rests on **asymmetric (public-key) cryptography**. Each entity has a key pair:

- **Private key**: Kept secret. Used to sign or decrypt.
- **Public key**: Shared openly. Used to verify signatures or encrypt.

### A.3.1 Algorithm Families

| Family | Key Sizes (bits) | Use Case | Status |
|---|---|---|---|
| **RSA** | 2048, 3072, 4096 | TLS, code-signing, document signing | Widely compatible; 2048-bit minimum for Web PKI |
| **ECDSA** (EC) | P-256, P-384, P-521 | TLS, blockchain, IoT | Faster, smaller keys; P-256 sufficient for most uses |
| **EdDSA** (Ed25519, Ed448) | 255, 448 | Modern TLS, SSH | Fastest, simplest; growing adoption |
| **DSA** | 1024, 2048 | Legacy | Deprecated for new use |

### A.3.2 Key Lifecycle

A cryptographic key passes through several states:

```
Pre-Activation → Active → Suspended → Deactivated → Destroyed
                       ↕
                   Compromised (immediate transition to Deactivated/Destroyed)
```

- **Pre-Activation**: Key generated but not yet approved for use.
- **Active**: Key is available for its intended operations.
- **Suspended**: Temporarily disabled pending investigation or renewal.
- **Deactivated**: Permanently disabled but still recoverable from backup.
- **Destroyed**: Key material is unrecoverable. Cryptographic destruction is distinct from physical destruction of storage media.

**Key usage constraints** are enforced at the application layer:
- A key marked `SIGN_ONLY` cannot be used for encryption.
- A key with exhausted nonce capacity cannot encrypt new data but can still decrypt existing ciphertexts.

---

## A.4 How the Pieces Fit Together

A typical PKI operation flow:

```
1. Entity generates a key pair
2. Entity creates a Certificate Signing Request (CSR) containing:
   - Subject identity
   - Public key
   - Requested extensions
3. CSR is submitted to a Registration Authority (RA) or CA
4. RA verifies the requestor's identity (out of band)
5. CA constructs the X.509 certificate with approved fields
6. CA signs the certificate with its private key
7. Certificate is returned to the requestor
8. Requestor installs the certificate and private key
9. Relying parties verify the certificate chain:
   a. Is the certificate within its validity period?
   b. Does the certificate chain to a trusted root?
   c. Are the extensions appropriate for the use case?
   d. Is the certificate not revoked?
```

Magrathea PKI Trust Engine implements steps 5, 6, and 9 through its KMS and X.509 certificate profile subsystems. See the product documentation for supported certificate profiles, issuance workflows, and policy evaluation.

---

## A.5 Revocation

When a certificate's trust is broken (private key compromised, entity leaves organization), the CA must **revoke** the certificate. Revocation is communicated through:

- **Certificate Revocation List (CRL)**: A signed, timestamped list of revoked certificate serial numbers. Published periodically by the CA.
- **Online Certificate Status Protocol (OCSP)**: A real-time protocol where a relying party asks the CA "Is this certificate still valid?" and receives a signed response.

CRLs are simpler but have latency. OCSP is real-time but requires the CA to run an OCSP responder. OCSP stapling (TLS handshake includes the OCSP response) reduces CA load and improves privacy.

---

## A.6 Hierarchy and Chains

A relying party builds a **certification path** (chain) from the end-entity certificate to a trusted root:

```
End-Entity Cert (leaf)
  ↑ Issued by Intermediate CA
Intermediate CA Cert
  ↑ Issued by Root CA
Root CA Cert (trust anchor, self-signed)
```

Chain validation checks:
1. Each certificate's issuer matches the next certificate's subject
2. Each certificate is within its validity period
3. Each CA certificate has `CA:TRUE` basic constraint
4. Path length constraints are respected
5. No certificate is revoked
6. All signatures verify

**Root CA trust is out of band** — browsers and operating systems ship with a preloaded set of trusted root certificates. In a private PKI, the enterprise distributes its root CA certificate to all managed systems.

---

## A.7 Common PKI Use Cases

| Use Case | Certificate Type | Typical Extensions |
|---|---|---|
| TLS server | Server certificate | `serverAuth`, SAN with DNS names |
| TLS client | Client certificate | `clientAuth`, SAN with email or DNS |
| Code signing | Code-signing certificate | `codeSigning` |
| Document signing | Document-signing certificate | `emailProtection` or custom |
| S/MIME email | Email certificate | `emailProtection`, SAN with email |
| CA operations | CA certificate | `certSign`, `crlSign`, `CA:TRUE` |
| SSH | SSH key (not X.509) | Public key only, no extensions |

---

## A.8 Security Considerations

### Private Key Protection
- Private keys must be stored in a secure keystore or HSM.
- Access to private keys should be restricted to authorized processes and personnel.
- Keys should be encrypted at rest using a Key Encryption Key (KEK) or master key.

### Certificate Pinning
- For high-value services, pinning the certificate or its public key (HPKP, now deprecated) prevents substitution attacks.
- Modern alternatives: Expect-CT header, Certificate Transparency monitoring.

### Certificate Transparency (CT)
- Public CAs must submit certificates to CT logs.
- CT provides independent audit of certificate issuance.
- Private PKI may optionally use CT for internal audit.

---

## A.9 Glossary

| Term | Definition |
|---|---|
| **Asymmetric cryptography** | Cryptographic system using a public/private key pair |
| **CA** | Certificate Authority — the trusted entity that issues certificates |
| **CRL** | Certificate Revocation List — a signed list of revoked certificates |
| **CSR** | Certificate Signing Request — PKCS#10 request for a certificate |
| **HSM** | Hardware Security Module — tamper-resistant hardware for key storage |
| **OCSP** | Online Certificate Status Protocol — real-time revocation checking |
| **RA** | Registration Authority — verifies identity before certificate issuance |
| **SAN** | Subject Alternative Name — DNS/IP/email identities in a certificate |
| **Trust anchor** | A self-signed root certificate that is trusted by a relying party |
| **X.509** | ITU-T standard for public-key certificate format |

---

## A.10 References and Further Reading

| Resource | Description |
|---|---|
| RFC 5280 | Internet X.509 Public Key Infrastructure Certificate and CRL Profile |
| RFC 3647 | Internet X.509 Public Key Infrastructure — Certificate Policy and Certification Practices Framework |
| RFC 4211 | Internet X.509 Public Key Infrastructure — Certificate Request Message Format (CMC) |
| RFC 2986 | PKCS #10 — Certification Request Syntax Standard |
| RFC 6962 | Certificate Transparency |
| NIST SP 800-32 | Public Key Technology and the PKI |
| CA/Browser Forum | Baseline Requirements for the Issuance and Management of Publicly-Trusted Certificates |

---

> ⚠️ **Non-claim**: This appendix provides educational background only. It does not assert that Magrathea PKI Trust Engine implements any specific standard, certification scheme, or regulatory framework. For verified product capabilities, see the product documentation and the Standards Compatibility Matrix (Appendix B).
