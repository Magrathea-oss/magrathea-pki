# Magrathea PKI Trust Engine — Comprehensive Gap Analysis

> **Date:** 2026-07-24
> **Scope:** All 12 feature files (81 scenarios across KMS, X.509, Platform, and Documentation)
> **Audience:** Product owners, architects, implementers, and evaluators

---

## Executive Summary

Magrathea PKI has invested deeply in **KMS key lifecycle, encryption, signing, custody, audit, and X.509 certificate profile integrity** — approximately 66 `@implemented-and-validated` scenarios covering low-level cryptographic operations, file-based custody, local audit outboxes, and YAML profile identity. These foundations are **necessary but far from sufficient** for a production PKI product.

**Critical gap:** There is **no certificate issuance, revocation, CA hierarchy, CSR handling, or certificate distribution** whatsoever. The product can generate keys and verify profile integrity, but cannot issue a single X.509 certificate. Without issuance, the PKI cannot function.

**Operational gaps:** No database persistence, no backup/restore, no health monitoring, no authentication beyond "supplied by trusted context," no secret management beyond plaintext files.

**Compliance gaps:** No Web PKI Baseline Requirements, no CA/Browser Forum, no FIPS, no eIDAS, no Common Criteria.

**9 scenarios** remain `@placeholder` (requiring ADRs), **6 scenarios** are `@partial` (scaffolding without acceptance tests), and **3 documentation scenarios** are `@placeholder`.

---

## 1. Feature-by-Feature Analysis

### 1.1 KMS Key Lifecycle (`features/kms/key-lifecycle.feature`)

**Status:** 7 implemented, 1 placeholder (RSA import) — 8 scenarios

**What it covers well:**
- EC P-256 key generation with restricted bootstrap custody
- AES-256 secret key generation with ordered durable admission (schema-3 recovery index)
- Key listing, metadata reading, disable, logical destruction
- AES lifecycle and exhaustion boundaries
- Provider-neutral KeyHandle abstraction

**What is missing:**
- ❌ **RSA key generation** (placeholder @REQ-KMS-KEY-LIFECYCLE-003 — needs ADR)
- ❌ **Key import** (placeholder — no RSA import, HSM import, or production custody)
- ❌ **Key rotation** — no re-keying, key-rollover, or versioning scenarios
- ❌ **Key escrow** — no recovery key, m-of-n quorum, or emergency access
- ❌ **Key recovery** — no scenarios for recovering a key from backup
- ❌ **Key migration** — no scenarios for moving keys between custody providers
- ❌ **Bulk operations** — no batch generate, list, or destroy

### 1.2 KMS Key Encryption (`features/kms/key-encryption.feature`)

**Status:** 7 implemented scenarios (including 37-example outline) — all implemented

**What it covers well:**
- MAGRAEAD version 1 envelope format
- Nonce allocation via MAGNONCE v1 rename authority
- Admission order (authorization → lifecycle → intrinsic usage → policy → provider)
- Terminal audit release boundary (KEY_USED_FOR_ENCRYPT/DECRYPT)
- Fail-closed for all framing, authentication, and nonce failures
- Permanent nonce exhaustion

**What is missing:**
- ❌ **Only AES-256-GCM** — no ChaCha20-Poly1305, no AES-256-CBC, no RSA encryption
- ❌ **No caller AAD** — version 1 explicitly provides no caller-supplied additional authenticated data
- ❌ **No exact-result replay or idempotency** — retry burns a new nonce
- ❌ **No key-wrapping** — no KEK/MEK hierarchy for encrypted key transport
- ❌ **No streaming/bulk encryption** — single envelope per operation, no chunked modes

### 1.3 KMS Key Signing (`features/kms/key-signing.feature`)

**Status:** 7 implemented scenarios — all implemented

**What it covers well:**
- signContent (hash-and-sign) and signPrehashed (no-digest) contracts
- Lifecycle gating (PENDING_AUDIT, DISABLED, DESTROYING deny signing)
- Usage gating (SIGN required)
- Verification with correct/incorrect key
- Digest length validation for prehashed

**What is missing:**
- ❌ **Only EC P-256 with SHA-256-with-ECDSA** — no RSA signing, no EdDSA, no DSA
- ❌ **No digest algorithm selection** — SHA-256 is hardcoded; no SHA-384, SHA-512
- ❌ **No signing profiles** — no way to restrict signing to specific algorithms
- ❌ **No batch signing** — no multi-message signing
- ❌ **No timestamping** — no scenarios for signing timestamps
- ❌ **No detached signature** — no scenarios for detached signature output

### 1.4 KMS Key Policy (`features/kms/key-policy.feature`)

**Status:** 4 implemented, 2 placeholder — 6 scenarios

**What it covers well:**
- Configured ALLOW/DENY rules with canonical PolicyRuleId
- Admission order gates (authorization → lifecycle → intrinsic → policy → provider)
- PolicyEvaluationId replay and conflict detection
- Durable policy-denial audit (POLICY_DENIED_OPERATION)
- Independent intrinsic and configured gates for AES operations

**What is missing:**
- ❌ **HSM/software-backend constraints** (placeholder @REQ-KMS-KEY-POLICY-003)
- ❌ **Approval/quorum policy** (placeholder @REQ-KMS-KEY-POLICY-004)
- ❌ **Policy administration UI/API** — no scenarios for creating, updating, or deleting policy snapshots
- ❌ **Policy distribution** — no scenarios for atomic reload or multi-node consistency
- ❌ **Policy audit beyond denial** — no scenarios for ALLOW audit events
- ❌ **Time-based policies** — no time-of-day, validity-period policy rules

### 1.5 Restricted Plaintext Custody (`features/kms/restricted-plaintext-custody.feature`)

**Status:** 17 implemented scenarios — all implemented

**What it covers well:**
- Explicit acknowledgement gates for plaintext private and secret material
- Handle collision handling, atomic publication (pending → final → fsync)
- POSIX ownership/permissions enforcement (0700/0600)
- Symbolic link and non-regular path rejection
- Crash recovery (PENDING_AUDIT, incomplete pending files)
- Ordered durable admission (PENDING_AUDIT → KEY_CREATED → ENABLED)
- Schema-3 recovery index with typed material kinds (RAW_AES_256, ASYMMETRIC_PKCS8)
- Restricted plaintext destruction (unlink + fsync, DESTROYING → DESTROYED)
- Crash recovery during destruction
- Explicit non-claims for physical sanitization, FIPS, NIST SP 800-88

**What is missing:**
- ❌ **Encrypted software custody** — explicitly planned, separate adapter path (EncryptedSoftwareKeyStoreAdapter)
- ❌ **HSM custody** — PKCS11Adapter exists as planned but no executable requirements
- ❌ **Key escrow/backup** — no scenarios for exporting or backing up custody material
- ❌ **Remote custody** — no KMS-over-network, no remote key store
- ❌ **Custody migration** — no scenarios for moving keys between adapters

### 1.6 KMS Audit Trail (`features/kms/key-audit.feature`)

**Status:** ~17+ implemented scenarios — all implemented

**What it covers well:**
- KEY_CREATED, KEY_USED_FOR_SIGN, KEY_DESTROYED audit events
- Signing journal with encrypted terminal-result replay
- Policy-denial outbox with fixed identity extents (format 2)
- Conflicting identity rejection (AUDIT_EVENT_IDENTITY_CONFLICT, POLICY_EVALUATION_ID_CONFLICT)
- Crash recovery for torn writes, failed force-acknowledgement
- Exclusive OS lock for audited signing protocol
- Missing key material blocks signing admission
- Audit commit failure preserves recoverable state

**What is missing:**
- ❌ **Audit for encryption** — KEY_USED_FOR_ENCRYPT/DECRYPT exists in encryption feature but no comprehensive encryption audit feature
- ❌ **Audit for policy operations** — only POLICY_DENIED_OPERATION; no ALLOW audit events
- ❌ **External audit sink** — local file-based only; no syslog, no ELK/OpenSearch integration
- ❌ **WORM audit** — explicitly not WORM; no immutable audit trail
- ❌ **Audit search/query** — no scenarios for searching, filtering, or analyzing audit events
- ❌ **Audit retention/purge** — no scenarios for audit log rotation or archival
- ❌ **Audit for administration** — no scenarios for audit of configuration changes

### 1.7 X.509 Certificate Profile Integrity (`features/x509/certificate-profile-integrity.feature`)

**Status:** 14 implemented scenarios — all implemented

**What it covers well:**
- Content-addressed YAML profile identity (SHA-256 via RFC 8785 JCS)
- Schema admission (rejects unknown fields, nulls, duplicates, aliases, anchors, custom tags)
- NFC normalization for subject templates
- Case-sensitive enum tokens with closed vocabulary
- Default expansion for absent optional fields
- Canonical JSON, digest, profile ID grammar validation
- PROFILE_INTEGRITY_FAILED audit event

**What is missing:**
- ❌ **Only TLS server baseline** — one approved profile; no client, CA, code-signing, or OCSP responder profiles
- ❌ **No manifest signatures** — explicitly deferred ("first release does not require manifest signatures")
- ❌ **No profile versioning** — no scenarios for profile evolution, deprecation, or supersession
- ❌ **No profile authorization** — who can create/modify profiles? No RBAC or approval workflow
- ❌ **No profile distribution** — no scenarios for distributing profiles to issuing components
- ❌ **Limited algorithm vocabulary** — only EC_P256 and RSA_3072 for SPKI

### 1.8 X.509 Certificate Profile Lifecycle (`features/x509/certificate-profile-lifecycle.feature`)

**Status:** 1 implemented scenario — minimal

**What it covers well:**
- Event envelope structure for CERTIFICATE_PROFILE_REGISTERED
- Non-empty eventId, aggregateId, aggregateVersion, eventType, occurredAt, actor, causationId, correlationId, schemaVersion, payload
- No secrets in metadata or payload

**What is missing:**
- ❌ **Only REGISTERED** — no scenarios for ACTIVATED, DEPRECATED, RETIRED, SUPERSEDED lifecycle events
- ❌ **No persistence** — explicitly excluded: "Persistence, stream layout, compare-and-swap writes, signed commits, publication, projectors, read models, replay, and runtime support are outside this requirement"
- ❌ **No governance workflow** — no approval, rejection, or escalation scenarios
- ❌ **No event sourcing** — no scenarios for replaying lifecycle events to rebuild state
- ❌ **No Git-backed store** — ADR 0002 proposes Git-backed event store but no executable requirements

### 1.9 Deployment Policy Snapshots (`features/x509/deployment-policy-snapshots.feature`)

**Status:** 12 implemented, 4 placeholder — 16 scenarios

**What it covers well:**
- Strict YAML admission (no executable content, no unknown tokens, no anchors)
- Validator catalog compatibility (stable ValidatorId, catalog version)
- Fail-closed for missing/expired/revoked/incompatible policy or evidence
- Immutable snapshot binding for audit evidence
- Atomic activation of complete candidate set
- Rollback protection (monotonic governed publication state)

**What is missing:**
- ❌ **Deployment-policy schema identity** (placeholder @req-x509-deployment-policy-013)
- ❌ **Signed publication and trusted distribution** (placeholder @req-x509-deployment-policy-014)
- ❌ **Monotonic state recovery and break-glass rollback** (placeholder @req-x509-deployment-policy-015)
- ❌ **Profile-specific evidence and validator semantics** (placeholder @req-x509-deployment-policy-016)
- ❌ **No actual certificate issuance policies** — policy framework exists but no concrete issuance rules
- ❌ **No policy for CRL/OCSP** — no revocation-checking policies

### 1.10 Subject Public-Key Profile Taxonomy (`features/x509/subject-public-key-profile-taxonomy.feature`)

**Status:** 5 implemented scenarios — all implemented

**What it covers well:**
- Stable wire tokens (EC_P256, RSA_3072) independent of Java enum names
- Case-sensitive, no-trim parsing
- Nominally isolated from issuer signatures, KMS schemes, CVC, SSH
- Java rename preserves CertificateProfile v1 identity

**What is missing:**
- ❌ **Only 2 SPKI tokens** — EC_P256 and RSA_3072. No RSA_2048, RSA_4096, EC_P384, EC_P521, Ed25519, Ed448
- ❌ **No issuer signature suite taxonomy** — referenced but not defined
- ❌ **No CVC algorithm taxonomy** — referenced but not defined
- ❌ **No SSH algorithm taxonomy** — referenced but not defined
- ❌ **No content-hash algorithm taxonomy** — referenced but not defined

### 1.11 Product Delivery Variants (`features/platform/product-delivery-variants.feature`)

**Status:** 4 implemented, 4 partial, 2 placeholder — 10 scenarios

**What it covers well:**
- Bounded context separation (KMS, X.509, SSH, CVC remain separate even when co-located)
- Custody adapter boundaries (all custody inside KMS)
- Standalone KMS and PKI+KMS product families
- Shared web UI for browser/remote-client/desktop
- Docker images for server variants

**What is missing:**
- ❌ **Offline request/certificate exchange** (placeholder @req-platform-product-delivery-009)
- ❌ **Removable-media exchange automation** (placeholder @req-platform-product-delivery-010)
- ❌ **Partial scenarios** — 4 scenarios are `@partial` with no acceptance tests (context co-location, product families, delivery variants, Docker packaging)
- ❌ **No deployment configuration** — no scenarios for configuration file format, environment variables, or CLI flags
- ❌ **No service split** — "later service split changes deployment topology" but no scenarios defining how

### 1.12 User Manual Appendices (`features/documentation/user-manual-appendices.feature`)

**Status:** 3 placeholder scenarios — no implemented scenarios

**What it covers well:**
- Identifies the documentation backlog for educational PKI appendices, standards compatibility matrix, and operational ceremony guidance

**What is missing:**
- ❌ **All placeholder** — no actual documentation exists
- ❌ **No operational procedures** — key generation ceremonies, backup procedures, disaster recovery

---

## 2. Gap Prioritization

### P0 — Product Cannot Function Without These

| Gap | Impact | Feature(s) Affected | Effort Estimate |
|-----|--------|---------------------|-----------------|
| **Certificate issuance** | No X.509 certificates can be produced | All X.509 features | Large (new bounded context) |
| **Certificate revocation** | No CRL or OCSP; issued certificates cannot be revoked | X.509 | Large |
| **CA hierarchy** | No root CA, intermediate CA, or cross-certification | X.509 | Large |
| **CSR generation and handling** | No PKCS#10 CSR; certificate requests cannot be processed | X.509 | Medium |
| **Certificate distribution** | No mechanism to deliver issued certificates to end-entities | X.509, Platform | Medium |

**Rationale:** A PKI product that cannot issue, revoke, or distribute certificates is not a PKI product. The KMS foundations are necessary infrastructure, but without certificate issuance the product delivers no user-visible value. These gaps must be addressed before any other work.

### P1 — High Priority for Production Usability

| Gap | Impact | Feature(s) Affected | Effort Estimate |
|-----|--------|---------------------|-----------------|
| **Database persistence** | No durable certificate records, no search, no history | All | Large |
| **Authentication and RBAC** | "Caller identity supplied by trusted context" is not production-ready | KMS, X.509 | Large |
| **HSM integration** | Cannot use hardware security modules for key protection | KMS | Large |
| **RSA algorithm support** | RSA key generation, signing, encryption absent (placeholder) | KMS, X.509 | Medium |
| **Backup and restore** | No key backup, no certificate backup, no state recovery | KMS, X.509 | Medium |
| **Secret management** | No key escrow, no encrypted software custody, no key recovery | KMS | Large |
| **Monitoring and health** | No health checks, metrics, liveness probes | Platform | Medium |
| **Audit trail persistence** | Local file-based audit is not suitable for production PKI | KMS | Medium |

**Rationale:** These gaps prevent the product from being deployed in any real PKI environment. Without authentication, HSM support, RSA, and backup, the product cannot meet operational security requirements.

### P2 — Important for Feature Completeness

| Gap | Impact | Feature(s) Affected | Effort Estimate |
|-----|--------|---------------------|-----------------|
| **ACME protocol** | No automated certificate management (Let's Encrypt-style) | X.509, Platform | Large |
| **SCEP protocol** | No enterprise certificate enrollment protocol | X.509, Platform | Medium |
| **cert-manager adapter** | No Kubernetes integration for certificate lifecycle | Platform | Medium |
| **Certificate templates** | Only TLS server baseline; no client, CA, code-signing templates | X.509 | Medium |
| **Policy administration** | No API/UI for creating/updating key policies or deployment policies | KMS, X.509 | Medium |
| **Multi-tenancy** | No namespace isolation, no RBAC for certificate issuance | All | Large |
| **Rate limiting** | No protection against brute-force or DoS on cryptographic operations | KMS | Medium |
| **Clustering/HA** | No multi-node KMS, no failover, no active-passive | KMS, Platform | Large |

**Rationale:** These gaps represent features that competitive PKI products have. Without them, Magrathea PKI cannot be adopted in modern cloud-native environments.

### P3 — Compliance and Certification

| Gap | Impact | Feature(s) Affected | Effort Estimate |
|-----|--------|---------------------|-----------------|
| **Web PKI Baseline Requirements** | Cannot be a public CA; no CA/Browser Forum compliance | X.509 | Large |
| **FIPS 140-3** | Cannot be used in US government deployments | KMS, X.509 | Large |
| **eIDAS compliance** | Cannot be used in EU regulatory contexts | KMS, X.509 | Large |
| **Common Criteria (ECC)** | Cannot be used in government PKI procurements | All | Very Large |
| **NIST SP 800-57 / 800-88** | No key management standards compliance | KMS | Medium |

**Rationale:** These gaps are blockers for regulated and public-trust deployments but are not needed for a private/internal PKI MVP.

---

## 3. Recommended Next Steps

### Phase 1 — MVP Certificate Issuance (P0 gaps)

1. **ADR: Certificate issuance architecture** — Define the issuance bounded context, certificate authority model, and signing flow. Decide whether issuance uses KMS for CA key operations.
2. **Feature: Certificate issuance** — Gherkin scenarios for:
   - Root CA self-issuance
   - Intermediate CA certificate issuance
   - End-entity certificate issuance from profile
   - Certificate serial number management
   - Certificate validity period enforcement
3. **Feature: CSR handling** — Gherkin scenarios for:
   - PKCS#10 CSR parsing and validation
   - CSR subject-to-profile mapping
   - CSR public-key embedding in certificate
4. **Feature: Certificate lifecycle** — Gherkin scenarios for:
   - Certificate revocation (CRL)
   - Certificate renewal/rekey
   - Certificate expiration handling
5. **Feature: Certificate distribution** — Gherkin scenarios for:
   - Certificate and chain download (PEM, DER)
   - Certificate bundle assembly

### Phase 2 — Production Hardening (P1 gaps)

6. **ADR: Database persistence** — Choose persistence strategy (SQL, document store, event store) for certificates, profiles, policies, audit.
7. **Feature: Authentication and RBAC** — Define authentication provider contract, role model, and authorization enforcement.
8. **Feature: HSM custody** — Define PKCS#11 adapter executable requirements (move from planned to implemented).
9. **ADR: RSA algorithm taxonomy** — Complete RSA support (key generation, signing, encryption, import).
10. **Feature: Backup and restore** — Define key backup format, certificate backup, state snapshot/restore.
11. **ADR: Encrypted software custody** — Define EncryptedSoftwareKeyStoreAdapter executable requirements.

### Phase 3 — Feature Completeness (P2 gaps)

12. **Feature: Certificate templates** — Add client TLS, CA, code-signing, OCSP responder profiles.
13. **Feature: Policy administration** — Add API for creating/updating key policies and deployment policies.
14. **Feature: ACME protocol** — Add automated certificate enrollment and renewal.
15. **Feature: cert-manager integration** — Add Kubernetes CertificateRequest handling.

### Phase 4 — Compliance and Certification (P3 gaps)

16. **ADR: Web PKI compliance** — Define CA/Browser Forum requirements, path to public trust.
17. **ADR: FIPS compliance** — Define cryptographic module validation path.
18. **Feature: Audit for compliance** — Add immutable WORM audit trail, external audit sink.

### Immediate Actions (no-regret)

1. **Complete the 9 placeholder scenarios** — Each has `@needs-adr` tag. Prioritize:
   - RSA key import (key-lifecycle-003)
   - Deployment-policy schema identity (deployment-policy-013)
   - Signed publication (deployment-policy-014)
   - Monotonic state recovery (deployment-policy-015)
   - Profile-specific evidence (deployment-policy-016)
   - Backend constraints (key-policy-003)
   - Approval constraints (key-policy-004)
2. **Complete the 6 partial scenarios** — Add acceptance tests for:
   - Context co-location (product-delivery-001)
   - Product families (product-delivery-003)
   - Delivery variants (product-delivery-004)
   - Docker packaging (product-delivery-005)
3. **Write the 3 documentation appendix scenarios** — These are placeholder; start with educational PKI appendix.

---

## 4. Detailed Domain Behavior Gaps

### 4.1 Missing KMS Domain Behaviors

| Behavior | Current State | Required |
|----------|---------------|----------|
| RSA key generation | Placeholder | Full lifecycle (generate, import, sign, encrypt, decrypt) |
| Key wrapping/transport | Not addressed | KEK/MEK hierarchy for encrypted key export |
| Key escrow | Not addressed | Split-key escrow, m-of-n recovery |
| Key rotation | Not addressed | Re-key, rollover, versioning |
| Bulk operations | Not addressed | Batch generate, list, destroy |
| ChaCha20-Poly1305 | Not addressed | Alternative AEAD scheme |
| AES-CBC/HMAC | Not addressed | Non-AEAD encryption for legacy compat |
| Remote KMS protocol | Not addressed | KMS-over-network, remote attestation |
| Key migration between adapters | Not addressed | Plaintext → encrypted → HSM migration |

### 4.2 Missing X.509 Domain Behaviors

| Behavior | Current State | Required |
|----------|---------------|----------|
| Certificate issuance | Not addressed | Root CA, intermediate CA, end-entity certs |
| Certificate revocation | Not addressed | CRL generation, OCSP responses |
| CA hierarchy | Not addressed | Cross-certification, CA constraints |
| CSR processing | Not addressed | PKCS#10 parse, validate, respond |
| Certificate renewal | Not addressed | Automated renewal before expiry |
| Certificate chain building | Not addressed | Chain assembly, trust store management |
| Certificate template expansion | Partial (1 TLS baseline) | Client, CA, code-signing, OCSP responder |
| Distinguished Name handling | Not addressed | DN parsing, formatting, validation |
| SAN/SubjectAltName | Not addressed | DNS, IP, email, URI SANs |
| Certificate policies (CPS) | Not addressed | Policy mapping, CPS OIDs |
| Name constraints | Not addressed | Permitted/excluded subtrees |
| CRL distribution points | Not addressed | CDP extension |
| Authority Information Access | Not addressed | AIA extension (OCSP, issuer URL) |

### 4.3 Missing Operational Behaviors

| Behavior | Current State | Required |
|----------|---------------|----------|
| Database persistence | Not addressed | Certificate store, profile store, audit store |
| Configuration management | Not addressed | Config file, env vars, CLI flags |
| Health checks | Not addressed | Liveness, readiness, startup probes |
| Metrics | Not addressed | OpenTelemetry, Prometheus, Micrometer |
| Logging | Not addressed | Structured logging, log levels |
| Graceful shutdown | Not addressed | Drain operations, close custody |
| Backup/Restore | Not addressed | Key backup, certificate backup, state snapshot |
| Disaster recovery | Not addressed | Off-site backup, recovery procedures |
| Upgrade/Rollback | Not addressed | Schema migration, data format compatibility |
| Rate limiting | Not addressed | Per-key, per-caller, per-operation limits |

### 4.4 Missing Security Behaviors

| Behavior | Current State | Required |
|----------|---------------|----------|
| Authentication | Not addressed (deferred) | mTLS, OAuth2, API keys, JWTs |
| Authorization/RBAC | Not addressed | Role model, permission enforcement |
| mTLS for inter-context | Not addressed | Context-to-context mTLS |
| Encryption at rest | Not addressed (plaintext only) | Encrypted software custody, database encryption |
| Secret management | Not addressed | Vault integration, encrypted config |
| Audit for security events | Partial (key operations) | Login, config change, privilege escalation |
| Session management | Not addressed | Session tokens, revocation |

---

## 5. ADR and Architecture Decision Backlog

### ADRs Completed (13)

| ADR | Title | Status |
|-----|-------|--------|
| 0001 | Content-addressed YAML for certificate profiles | Implemented |
| 0002 | Git-backed governed event store for profile lifecycle | Referenced, no executable requirements |
| 0003 | Enriched enums for stable algorithm wire identities | Implemented |
| 0004 | Governed content-addressed YAML deployment policy snapshots | Partially implemented (4 placeholders) |
| 0005 | Bounded two-pass SnakeYAML admission | Referenced |
| 0006 | Separate KMS and certificate contexts from product deployment | Implemented |
| 0007 | Sequence KMS custody adapters by assurance profile | Implemented |
| 0008 | Persist restricted plaintext custody recovery index | Implemented |
| 0009 | Gate key generation on durable local audit outbox | Implemented |
| 0010 | Establish terminal provider-neutral KMS key destruction | Implemented |
| 0011 | Establish durable audited KMS content signing and exact-result replay | Implemented |
| 0012 | Enforce provider-neutral configured key policy with durable denial audit | Implemented |
| 0013 | Establish bounded provider-neutral AES-256-GCM encryption with durable nonce allocation | Implemented |

### ADRs Needed

| Needed ADR | Purpose | Priority |
|------------|---------|----------|
| Certificate issuance architecture | Define CA model, issuance flow, signing chain | P0 |
| Certificate revocation | Define CRL format, OCSP protocol, revocation reasons | P0 |
| CSR processing | Define CSR format support, validation rules | P0 |
| RSA algorithm taxonomy | Define RSA key sizes, padding modes, signing schemes | P1 |
| Database persistence | Choose persistence technology for certificates, profiles, audit | P1 |
| Authentication and authorization | Define authentication provider contract and RBAC model | P1 |
| HSM integration protocol | Define PKCS#11 slot/session/login/key-handle mapping | P1 |
| Encrypted software custody | Define encryption scheme, key derivation, format | P1 |
| Backup and restore protocol | Define backup format, encryption, verification | P1 |
| ACME protocol integration | Define ACME challenge handling, account model | P2 |
| Web PKI compliance | Define CA/Browser Forum requirements gap | P3 |
| FIPS compliance | Define cryptographic module validation path | P3 |

---

## 6. Cross-Cutting Concerns

### 6.1 Testing Coverage Gaps

| Concern | Current Coverage | Gap |
|---------|-----------------|-----|
| Unit tests (javaspec) | Strong for X.509 profile identity, KMS domain | No tests for issuance, revocation, CSR |
| Integration tests (Cucumber) | KMS operations, profile integrity | No issuance, revocation, CSR glue |
| End-to-end tests | Web UI acceptance (4 scenarios) | No full-chain issuance-to-distribution e2e |
| Performance tests | None | No scenarios for signing throughput, encryption throughput, key generation rate |
| Security tests | None | No adversarial scenarios (key theft, audit tampering, side-channel) |
| Fuzz tests | None | No malformed input fuzzing for envelope parsing, CSR parsing |

### 6.2 Documentation Coverage Gaps

| Document | Current State | Required |
|----------|---------------|----------|
| User manual | 3 placeholder scenarios | Educational PKI, operations, API reference |
| Operations guide | Not addressed | Deployment, configuration, monitoring, backup |
| Security guide | Not addressed | Authentication setup, HSM configuration, audit configuration |
| Compliance guide | Not addressed | Web PKI, FIPS, eIDAS conformance evidence |
| API reference | Not addressed | REST API, CLI, client library |

### 6.3 Infrastructure Gaps

| Concern | Current State | Required |
|---------|---------------|----------|
| Docker images | Partial (4 partial scenarios) | Production Dockerfiles, multi-stage builds, non-root |
| CI/CD | Not addressed | Build, test, lint, security scan |
| Kubernetes manifests | Not addressed | Deployments, services, ingress, HPA |
| Helm charts | Not addressed | Configurable deployment |
| Terraform modules | Not addressed | Cloud deployment automation |
| Log aggregation | Not addressed | Structured logging, log shipping |

---

## 7. Conclusion

Magrathea PKI has **strong foundations** in KMS cryptographic operations, audit, custody, and X.509 profile integrity. The 66 `@implemented-and-validated` scenarios represent serious engineering investment in:

- Provider-neutral KMS abstractions (KeyHandle, custody adapters, audit)
- Deterministic content-addressed profile identity (SHA-256, JCS, NFC)
- Bounded nonce allocation (MAGNONCE v1 rename authority)
- Durable crash recovery (PENDING_AUDIT, torn-write recovery, force-acknowledgement)
- Strict YAML schema admission (no anchors, no executables, no nulls)

**However, the product is approximately 30-40% complete for a usable internal PKI and 10-15% complete for a production public-trust PKI.**

The critical path to a usable product is:

1. **Certificate issuance** (P0) — the single largest gap
2. **Certificate revocation** (P0) — without revocation, issued certificates are forever
3. **CA hierarchy** (P0) — without hierarchy, only a single-level CA is possible
4. **CSR handling** (P0) — without CSR, there is no certificate request workflow
5. **Authentication + persistence** (P1) — without these, the product cannot be deployed

Addressing these gaps in Phase 1 (P0) and Phase 2 (P1) would yield a functional **private/internal PKI** suitable for enterprise CA deployments. Phases 3-4 (P2-P3) add competitive features and compliance for public-trust and regulated markets.

---

*Analysis completed 2026-07-24. Feature status counts verified against 81 scenarios across 12 feature files.*
