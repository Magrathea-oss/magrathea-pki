# ADR 0006 — Separate KMS and certificate bounded contexts from product deployment

## Status

Accepted as an architectural decision.

Implementation status (Platform Product Delivery Variants scaffolding added 2026-07-24): partially implemented. X.509 is mapped to `trust-engine-x509-domain`, `trust-engine-x509-application`, `trust-engine-x509-infrastructure`, and `trust-engine-x509-acceptance-tests`. KMS is mapped to `trust-engine-kms-domain`, `trust-engine-kms-application`, `trust-engine-kms-infrastructure`, and `trust-engine-kms-acceptance-tests`. `REQ-KMS-KEY-LIFECYCLE-001` validates actual restricted development/bootstrap EC P-256 generation behind provider-neutral contracts. `REQ-KMS-SIGNING-001` through `007` are `@implemented-and-validated` through 9/9 executable examples and 102/102 steps. Provider-neutral `signContent` and `verifyContent` are original-byte input contracts: with selected `SHA_256_WITH_ECDSA`, SHA-256 is applied exactly once inside KMS/JCA before ECDSA. The separate `signPrehashed` contract accepts an exactly-32-byte value that the caller asserts is a SHA-256 digest; KMS validates the selected algorithm and input shape but cannot prove digest provenance. Internal JCA adapters use the combined `SHA256withECDSA` mechanism for original bytes and the no-digest `NONEwithECDSA` mechanism for the validated caller-supplied value, preventing a second hash. These operation names describe input and trust boundaries, not a claim that elliptic-curve arithmetic directly processes arbitrary content. Both signing operations expose DER ECDSA-Sig-Value bytes rather than provider-native names. Wrong digest length is rejected with a typed error before provider access. SSH and CVC module families remain absent. No product assembly, shared web UI, GUI shell, local desktop runtime, server or externally exposed API, authentication adapter, signing audit, broader malformed-signature/input coverage, prehashed lifecycle/usage-denial acceptance coverage, PKCS#11/HSM signing adapter, external immutable audit, encrypted or HSM-backed custody, offline exchange workflow, Alpine container image, production support, compliance claim, or deployed end-to-end path is claimed to exist.

## Context

Magrathea needs to support key management independently while also providing certificate services for distinct protocols. Product packaging must not erase domain boundaries: deploying services in one process or product is a deployment choice, whereas bounded-context relationships define ownership and dependencies in the logical architecture.

The initial product line needs both networked operation and local/offline administration. Root CA and CVC administration can require a self-contained desktop deployment, while connected operators need browser and GUI clients backed by remote APIs. Private-key custody must remain behind one provider-neutral boundary regardless of whether keys reside in software, a generic HSM, or a TPM.

## Decision

### Bounded contexts and dependency direction

KMS is a foundational upstream bounded context and is independently deployable as a standalone capability.

X.509, SSH, and CVC are three separate downstream bounded contexts from the first C2 model onward. They are never collapsed into a generic certificate bounded context or into KMS. Each context owns its protocol language, certificate or credential semantics, policies, workflows, and lifecycle rules.

KMS owns provider-neutral contracts for key lifecycle and signing operations. Those contracts describe KMS concepts and capabilities without importing X.509, SSH, or CVC certificate types. Each certificate context maps its protocol-specific semantics to KMS contracts through an explicit anti-corruption layer (ACL). The dependency direction is from each certificate context toward KMS; KMS never depends on a certificate context.

All access to HSMs and TPMs passes through KMS. Certificate contexts, delivery adapters, and product assemblies must not bypass KMS to invoke those devices directly.

### KMS components and key-storage default

Within the KMS C3 model:

* `SoftwareKeyStoreAdapter` connects KMS contracts to the encrypted Software Key Store;
* `PKCS11Adapter` connects KMS contracts to a generic HSM; and
* `TPMAdapter` connects KMS contracts to a generic TPM.

The generic HSM and TPM are C2 data-store/device containers outside the KMS container, not additional business bounded contexts. Their adapters remain internal KMS components. No provider-specific container, adapter, or product identity is part of this decision.

The encrypted Software Key Store and `SoftwareKeyStoreAdapter` are the default key-storage path. HSM and TPM support are optional KMS integration paths and do not alter certificate-context dependencies.

### Product families and delivery variants

The initial product line has two product families:

1. **Standalone KMS**, containing KMS without X.509, SSH, or CVC.
2. **PKI+KMS**, containing KMS together with the separate X.509, SSH, and CVC bounded contexts.

Each family has four delivery variants:

* **server-api** exposes the product family's remote API;
* **server-web** serves the shared web UI for browser use, with backend operations performed through the product family's API;
* **client-gui** embeds the same shared web UI in a client shell and calls a remote `server-api`; and
* **desktop-gui** embeds the shared UI together with a local API and the applicable local contexts, requiring no remote server for its local workflows.

For PKI+KMS, `desktop-gui` supports disconnected/offline root CA and CVC administration. The baseline offline interchange consists of certificate requests entering the offline environment and issued certificates leaving it. Automated removable-media detection, import/export orchestration, and related media workflows are deferred placeholders, not implemented capabilities.

The initial PKI+KMS deployment co-locates KMS, X.509, SSH, and CVC. This co-location appears only in the Deployment View. A future deployment may split these contexts into separately operated services, but that changes deployment topology rather than the C2 bounded-context model or dependency direction.

### Container delivery

The `server-api` and `server-web` variants require Alpine-based Docker images for both product families. This is a target packaging constraint. Image definitions, assembled applications, and validation remain planned until the corresponding product assemblies exist.

### Current implementation and security boundary

Commit `c6702cd` completed the X.509 Maven extraction and removed the obsolete broad layer-module scaffold. The `trust-engine-x509-domain`, `trust-engine-x509-application`, `trust-engine-x509-infrastructure`, and `trust-engine-x509-acceptance-tests` source trees are byte-identical across that commit, so this is extraction-only evidence and does not claim new X.509 behavior. The implemented-only X.509 Cucumber suite remains GREEN at 36/36 scenarios and 186/186 steps, including taxonomy at 9/9 scenarios and 47/47 steps; X.509 JavaSpec remains GREEN at 16/16.

The four KMS modules provide a partial implementation. The restricted development/bootstrap path performs actual EC P-256 generation through provider-neutral `KeyCustodyPort` and `KeyAuditPort` contracts, allocates an opaque handle from 16 bytes (128 bits) of CSPRNG entropy encoded as unpadded base64url, and returns only the public key as DER SubjectPublicKeyInfo. `GenerateKeyUseCase` uses an injected `Clock` and audit port.

At implementation evidence HEAD `71e99ff69454d8ba0b3a7b0dfde45118aa39d0de`, the same module boundary supports provider-neutral `signContent`, `verifyContent`, and `signPrehashed`. The 9/9 executable examples and 102/102 steps for `REQ-KMS-SIGNING-001` through `007` validate that original bytes entering the `signContent` contract are hashed exactly once by JCA's combined `SHA256withECDSA` mechanism before ECDSA, with DER ECDSA-Sig-Value output, typed original-content usage and lifecycle denials before provider invocation, and `VALID`/`INVALID` verification. The separate prehashed path binds the request to declared SHA-256 and exactly 32 supplied bytes, validates the selected algorithm and exact shape before provider access, and delegates those bytes unchanged to JCA's no-digest `NONEwithECDSA` mechanism; it cannot prove caller-asserted digest provenance, but it does prevent rehashing or routing the value through a combined hash-and-sign operation. `JcaContentSigningAdapter`, `JcaContentVerificationAdapter`, and `JcaPrehashedSigningAdapter` perform these internal mappings; JCA names do not enter consumer contracts. C4 synchronization commit `2594ea96c00239a342479d92088d3a8302abad0d` changed only `docs/c4/workspace.dsl` above that implementation evidence.

Under ADR 0007, restricted plaintext PKCS#8 custody and its in-process application/infrastructure path are not production assurance or compliance evidence. Broader malformed-signature/input behavior, prehashed lifecycle and usage denial acceptance branches, PKCS#11/HSM signing integration, signing audit, external API/authentication/authorization, external immutable audit, deployed end-to-end operation, production deployment, and compliance remain outside the validated signing slice.

## Consequences

KMS can evolve and be delivered independently, while every certificate protocol retains its own model and language. Protocol changes remain in their owning context and explicit ACL rather than leaking into provider-neutral key-management contracts.

A co-located first deployment can reduce initial operational complexity without creating a logical monolith. A later service split requires deployment, networking, security, and operations work, but it does not require redefining the C2 boundaries.

Centralizing all software, HSM, and TPM access in KMS provides one custody and signing boundary. It also makes KMS availability, authorization, auditing, and ACL compatibility foundational concerns for every dependent certificate context.

Using the encrypted Software Key Store by default permits operation without specialist hardware. Environments choosing an HSM or TPM must supply and validate the corresponding KMS adapter and operational controls; certificate contexts remain unchanged.

Sharing one web UI across `server-web`, `client-gui`, and `desktop-gui` reduces duplicated user-interface behavior, but the host shells and API endpoint selection must preserve the different remote and local trust boundaries. The self-contained desktop variant increases packaging and local-security responsibilities in exchange for offline administration.

Maintaining two product families across four delivery variants creates an assembly and validation matrix. Alpine-based server images add a concrete runtime packaging constraint. None of these variants should be advertised as available before its assembly and semantic validation exist.

The request/certificate offline exchange baseline supports deliberate transfer without prematurely defining media automation. Operators will need documented manual controls until a later decision and executable requirements approve an automated workflow.

The X.509 and KMS context module families now make part of the bounded-context decomposition explicit, and behavior-backed KMS slices include restricted generation, original-content signing/verification, and explicitly SHA-256-bound prehashed signing behind provider-neutral contracts. The SSH and CVC context module families, unimplemented KMS requirements, product assemblies, and delivery modules remain future work; they must preserve layer ownership and be introduced only when behavior-backed. The eight initial family/variant combinations remain planned or placeholder-only and are not product availability claims.

## Alternatives Considered

Collapsing X.509, SSH, and CVC into one certificate bounded context was rejected because their protocol semantics, policies, and lifecycle models differ and must remain independently evolvable.

Treating the initial co-located PKI+KMS process as one C2 container was rejected because deployment convenience must not redefine logical bounded contexts.

Letting certificate contexts call HSMs or TPMs directly was rejected because it duplicates provider coupling and bypasses the provider-neutral KMS custody boundary.

Making hardware-backed storage the default was rejected because the product must remain usable without specialist devices. The encrypted Software Key Store is the portable default while hardware integrations remain optional.

Creating separate user-interface implementations for browser, client, and desktop variants was rejected in favor of a shared web UI embedded or served by the appropriate host.

Defining automated removable-media handling now was deferred because only request/certificate exchange is approved as the initial offline baseline.

## Evidence

* [C4 architecture model](../c4/workspace.dsl) records the approved context, component, product-family, delivery-variant, and deployment topology.
* The repository's root [`pom.xml`](../../pom.xml) maps the current `trust-engine-x509-*` and `trust-engine-kms-*` domain, application, infrastructure, and acceptance-test module families; it is not evidence that target product assemblies exist.
* KMS domain specifications cover [`KmsKeyAlgorithm`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KmsKeyAlgorithm.java), [`KmsKeyUsage`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KmsKeyUsage.java), [`KeyLifecycleState`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KeyLifecycleState.java), [`KeyOrigin`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KeyOrigin.java), [`KeyHandle`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KeyHandle.java), and [`KeyMetadata`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KeyMetadata.java); current signing evidence is supplied separately by the executable requirements below.
* [`REQ-KMS-KEY-LIFECYCLE-001`](../../features/kms/key-lifecycle.feature) is `@implemented-and-validated`: its [provider-neutral generation use case](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/key/GenerateKeyUseCase.java), restricted [`PlainFileKeyStoreAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/key/PlainFileKeyStoreAdapter.java), and [acceptance boundary](../../trust-engine-kms-acceptance-tests/src/test/java/com/magrathea/trustengine/apiadapter/kms/KmsKeyLifecycleSteps.java) establish the restricted generation path.
* [`REQ-KMS-SIGNING-001` through `007`](../../features/kms/key-signing.feature), provider-neutral [`SignContentUseCase`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/key/SignContentUseCase.java), [`VerifyContentUseCase`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/key/VerifyContentUseCase.java), and [`SignPrehashedUseCase`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/key/SignPrehashedUseCase.java), domain [`Sha256PrehashedDigest`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/signing/Sha256PrehashedDigest.java), and internal [`JcaContentSigningAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/key/JcaContentSigningAdapter.java), [`JcaContentVerificationAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/key/JcaContentVerificationAdapter.java), and [`JcaPrehashedSigningAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/key/JcaPrehashedSigningAdapter.java) establish the validated original-content and prehashed slices.
* Fresh validation on 2026-07-14 ran `mvn -pl trust-engine-kms-acceptance-tests -am -Dtest=KmsKeySigningCucumberTest -Dsurefire.failIfNoSpecifiedTests=false test`: 9/9 executable examples and 102/102 steps passed.
* [ADR 0007](0007-sequence-kms-custody-adapters-by-assurance-profile.md) defines this implementation as restricted development/bootstrap plaintext PKCS#8 custody. It is not production assurance or compliance evidence and does not establish external immutable audit, authentication, a server or externally exposed API, encrypted or HSM-backed custody, or deployed end-to-end behavior.

## Implementation Evidence (2026-07-24)

The following scaffolding exists for the Platform Product Delivery Variants feature:

**Assembly modules:** 8 assembly module POMs created (2 families × 4 variants: standalone-kms-server-api, standalone-kms-server-web, standalone-kms-client-gui, standalone-kms-desktop-gui, pki-kms-server-api, pki-kms-server-web, pki-kms-client-gui, pki-kms-desktop-gui). Each assembly packages the applicable bounded contexts without collapsing C2 boundaries.

**Alpine Dockerfiles:** 4 Alpine Dockerfiles created (standalone-kms-server-api, standalone-kms-server-web, pki-kms-server-api, pki-kms-server-web). These are scaffolded Dockerfiles, not validated production images. `client-gui` and `desktop-gui` variants do not require Docker images.

**C4 model:** Product family groups added to `docs/c4/workspace.dsl`:
- Standalone KMS group (KMS container only)
- PKI+KMS group (KMS + X.509 CA + SSH CA + CVC CA)
- `Docker` tag on `server-api` and `server-web` containers (Alpine packaging constraint)
- `Desktop` tag on `client-gui` and `desktop-gui` containers (shared web UI embedding)

**Frontend variants remain `@not-implemented`:** `server-web` (REQ-006), `client-gui` (REQ-007), and `desktop-gui` (REQ-008) have no built frontend. Offline exchange requirements (REQ-009, REQ-010) remain `@placeholder`.

**ARC42 status updates:**
- Chapter 5 (Building Block View): Product family groups documented as `implementation-informed`
- Chapter 7 (Deployment View): Docker deployment constraints and 4 Dockerfiles documented as `implementation-informed`
- Chapter 12 (Glossary): Product family, Delivery variant, and Assembly module terms added
- Appendix (Requirements): Statuses updated — REQ-001/003-005 `@partial`, REQ-002 `@implemented-and-validated`, REQ-006-008 `@not-implemented`, REQ-009-010 `@placeholder`

C4 workspace committed at `288d342`. ADR 0006 remains accepted with partial implementation.

## Related ADRs

* [ADR 0003 — Use enriched enums for stable algorithm wire identities](0003-use-enriched-enums-for-stable-algorithm-wire-identities.md), which separates certificate-protocol taxonomies from KMS/provider mechanisms.
