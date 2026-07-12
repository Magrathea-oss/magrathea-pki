# ADR 0006 — Separate KMS and certificate bounded contexts from product deployment

## Status

Accepted as an architectural decision.

Implementation status: partially implemented. X.509 is mapped to `trust-engine-x509-domain`, `trust-engine-x509-application`, `trust-engine-x509-infrastructure`, and `trust-engine-x509-acceptance-tests`. KMS is mapped to `trust-engine-kms-domain`, `trust-engine-kms-application`, `trust-engine-kms-infrastructure`, and `trust-engine-kms-acceptance-tests`; KMS JavaSpec is GREEN at 6/6. `REQ-KMS-KEY-LIFECYCLE-001` is `@implemented-and-validated` for actual restricted development/bootstrap EC P-256 generation behind provider-neutral contracts, with 1/1 Cucumber scenario and 11/11 steps passing. Under ADR 0007 this narrow plaintext PKCS#8 custody path and acceptance-test audit spy provide no production assurance or compliance inference, and all remaining KMS scenarios are `@not-implemented`. SSH and CVC module families remain absent. No product assembly, shared web UI, GUI shell, local desktop runtime, server or externally exposed API, authentication adapter, durable audit, encrypted or HSM-backed custody, offline exchange workflow, Alpine container image, or deployed end-to-end path is claimed to exist.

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

Commit `c6702cd` completed the X.509 Maven extraction and removed the obsolete broad layer-module scaffold. The `trust-engine-x509-domain`, `trust-engine-x509-application`, `trust-engine-x509-infrastructure`, and `trust-engine-x509-acceptance-tests` source trees are byte-identical across that commit, so this is extraction-only evidence and does not claim new X.509 behavior. The implemented-only X.509 Cucumber suite remains GREEN at 35/35 scenarios and 178/178 steps, including taxonomy at 9/9 scenarios and 47/47 steps; X.509 JavaSpec remains GREEN at 16/16.

The four KMS modules provide a partial implementation: KMS JavaSpec is GREEN at 6/6, and `REQ-KMS-KEY-LIFECYCLE-001` passes 1/1 Cucumber scenario and 11/11 steps. The restricted development/bootstrap path performs actual EC P-256 generation through provider-neutral `KeyCustodyPort` and `KeyAuditPort` contracts, allocates an opaque handle from 16 bytes (128 bits) of CSPRNG entropy encoded as unpadded base64url, and returns only the public key as DER SubjectPublicKeyInfo. `GenerateKeyUseCase` uses an injected `Clock` and audit port, while acceptance validation observes the key-created event through an acceptance-test audit spy.

All remaining KMS scenarios remain `@not-implemented`. Under ADR 0007, the restricted plaintext PKCS#8 custody path and acceptance-test audit spy are not production assurance or compliance evidence. Production blockers remain authentication and authorization, durable audit, encrypted custody, HSM-backed custody, a server or externally exposed API, fsync and crash recovery, and the remaining key lifecycle and failure semantics.

## Consequences

KMS can evolve and be delivered independently, while every certificate protocol retains its own model and language. Protocol changes remain in their owning context and explicit ACL rather than leaking into provider-neutral key-management contracts.

A co-located first deployment can reduce initial operational complexity without creating a logical monolith. A later service split requires deployment, networking, security, and operations work, but it does not require redefining the C2 boundaries.

Centralizing all software, HSM, and TPM access in KMS provides one custody and signing boundary. It also makes KMS availability, authorization, auditing, and ACL compatibility foundational concerns for every dependent certificate context.

Using the encrypted Software Key Store by default permits operation without specialist hardware. Environments choosing an HSM or TPM must supply and validate the corresponding KMS adapter and operational controls; certificate contexts remain unchanged.

Sharing one web UI across `server-web`, `client-gui`, and `desktop-gui` reduces duplicated user-interface behavior, but the host shells and API endpoint selection must preserve the different remote and local trust boundaries. The self-contained desktop variant increases packaging and local-security responsibilities in exchange for offline administration.

Maintaining two product families across four delivery variants creates an assembly and validation matrix. Alpine-based server images add a concrete runtime packaging constraint. None of these variants should be advertised as available before its assembly and semantic validation exist.

The request/certificate offline exchange baseline supports deliberate transfer without prematurely defining media automation. Operators will need documented manual controls until a later decision and executable requirements approve an automated workflow.

The X.509 and KMS context module families now make part of the bounded-context decomposition explicit, and one restricted KMS generation behavior exists. The SSH and CVC context module families, remaining KMS behavior, product assemblies, and delivery modules remain as future work; they must preserve layer ownership and be introduced only when behavior-backed. The eight initial family/variant combinations remain planned or placeholder-only and are not product availability claims.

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
* KMS JavaSpec is GREEN at 6/6 across [`KmsKeyAlgorithm`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KmsKeyAlgorithm.java), [`KmsKeyUsage`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KmsKeyUsage.java), [`KeyLifecycleState`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KeyLifecycleState.java), [`KeyOrigin`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KeyOrigin.java), [`KeyHandle`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KeyHandle.java), and [`KeyMetadata`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KeyMetadata.java).
* [`REQ-KMS-KEY-LIFECYCLE-001`](../../features/kms/key-lifecycle.feature) is `@implemented-and-validated`: its [provider-neutral generation use case](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/key/GenerateKeyUseCase.java), restricted [`PlainFileKeyStoreAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/key/PlainFileKeyStoreAdapter.java), and [acceptance boundary](../../trust-engine-kms-acceptance-tests/src/test/java/com/magrathea/trustengine/apiadapter/kms/KmsKeyLifecycleSteps.java) pass 1/1 scenario and 11/11 steps. All remaining KMS scenarios remain `@not-implemented`.
* [ADR 0007](0007-sequence-kms-custody-adapters-by-assurance-profile.md) defines this implementation as restricted development/bootstrap plaintext PKCS#8 custody. It is not production assurance or compliance evidence and does not establish durable audit, authentication, a server or externally exposed API, encrypted or HSM-backed custody, or deployed end-to-end behavior.
* The implemented-only full reactor is GREEN at 36/36 Cucumber scenarios and 189/189 steps. The X.509-only 35/35-scenario and 178/178-step subset remains accurate.

## Related ADRs

* [ADR 0003 — Use enriched enums for stable algorithm wire identities](0003-use-enriched-enums-for-stable-algorithm-wire-identities.md), which separates certificate-protocol taxonomies from KMS/provider mechanisms.
