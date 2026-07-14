# ADR 0007 — Sequence KMS custody adapters by assurance profile

## Status

Accepted as an architectural decision.

Implementation status (KMS signing evidence checked 2026-07-14): partially implemented. `PlainFileKeyStoreAdapter` provides restricted development/bootstrap plaintext PKCS#8 custody behind provider-neutral application contracts. In addition to validated key lifecycle and restricted-custody slices, `REQ-KMS-SIGNING-001` through `007` are `@implemented-and-validated` through 9/9 executable examples and 102/102 steps. Provider-neutral `signContent` and `verifyContent` retain original-content processing exactly once with `SHA_256_WITH_ECDSA`, DER ECDSA-Sig-Value output, typed usage and lifecycle denials before provider invocation, and `VALID` or `INVALID` completed verification. Separate provider-neutral `signPrehashed` explicitly binds SHA-256 to exactly 32 digest bytes. The JCA infrastructure maps original content to `SHA256withECDSA` and maps the validated digest to raw ECDSA through `NONEwithECDSA`, without rehashing; wrong digest length is rejected with a typed error before provider access, and the returned signature remains DER ECDSA-Sig-Value.

This implementation remains non-compliant and is not approved for regulated, public-trust, qualified-CA, or production custody. The validated signing slice does not establish broader malformed-signature/input coverage, separately acceptance-validated prehashed lifecycle or usage denials, encrypted storage, an HSM or PKCS#11 signing adapter, signing audit, an external API or server, authentication or authorization adapters, external immutable audit, deployed end-to-end behavior, production operation, certification, or compliance.

## Context

ADR 0006 establishes KMS as the sole provider-neutral custody boundary. It identifies encrypted software custody as the default target and a generic `PKCS11Adapter` as an optional HSM integration, while keeping provider and device mechanisms hidden from KMS consumers.

Initial KMS key-generation behavior needs a usable development and bootstrap custody path before the encrypted software store is available. That sequencing must not make plaintext file custody appear suitable for production CA keys or turn an initial hardware integration into a product-wide provider endorsement.

Cryptographic algorithm support, PKCS#11 protocol compatibility, device selection, module validation, qualified signature-device status, and operational compliance are distinct concerns. A deployment cannot infer regulatory, public-trust, or qualified-CA suitability from an algorithm list or a successful PKCS#11 connection.

## Decision

### Development and bootstrap custody

`PlainFileKeyStoreAdapter` is permitted only as a development and bootstrap adapter for initial KMS key-generation work. It is non-compliant and not production-approved for private keys used by regulated CAs, public-trust CAs, or qualified CAs.

The adapter must not be presented as secure production custody, an encrypted software key store, an HSM substitute, or evidence of conformance. Packaging and configuration must make its restricted assurance profile explicit and must not silently select it for a production profile.

Encrypted software custody remains planned as the portable software-backed production target. Its absence does not block initial key-generation behavior through the explicitly restricted `PlainFileKeyStoreAdapter`. This sequencing does not waive executable requirements and validation for opaque handles, non-disclosure of private key material, authorization, audit, lifecycle behavior, durability, failure semantics, or the encrypted store's future master-key, unseal, recovery, rotation, and envelope controls.

### Provider-neutral KMS boundary

KMS consumers continue to use provider-neutral key lifecycle and cryptographic-operation contracts. Consumer requests, responses, domain types, and opaque key handles must not expose file formats, PKCS#11 slots or mechanisms, Nitrokey identifiers, HSM vendor details, or other custody-provider implementation details.

Custody selection and provider translation remain internal to KMS policy, application, and infrastructure boundaries. Introducing an initial adapter does not permit X.509, SSH, CVC, delivery components, or product assemblies to access custody implementations directly.

### Generic PKCS#11 adapter and initial integration target

`PKCS11Adapter` remains the generic KMS-to-HSM adapter. Nitrokey is the initial integration target used to establish that adapter path; it is not the adapter identity, a commitment that only Nitrokey devices are supported, or an endorsement or support claim for any Nitrokey product.

Provider-specific discovery, configuration, credentials, quirks, and validation belong behind the generic adapter boundary or in provider-specific infrastructure configuration. They must not alter the published KMS contract.

Implementing PKCS#11 support demonstrates only the validated interoperability behavior covered by its evidence. PKCS#11 support by itself makes no certification, regulatory-compliance, public-trust suitability, qualified-signature, QSCD, or HSM-validation claim.

### Assurance and compliance profiles

Any deployment profile that requires regulated, public-trust, or qualified-CA private-key custody must require an appropriately validated HSM, QSCD, cryptographic module, or combination applicable to that profile, together with the required operational controls and evidence. Applicable controls include provisioning and activation ceremonies, role separation, authentication and authorization, key backup or recovery rules, audit, physical and logical security, lifecycle management, incident handling, and evidence that the evaluated configuration is the configuration being operated.

Algorithm availability and key size are necessary cryptographic capabilities where a profile requires them, but they are not sufficient evidence of device validation, qualified status, trustworthy operation, or compliance.

## Consequences

Initial provider-neutral key-generation behavior can proceed without waiting for encrypted software custody, while the restricted plaintext adapter keeps that work outside production assurance claims.

Development and bootstrap environments gain a simple custody path, but they must prevent production-profile selection and clearly communicate that private key material lacks production-approved protection. Tests and documentation must distinguish adapter interoperability from security assurance.

Encrypted software custody remains necessary for the planned portable production path and requires its own executable security requirements and validation. This ADR does not claim that path is complete or approved.

Nitrokey-focused integration can provide concrete feedback for the generic PKCS#11 boundary without coupling KMS consumers to a vendor. Supporting further PKCS#11 devices may still require provider-specific infrastructure work and independent validation.

Compliance remains deployment-profile and evidence dependent. Operators cannot derive a compliance statement from Magrathea's algorithm taxonomy, adapter name, PKCS#11 connectivity, or selected hardware alone.

## Alternatives Considered

Blocking all key-generation work until encrypted software custody exists was rejected because an explicitly restricted development/bootstrap adapter can validate provider-neutral lifecycle behavior without representing production custody.

Treating plaintext file custody as the initial general-purpose software backend was rejected because it would blur the development boundary and create an unacceptable basis for regulated, public-trust, or qualified-CA private keys.

Naming the HSM adapter after Nitrokey was rejected because the architectural port is PKCS#11-oriented and provider neutral; the first integration target must not become the consumer-visible abstraction.

Treating PKCS#11 interoperability or supported algorithms as proof of certification or compliance was rejected because assurance depends on the applicable validated module or device, its evaluated configuration, operational controls, and retained evidence.

## Evidence

* [ADR 0006 — Separate KMS and certificate bounded contexts from product deployment](0006-separate-kms-and-certificate-contexts-from-product-deployment.md) establishes the provider-neutral KMS custody boundary and generic hardware-adapter model. This ADR refines its custody implementation sequence without superseding its bounded-context or dependency decisions.
* [KMS key lifecycle requirements](../../features/kms/key-lifecycle.feature) are authoritative for current lifecycle status; `REQ-KMS-KEY-LIFECYCLE-001` establishes restricted generation behind provider-neutral contracts.
* Commit `bbaaa29` scaffolds the KMS lifecycle modules. Commit `727aa685` implements and validates the restricted EC P-256 generation path through provider-neutral application contracts, including 128-bit CSPRNG base64url opaque handles, plaintext PKCS#8 custody, DER SubjectPublicKeyInfo-only responses, an injected `Clock`, and `KeyAuditPort`. Commit `9502c56` records the requirement's `@implemented-and-validated` status.
* [KMS content-signing requirements](../../features/kms/key-signing.feature) mark `REQ-KMS-SIGNING-001` through `007` `@implemented-and-validated`. Requirements `001` through `005` retain provider-neutral original-content signing and verification, infrastructure-only `SHA256withECDSA`, DER/once-hashed success semantics, typed pre-provider denials, and `VALID`/`INVALID` verification. Requirements `006` and `007` add the provider-neutral SHA-256-bound exactly-32-byte digest contract, typed wrong-length rejection before provider access, and infrastructure-only raw ECDSA through `NONEwithECDSA` without rehashing while retaining DER output. Fresh validation on 2026-07-14 ran `mvn -pl trust-engine-kms-acceptance-tests -am -Dtest=KmsKeySigningCucumberTest -Dsurefire.failIfNoSpecifiedTests=false test`: 9/9 executable examples and 102/102 steps passed.
* Signing implementation evidence is at HEAD `71e99ff69454d8ba0b3a7b0dfde45118aa39d0de`. C4 synchronization commit `2594ea96c00239a342479d92088d3a8302abad0d` changed only `docs/c4/workspace.dsl` above that implementation evidence; the signing feature and KMS implementation/test trees are unchanged.
* [Product delivery requirements](../../features/platform/product-delivery-variants.feature) require custody adapters to remain internal to KMS and remain `@not-implemented` or `@placeholder`.
* [C4 architecture model](../c4/workspace.dsl) records the provider-neutral original-content and prehashed signing contracts and internal JCA content-signing, verification, and raw-prehashed adapters together with the restricted `PlainFileKeyStoreAdapter`, the planned `EncryptedSoftwareKeyStoreAdapter`, and the generic planned `PKCS11Adapter`; it is architecture documentation, not production or compliance evidence.

## Related Requirements

* `REQ-KMS-KEY-LIFECYCLE-001` — `@implemented-and-validated`; restricted development/bootstrap EC P-256 generation through provider-neutral contracts.
* `REQ-KMS-SIGNING-001` through `005` — `@implemented-and-validated`; restricted provider-neutral original-content signing and verification through internal JCA adapters.
* `REQ-KMS-SIGNING-006` — `@implemented-and-validated`; restricted provider-neutral SHA-256 prehashed signing through raw JCA ECDSA without rehashing.
* `REQ-KMS-SIGNING-007` — `@implemented-and-validated`; exact 32-byte SHA-256 digest binding and typed wrong-length rejection before provider access.
* `req-platform-product-delivery-002` — `@not-implemented`; KMS-internal custody integrations.

## Related ADRs

* [ADR 0006 — Separate KMS and certificate bounded contexts from product deployment](0006-separate-kms-and-certificate-contexts-from-product-deployment.md)
