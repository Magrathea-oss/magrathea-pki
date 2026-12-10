# ADR 0003 — Use enriched enums for stable algorithm wire identities

## Status

Accepted as an architectural decision.

Implementation status (KMS signing evidence checked 2026-07-14): the X.509 profile enriched enums and subject-public-key taxonomy acceptance boundary are implemented and validated. `SubjectPublicKeyProfile`, `KeyUsage`, and `ExtendedKeyUsage` carry explicit immutable wire tokens, application parsing preserves exact lookup behavior, and certificate-profile canonicalization serializes those tokens. All five taxonomy requirements are `@implemented-and-validated` through 9/9 Cucumber scenarios and 47/47 steps. KMS has implementation-backed provider-neutral key, signing-scheme, and digest types: `REQ-KMS-KEY-LIFECYCLE-001` validates restricted development/bootstrap EC P-256 generation, and `REQ-KMS-SIGNING-001` through `007` validate original-content signing/verification plus the explicitly SHA-256-bound prehashed operation through 9/9 executable examples and 102/102 steps. `signContent` and `verifyContent` retain provider-neutral `SHA_256_WITH_ECDSA` semantics over original content exactly once. Separate `signPrehashed` accepts only an explicitly labelled SHA-256 digest of exactly 32 bytes; the typed digest-length invariant is established before provider access. JCA names remain confined to infrastructure: `SHA256withECDSA` for original content and raw `NONEwithECDSA` for the already-computed digest, without rehashing. Both signing paths return DER ECDSA-Sig-Value bytes. This evidence does not establish broader malformed-signature/input coverage, prehashed usage or lifecycle denial acceptance branches, PKCS#11/HSM signing, signing audit, issuer-signature, CVC, SSH, content-hash, deployment-policy, external API/authentication/authorization, deployed end-to-end, production, compliance, or standards-profile behavior.

## Context

PKI algorithm names are not one interchangeable vocabulary. A subject public-key encoding, a certificate issuer signature, a provider mechanism, a CVC algorithm, an SSH algorithm, and a content hash have different semantics and often different wire identifiers and parameter rules. Combining them into a flat `Algorithm` or `PublicKeyAlgorithm` type would permit invalid combinations and obscure protocol boundaries.

The pure domain now uses [`SubjectPublicKeyProfile`](../../trust-engine-x509-domain/src/main/java/com/magrathea/trustengine/x509/profile/SubjectPublicKeyProfile.java), an enriched Java enum with explicit immutable wire tokens and exact case-sensitive lookup. CertificateProfile v1 retains `EC_P256` and `RSA_3072` and admits the pure ML-DSA and SLH-DSA laboratory profile tokens under [ADR 0001](0001-use-content-addressed-yaml-for-certificate-profiles.md), `REQ-X509-SUBJECT-PUBLIC-KEY-PROFILE-001`, `REQ-X509-SUBJECT-PUBLIC-KEY-PROFILE-002`, and the [profile-integrity requirements](../../features/x509/certificate-profile-integrity.feature). The bounded YAML reader and application taxonomy boundary now provide scenario-level validation.

Primary-source profiles materially diverge. The following examples are scoped to the cited editions, reviewed on 2026-07-11, and must not be generalized into one timeless allow-list:

* [ETSI TS 119 312 V1.5.1 (2024-12)](https://www.etsi.org/deliver/etsi_ts/119300_119399/119312/01.05.01_60/ts_119312v010501p.pdf) defines trust-service cryptographic suites, recommendations, and transition periods, including choices that do not match the WebPKI set.
* [CA/B Forum TLS Baseline Requirements v2.2.8 (2026-06-16)](https://github.com/cabforum/servercert/tree/refs/tags/BRs/v2.2.8) constrains publicly trusted TLS subject keys and certificate signatures differently from ETSI and other deployment profiles.
* [BSI TR-03116-4, Stand 2025](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR03116/BSI-TR-03116-4.pdf) defines German eID-specific algorithm requirements and transitions.
* [FIPS 186-5 (2023-02-03)](https://doi.org/10.6028/NIST.FIPS.186-5) specifies approved digital-signature techniques and parameter constraints, but it does not by itself establish that a product or deployment is operating an approved validated module.

The divergence is operationally significant, not merely terminological. In the cited editions, ETSI recommends RSA-PSS and includes Brainpool and NIST curves while carrying time-bounded legacy choices; the TLS Baseline Requirements constrain subscriber keys to RSA or specified NIST curves and constrain RSA-PSS parameters; BSI's eID profile gives its own X.509 signature choices and transitions; and FIPS 186-5 permits EdDSA and an RSA-PSS salt-length range that an ecosystem profile may narrow. Each statement applies only in the document's stated scope and applicability rules.

These documents have different scopes, revision processes, algorithm sets, parameters, and transition rules. Certification and assurance attach to concrete products, cryptographic modules, evaluated configurations, operational environments, and evidence—not to an enum label. In particular, [NIST CMVP](https://csrc.nist.gov/projects/cryptographic-module-validation-program) validates cryptographic modules, and [Common Criteria Part 1, CC:2022 Revision 1](https://www.commoncriteriaportal.org/files/ccfiles/CC2022PART1R1.pdf) evaluates defined products and configurations against a security target. This ADR does not claim FIPS, eIDAS, ETSI, Common Criteria, or WebPKI certification or conformance.

## Decision

Use Java enriched enums as the primary compiled representation for closed, stable intrinsic algorithm identities. Each enum value must expose an explicit, immutable `wireToken`; it may also expose intrinsic protocol facts that are stable for that identity, such as a normative OID, SSH algorithm name, key family, or fixed parameter identity. The exact wire token is normative and case-sensitive.

Code, YAML, JSON, persistence, events, and audit evidence must serialize and compare the explicit wire token. They must never persist or serialize an enum ordinal or Java enum constant name. This prohibition applies even when a current Java name happens to equal its wire token. Refactoring a Java identifier must not silently change a protocol or stored identity.

Define separate closed taxonomies for at least:

1. X.509 subject SubjectPublicKeyInfo (SPKI) profiles;
2. X.509 issuer signature suites, including their required `AlgorithmIdentifier` and parameter semantics;
3. KMS key and signing schemes, with provider mechanisms confined to KMS infrastructure;
4. CVC algorithms;
5. SSH key and signature algorithms; and
6. content-hashing algorithms used for content addressing or other non-signature purposes.

A value from one taxonomy is not implicitly admissible in another. Key-agreement-only schemes, post-quantum or hybrid schemes, and future protocol families must enter the taxonomy appropriate to their actual semantics rather than being added to a generic public-key union.

Use the implemented Java type name `SubjectPublicKeyProfile` because it states the X.509 SPKI role more accurately than the former `PublicKeyAlgorithm`. The rename preserves the CertificateProfile v1 model/YAML field name `publicKeyAlgorithms` and the exact wire tokens `EC_P256` and `RSA_3072`. Pure-domain canonicalization evidence preserves the normative canonical JSON bytes, golden SHA-256 digest, and profile ID in ADR 0001:

```text
d40ed2a8c1f61164e3f540e7623608c9a8797a7ad1a657d4dffbb661cd1999ee
x509-profile-v1-sha256-d40ed2a8c1f61164e3f540e7623608c9a8797a7ad1a657d4dffbb661cd1999ee
```

No mutable or deployment-specific assertion belongs in an algorithm enum. In particular, enums must not contain current approval flags, deprecation or transition dates, security horizons, standards editions, deployment permissions, provider/module certification state, or compliance evidence. Those facts vary by policy edition, time, jurisdiction, provider, module, configuration, or evidence snapshot and belong outside intrinsic identities under [ADR 0004](0004-use-governed-content-addressed-yaml-deployment-policy-snapshots.md).

Use records or narrowly scoped sealed parameter types only when an algorithm identifier has structured parameters that cannot be represented safely as fixed intrinsic enum data. A broad sealed hierarchy is not the primary algorithm taxonomy.

All domain implementation slices arising from this ADR must use JavaSpec RED–GREEN–REFACTOR discipline and trace to approved executable requirements or architecture decisions. JavaSpec can express exact enum vocabularies and ordinary enriched-enum behavior, but its observed RC1 generation model cannot coherently generate heterogeneous top-level sealed permittees. Such a mismatch must produce an explicit `FRAMEWORK_INCOHERENCE` typed stop with suspected owner `JAVASPEC`, not a production-design workaround.

Implementation traces and passing tests are not automatically training-data approval. Dataset capture and acceptance remain independently owned and gated. The raw evidence for the relevant domain behaviors is retained. Two previously derived RL views—episodes `0005-public-key-algorithm-explicit-wire-token` and `0006-public-key-algorithm-find-by-wire-token`—are quarantined because their shared full trajectory-boundary artifacts leak later actions and observations into earlier states. The quarantine preserves the raw evidence while making those temporally leaking derived views inadmissible.

## Consequences

Stable explicit wire tokens survive Java refactoring and prevent ordinal/name coupling in persisted data.

Protocol-specific types make invalid cross-protocol combinations harder to represent and allow each bounded context to evolve without a misleading universal algorithm hierarchy.

The model requires deliberate mapping between subject profiles, signature suites, KMS/provider mechanisms, and deployment policy. This is additional code, but the mapping becomes explicit and auditable.

Adding a new token changes an admission vocabulary and requires requirements and compatibility governance. It can preserve the canonical bytes and identities of already admitted CertificateProfile v1 documents, but old and new readers may disagree about admission. Any change to CertificateProfile v1 fields, defaults, canonicalization, or identity semantics requires a new identity namespace under ADR 0001.

An enum value establishes only intrinsic identity. It never proves that an algorithm is permitted for a deployment, secure at an evaluation instant, supported by a provider, or covered by certification evidence.

## Alternatives Considered

A single universal algorithm enum was rejected because it collapses subject keys, signatures, mechanisms, protocols, and hashing into an unsafe flat union.

Free-form strings were rejected as the compiled domain model because they defer spelling, parameter, and compatibility failures until runtime and weaken exhaustive handling.

A broad sealed algorithm hierarchy was rejected as the primary model because stable closed identities fit enriched enums and because the current JavaSpec limitation would encourage tooling-driven model distortion. Narrow structured parameter types remain permitted where semantically necessary.

Putting standards approval and transition metadata in enums was rejected because those facts are mutable, profile-scoped, time-scoped, and evidence-dependent.

## Evidence

* [ADR 0001 — Use content-addressed YAML for certificate profiles](0001-use-content-addressed-yaml-for-certificate-profiles.md)
* [`REQ-X509-SUBJECT-PUBLIC-KEY-PROFILE-001` through `005`](../../features/x509/subject-public-key-profile-taxonomy.feature)
* [CertificateProfile v1 executable requirements](../../features/x509/certificate-profile-integrity.feature)
* [`SubjectPublicKeyProfile`](../../trust-engine-x509-domain/src/main/java/com/magrathea/trustengine/x509/profile/SubjectPublicKeyProfile.java) and its [JavaSpec specification](../../trust-engine-x509-domain/src/test/java/spec/com/magrathea/trustengine/x509/profile/SubjectPublicKeyProfileSpec.java)
* [`KeyUsage`](../../trust-engine-x509-domain/src/main/java/com/magrathea/trustengine/x509/profile/KeyUsage.java) and [`ExtendedKeyUsage`](../../trust-engine-x509-domain/src/main/java/com/magrathea/trustengine/x509/profile/ExtendedKeyUsage.java)
* [`CertificateProfile` canonical serialization](../../trust-engine-x509-domain/src/main/java/com/magrathea/trustengine/x509/profile/CertificateProfile.java)
* [Taxonomy acceptance steps](../../trust-engine-x509-acceptance-tests/src/test/java/com/magrathea/trustengine/apiadapter/taxonomy/x509/SubjectPublicKeyProfileTaxonomySteps.java)
* [`KmsKeyAlgorithm`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KmsKeyAlgorithm.java), [`KmsKeyUsage`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KmsKeyUsage.java), [`KeyLifecycleState`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KeyLifecycleState.java), [`KeyOrigin`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KeyOrigin.java), [`KeyHandle`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KeyHandle.java), and [`KeyMetadata`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KeyMetadata.java)
* [`REQ-KMS-KEY-LIFECYCLE-001`](../../features/kms/key-lifecycle.feature), its [provider-neutral generation use case](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/key/GenerateKeyUseCase.java), and the restricted [`PlainFileKeyStoreAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/key/PlainFileKeyStoreAdapter.java)
* [`REQ-KMS-SIGNING-001` through `007`](../../features/kms/key-signing.feature), provider-neutral [`ContentSigningAlgorithm`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/key/ContentSigningAlgorithm.java) and [`PrehashedDigestAlgorithm`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/key/PrehashedDigestAlgorithm.java), domain [`Sha256PrehashedDigest`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/signing/Sha256PrehashedDigest.java), application [`SignPrehashedUseCase`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/key/SignPrehashedUseCase.java), and internal [`JcaContentSigningAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/key/JcaContentSigningAdapter.java), [`JcaContentVerificationAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/key/JcaContentVerificationAdapter.java), and [`JcaPrehashedSigningAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/key/JcaPrehashedSigningAdapter.java)
* [ADR 0007 — Sequence KMS custody adapters by assurance profile](0007-sequence-kms-custody-adapters-by-assurance-profile.md), which defines the restricted custody boundary and forbids production or compliance inference
* [Dataset classification and quarantine status](../dataset/README.md)

The X.509 taxonomy is `@implemented-and-validated` at 9/9 Cucumber scenarios and 47/47 steps. The overall implemented-only X.509 suite passes 36/36 scenarios and 186/186 steps; X.509 JavaSpec remains GREEN at 16/16. Commit `c6702cd` changed only Maven extraction for the X.509 module family; the domain, application, infrastructure, and acceptance-test `src` trees are byte-identical across it.

The refreshed KMS signing evidence is deliberately narrow. At implementation evidence HEAD `71e99ff69454d8ba0b3a7b0dfde45118aa39d0de`, `REQ-KMS-SIGNING-001` through `007` are `@implemented-and-validated` through 9/9 executable examples and 102/102 steps. Requirements `001` through `005` cover provider-neutral `signContent` and `verifyContent`, original-content SHA-256-with-ECDSA processing exactly once, DER ECDSA-Sig-Value output, typed usage and lifecycle denials before provider invocation, and `VALID`/`INVALID` verification. Requirements `006` and `007` add provider-neutral `signPrehashed`, explicitly bind the request to SHA-256 and exactly 32 digest bytes, use infrastructure-only JCA `NONEwithECDSA` as raw ECDSA without rehashing, preserve the DER ECDSA-Sig-Value boundary, and reject 31 bytes with typed `InvalidDigestLengthException` before provider access. C4 synchronization commit `2594ea96c00239a342479d92088d3a8302abad0d` changed only `docs/c4/workspace.dsl` above that implementation evidence. No PKCS#11/HSM signing adapter, signing audit, broader malformed-signature/input coverage, external API/authentication/authorization, deployed end-to-end support, production approval, certification, standards conformance, or compliance support is inferred. The prehashed lifecycle- and usage-denial branches are present in application orchestration but are not separately acceptance-validated.

## Related Requirements

* `REQ-X509-SUBJECT-PUBLIC-KEY-PROFILE-001` — `@implemented-and-validated`.
* `REQ-X509-SUBJECT-PUBLIC-KEY-PROFILE-002` — `@implemented-and-validated`.
* `REQ-X509-SUBJECT-PUBLIC-KEY-PROFILE-003` — `@implemented-and-validated`; the scenario validates nominal isolation among the approved role-specific Java types without treating provider mechanisms as domain vocabulary.
* `REQ-X509-SUBJECT-PUBLIC-KEY-PROFILE-004` — `@implemented-and-validated`.
* `REQ-X509-SUBJECT-PUBLIC-KEY-PROFILE-005` — `@implemented-and-validated`; deployment-policy behavior remains separate.

## Related ADRs

* [ADR 0004 — Use governed content-addressed YAML deployment-policy snapshots](0004-use-governed-content-addressed-yaml-deployment-policy-snapshots.md)
