# ADR 0005 — Use bounded two-pass SnakeYAML admission for CertificateProfile v1

## Status

Accepted as an architectural decision.

Implementation status: implemented and validated for CertificateProfile v1 at the in-process X.509 boundary. The direct SnakeYAML Engine adapter performs bounded event preflight and `JsonSchema` Node composition over fresh streams backed by the same retained immutable bytes, followed by explicit closed-schema mapping. Application use cases and ports integrate admission with identity formation and integrity verification. This is not deployed e2e evidence.

## Context

[ADR 0001](0001-use-content-addressed-yaml-for-certificate-profiles.md) defines the strict semantic and identity contract for CertificateProfile v1. Before canonical identity formation, untrusted YAML must be rejected when its syntax is ambiguous, its structure is outside the closed schema, or its resource use exceeds an approved bound.

A single object-databinding pass is insufficient at this trust boundary. High-level mapping can hide YAML stream events or apply coercion before the application has established that the source is a single bounded document without anchors, aliases, merge keys, custom tags, or duplicate keys. The admission path also must distinguish syntax-level rejection from closed-schema semantic rejection.

The relevant executable requirements are [`REQ-X509-PROFILE-INTEGRITY-001` through `REQ-X509-PROFILE-INTEGRITY-014`](../../features/x509/certificate-profile-integrity.feature), especially representation independence, strict rejection before identity formation, explicit default expansion, native-type preservation, duplicate rejection, and exact enum-token admission. The reader behavior for exact subject-public-key profile tokens is also described by the [subject public-key profile taxonomy requirements](../../features/x509/subject-public-key-profile-taxonomy.feature).

## Decision

Use a direct dependency on `org.snakeyaml:snakeyaml-engine:3.0.1` for the CertificateProfile v1 trust-boundary admission path.

Admission uses the following ordered pipeline:

```text
retain immutable input bytes once
  -> bounded SnakeYAML Engine event preflight over a fresh stream
  -> JsonSchema Node composition over a second fresh stream
  -> explicit closed-schema mapping to domain values
  -> default expansion and existing identity normalization
```

The event preflight and Node composition consume the exact same immutable byte array. The bytes are retained once; each pass receives a fresh stream over that byte array. The implementation must not re-read a path, URL, mutable buffer, or other external source between passes, and it must not transcode, normalize, trim, or otherwise rewrite the bytes for either pass.

Node composition uses SnakeYAML Engine `JsonSchema` so YAML-native scalar typing is preserved for explicit admission checks. Composition does not itself authorize a document. Only explicit closed-schema mapping may construct CertificateProfile domain values.

### Rejection ownership

The parser/event-preflight layer owns rejection of:

* anchors;
* aliases;
* merge keys;
* custom tags;
* multiple YAML documents;
* duplicate mapping keys; and
* YAML parser failures and parser/resource-limit violations.

These cases are rejected before semantic CertificateProfile mapping. Preflight must inspect the event stream and mapping-key structure rather than relying on later databinding behavior to expose them.

The explicit closed-schema admission mapper owns rejection of:

* explicit `null`, including where omission would select a default;
* wrong YAML-native types, with no scalar coercion;
* unknown top-level fields and unknown nested fields;
* duplicate semantic members in the set-like `publicKeyAlgorithms`, `keyUsages`, and `extendedKeyUsages` sequences; and
* unknown or miscased enum wire tokens.

The mapper also owns explicit expansion of approved defaults after absence has been distinguished from explicit `null`. For CertificateProfile v1 this includes `extendedKeyUsages: []` and `basicConstraints.ca: false` as defined by ADR 0001. Duplicate set members are rejected, not removed during defaulting, sorting, or domain construction.

Closed-schema mapping is explicit field-by-field logic from composed nodes to domain values. Generic bean or record databinding is not the admission mapper. A domain constructor may repeat domain invariants, but it does not replace trust-boundary syntax, type, field, or limit checks.

### Proposed engineering bounds

The initial engineering bounds to validate before and during implementation are:

| Resource | Bound |
|---|---:|
| Input size | 64 KiB of bytes and 64 Ki Unicode code points |
| Nesting depth | 16 |
| Parser events | 1024 |
| Composed nodes | 1024 |
| Members in any sequence | 256 |
| Pairs in any mapping | 128 |
| Scalar length | 16 Ki Unicode code points |

Both the byte limit and Unicode-code-point limit apply; satisfying one does not waive the other. Limits must be enforced at the earliest reliable layer: byte size before parsing, decoded-code-point and event/depth/scalar bounds during parser preflight where reliably observable, and structural bounds during composition and explicit mapping. Bounds must be repeated after composition or mapping where applicable so acceptance does not depend on one library callback or one interpretation of an event count. Any exceedance fails closed and produces no CertificateProfile, canonical JSON, digest, or profile ID.

The implementation must define and test counting rules at boundaries, including whether container nodes contribute to node count and how depth is measured. Those executable details may make the limits more conservative but must not permit any document beyond the bounds above without a later approved decision and requirement update.

### Jackson boundary

Jackson databinding is neither the trust-boundary YAML parser nor the CertificateProfile v1 admission mapper. Jackson may remain elsewhere in the system where already used, including non-trust-boundary serialization, but it must not replace the SnakeYAML Engine event preflight, `JsonSchema` Node composition, or explicit closed-schema mapping in this admission path.

### Implementation and requirement boundary

The production admission path exists in `trust-engine-x509-infrastructure` and is integrated through ports and use cases in `trust-engine-x509-application`. All `REQ-X509-PROFILE-INTEGRITY-001` through `014` requirements are `@implemented-and-validated` through 25/25 Cucumber scenarios and 123/123 steps. All `REQ-X509-SUBJECT-PUBLIC-KEY-PROFILE-001` through `005` requirements are also `@implemented-and-validated`; the taxonomy suite passes 9/9 scenarios and 47/47 steps.

The overall implemented-only X.509 Cucumber suite passes 35/35 scenarios and 178/178 steps, and the X.509 JavaSpec suite remains GREEN at 16/16. Validation is in-process. Production manifest YAML parsing, filesystem or Git profile loading, audit persistence and delivery, HTTP or CLI exposure, issuance-policy integration, and deployed e2e wiring remain absent.

## Consequences

Two passes add bounded CPU work, but both operate on one small retained immutable byte array and prevent source mutation or time-of-check/time-of-use differences between syntax preflight and composition.

Low-level preflight keeps forbidden YAML constructs and parser limits visible before high-level composition or mapping can erase distinctions. Node-based explicit mapping preserves native scalar types, absence versus explicit null, exact field names, and exact enum tokens.

Rechecking applicable limits after composition and mapping provides defense in depth against library behavior changes and counting mismatches. It also requires carefully specified counters and boundary tests.

A direct SnakeYAML Engine dependency makes the trust-boundary parser version explicit rather than relying on a transitive dependency. Version upgrades require review of event, composition, schema, duplicate-key, tag, and resource-limit behavior before adoption.

The architecture intentionally accepts less than general YAML. Authors cannot use anchors, aliases, merge keys, custom tags, multiple documents, scalar coercion, or unknown extension fields in CertificateProfile v1.

## Alternatives Considered

Using Jackson YAML databinding as the trust-boundary parser and mapper was rejected because it can conceal stream-level distinctions and introduce coercion or generic mapping behavior before strict admission is complete.

Using only SnakeYAML Engine high-level loading or Node composition was rejected because forbidden stream constructs and bounded event behavior must be inspected before semantic mapping.

Parsing the source twice from its original path or stream was rejected because the two passes could observe different bytes and because non-repeatable sources cannot provide a stable admission input.

Copying or transforming input separately for each pass was rejected because admission must reason about one exact byte sequence.

Mapping composed nodes through reflection-based bean binding was rejected because CertificateProfile v1 has a small closed schema whose native types, defaults, exact tokens, unknown fields, and duplicate semantic members require explicit ownership.

## Evidence

* [ADR 0001 — Use content-addressed YAML for certificate profiles](0001-use-content-addressed-yaml-for-certificate-profiles.md)
* [CertificateProfile v1 integrity requirements](../../features/x509/certificate-profile-integrity.feature)
* [Subject public-key profile taxonomy requirements](../../features/x509/subject-public-key-profile-taxonomy.feature)
* [`SnakeYamlCertificateProfileAdmissionAdapter`](../../trust-engine-x509-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/x509/profile/SnakeYamlCertificateProfileAdmissionAdapter.java)
* [`AdmitCertificateProfileForIdentityFormationUseCase`](../../trust-engine-x509-application/src/main/java/com/magrathea/trustengine/application/x509/profile/AdmitCertificateProfileForIdentityFormationUseCase.java)
* [X.509 integrity acceptance steps](../../trust-engine-x509-acceptance-tests/src/test/java/com/magrathea/trustengine/apiadapter/x509/CertificateProfileIntegritySteps.java)

Commit `c6702cd` completed the X.509 Maven-module extraction while preserving byte-identical X.509 domain, application, infrastructure, and acceptance-test `src` trees.

## Related Requirements

* `REQ-X509-PROFILE-INTEGRITY-001` through `REQ-X509-PROFILE-INTEGRITY-014`
* `REQ-X509-SUBJECT-PUBLIC-KEY-PROFILE-001` through `REQ-X509-SUBJECT-PUBLIC-KEY-PROFILE-005`
