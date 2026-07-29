# Handoff: story-driven → spec-driven

## Type: `MISSING_DOMAIN_BEHAVIOR`

## Summary

The domain `KeyImportService.detectAlgorithm()` returns null unconditionally. The service needs a `KeyImportParserPort` interface to detect `KmsKeyAlgorithm` from PKCS#8 key material. This is pure domain behavior that `story-driven` must not implement in application, glue, or adapter code.

## Requirement

**Feature**: `features/kms/key-import.feature`
**Tags**: `@kms @key-import @uc-kms-key-import`
**Use case**: UC-KMS-KEY-IMPORT — import asymmetric private keys in PKCS#8 encoding

## Missing Domain Behavior

### 1. `KeyImportParserPort` interface (domain)

A new port interface in `trust-engine-kms-domain`:

```
package com.magrathea.trustengine.kms.key.importing;

import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KeyImportError;

public interface KeyImportParserPort {
    KeyImportParseResult parse(byte[] keyMaterial);
}
```

Where `KeyImportParseResult` is a sealed interface:

```
public sealed interface KeyImportParseResult {
    record Success(KmsKeyAlgorithm algorithm) implements KeyImportParseResult {}
    record Failure(KeyImportError error) implements KeyImportParseResult {}
}
```

The parser must:
- Accept raw PKCS#8 key material (PEM-decoded DER or raw DER)
- Detect algorithm by parsing the `PrivateKeyInfo.AlgoId` OID:
  - RSA: OID 1.2.840.113549.1.1.1 → `KmsKeyAlgorithm.RSA_2048` or `RSA_4096` (distinguished by key size)
  - EC: OID 1.2.840.10045.2.1 → `KmsKeyAlgorithm.EC_P256`, `EC_P384`, or `EC_P521` (distinguished by curve OID or key size)
- Validate PKCS#8 structure (ASN.1 sanity, expected tag sequence)
- Return `Failure(KeyImportError.UnsupportedKeyAlgorithm)` for unsupported algorithms (e.g. DSA, Ed25519)
- Return `Failure(KeyImportError.MalformedKeyStructure)` for invalid DER/PEM structure

### 2. `KeyImportService` constructor change

`KeyImportService` must accept `KeyImportParserPort` alongside `KeyImportRepository`:

```
public KeyImportService(KeyImportRepository repository, KeyImportParserPort parser) {
    ...
    this.parser = parser;
}
```

The `detectAlgorithm()` private method should delegate to `parser.parse()`:

```
private KmsKeyAlgorithm detectAlgorithm(byte[] keyMaterial) {
    KeyImportParseResult result = parser.parse(keyMaterial);
    return switch (result) {
        case KeyImportParseResult.Success s -> s.algorithm();
        case KeyImportParseResult.Failure f -> null;
    };
}
```

Alternatively, `importKey()` should use `parser.parse()` directly to produce better error messages.

### 3. `KeyImportError` — no changes needed

`KeyImportError` already has `UnsupportedKeyAlgorithm` and `MalformedKeyStructure` variants.

### 4. `KeyImportRequest` — no changes needed

The request record already carries `keyMaterial`, `label`, `usages`. Algorithm detection is the parser's job.

## Existing Domain Files (read-only reference)

```
trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/importing/
├── KeyImportAuditEvent.java      — record for audit events
├── KeyImportError.java           — sealed: UnsupportedKeyAlgorithm | MalformedKeyStructure
├── KeyImportRepository.java      — interface: store(KeyMetadata, byte[]) → KeyHandle
├── KeyImportRequest.java         — record: keyMaterial, label, usages
├── KeyImportResult.java          — sealed: Success(KeyHandle, KeyMetadata) | Failure(KeyImportError)
└── KeyImportService.java         — final class with repository, detectAlgorithm() returns null
```

## Existing Domain Specs (read-only reference)

```
trust-engine-kms-domain/src/test/java/spec/com/magrathea/trustengine/kms/key/importing/
├── KeyImportAuditEventSpec.java
├── KeyImportErrorSpec.java
├── KeyImportRepositorySpec.java
├── KeyImportRequestSpec.java
├── KeyImportResultSpec.java
└── KeyImportServiceSpec.java
```

## After spec-driven completes

`story-driven` will resume to create:

**Application** (in `trust-engine-kms-application/src/main/java/.../kms/key/importing/`):
- `KeyImportPort` — interface with `importKey(ImportKeyCommand)`
- `ImportKeyCommand` — record with `keyMaterial`, `label`, `usages`
- `ImportKeyResult` — sealed: `Success(KeyHandle, KeyMetadata)` | `Failure(KeyImportError)`
- `ImportKeyUseCase` — delegates to `KeyImportService`, records audit via `KeyAuditPort`

**Infrastructure** (in `trust-engine-kms-infrastructure/src/main/java/.../kms/key/importing/`):
- `InMemoryKeyImportRepository` — implements `KeyImportRepository`
- `JcaKeyImportAdapter` — implements `KeyImportParserPort`, parses PKCS#8 PEM/DER using JDK `PKCS8EncodedKeySpec`

**Acceptance tests** (in `trust-engine-kms-acceptance-tests/src/test/java/.../kms/key/importing/`):
- `KeyImportCucumberConfiguration`
- `KeyImportSteps`
- `KmsKeyImportCucumberTest`

Also needed: `KEY_IMPORTED` must be added to `KeyAuditEventType` (application layer, done by story-driven).
