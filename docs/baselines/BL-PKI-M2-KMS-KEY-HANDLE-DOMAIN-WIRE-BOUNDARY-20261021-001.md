# KMS KeyHandle Domain Wire-Boundary Removal — 2026-10-21

## Scope and requirement trace

Under ADR 0014 and D-M2-01, the KMS `KeyHandle` value object no longer computes a UTF-8 byte length or owns the 255-byte storage/wire bound. It still requires a non-null, non-empty token and rejects unpaired UTF-16 surrogates as malformed opaque text. It preserves valid token text exactly and performs no Unicode normalization. `InvalidKeyHandleException` now describes only those remaining domain invariants.

The existing infrastructure `StrictUtf8KeyHandleAdmissionAdapter` remains the sole raw-text admission owner: it uses strict UTF-8 and enforces 1–255 bytes before creating a `KeyHandle`. Existing Gherkin examples continue to cover exact 255-byte acceptance and rejection of 256 bytes, malformed surrogate input, empty input, and malformed persisted terminal UTF-8. `REQ-KMS-ENCRYPTION-001` remains `@partial`; this slice changes no requirement status and wires or exposes no runtime route.

A fresh production-source constructor inventory found 12 `new KeyHandle(...)` sites and no raw-string construction in application source:

- Untrusted KMS handler path tokens use the application `KeyHandleAdmissionPort` and infrastructure strict UTF-8 adapter before get/destroy/sign/verify use cases.
- Persisted terminal, signing-audit, policy-denial, key-audit, recovery-index, MAGRAEAD, nonce-authority, and restricted-local signing-journal fields are strictly decoded and locally bounded by their infrastructure parsers before constructing the value.
- `PlainFileKeyStoreAdapter` uses its 16-byte CSPRNG Base64URL token generator; `InMemoryKeyImportRepository` uses UUID tokens.

The path-specific parser and serializer evidence is recorded in the related receipts cited by ADR 0014. This inventory does not establish that `SigningRequestBinding`'s separate UTF-8 byte-length check can be removed.

## JavaSpec RED/GREEN

- **Launcher:** project-local JavaSpec `1.0.0-RC4`, JAR SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`. This RC4 lacks `--fail-if-no-specs`; commands ran from `trust-engine-kms-domain` with `--profile java21`, and the logs confirm one discovered specification.
- **Baseline:** `KeyHandleSpec` passed 4/4; the KMS domain module passed 65 tests. JavaSpec log `/tmp/pki-keyhandle-domain-ownership-baseline-javaspec.log`, SHA-256 `c07b4148e2d94a44ec7e038c6a1512aa19e4c41b0c34a8422f310230387a1048`; module log `/tmp/pki-keyhandle-domain-ownership-baseline-module.log`, SHA-256 `7e5c30485dc6fe5038c62ce976d379f1ab6d2bfb5c4eae3c26cad1a5c042418c`.
- **RED:** the new JavaSpec example required a 258-byte Unicode token to remain an opaque domain identity. Before production changes the constructor rejected it with `InvalidKeyHandleException`; JavaSpec reported 1 failed, 0 broken. Log `/tmp/pki-keyhandle-domain-ownership-red-final-javaspec.log`, SHA-256 `7befc4e443276410b370682c2bae74ac5585a625e058d95759f4b8d0c6165459`.
- **GREEN:** `KeyHandleSpec` passed 4/4, including preserved oversized-token identity and retained malformed-surrogate rejection. Log `/tmp/pki-keyhandle-domain-ownership-green-javaspec.log`, SHA-256 `79907b6b54345f3b97cb96a3d0a9e763699b85ad496fc5e1a2e0a4876c380019`; report `trust-engine-kms-domain/target/javaspec/keyhandle-domain-ownership-green.json`.
- **Domain module:** `mvn -B -pl trust-engine-kms-domain test` passed 65 tests, 0 failures/errors. Log `/tmp/pki-keyhandle-domain-ownership-green-module.log`, SHA-256 `0ce6b5f27d352edb68bbad2d2abaa032b98b72ca1cf35ad88487bbf8a6dfcb0c`.

## Boundary and repository verification

- **Admission baseline:** before removing the domain wire bound, the infrastructure admission feature passed all 6 scenarios. Log `/tmp/pki-keyhandle-domain-ownership-admission-baseline.log`, SHA-256 `16518e16bdf2b2053daf5deec0f5275f1036737fffd55bff81b71bd570a995f9`.
- **Admission GREEN:** all 6 `KmsKeyHandleAdmissionCucumberTest` scenarios passed, including the strict 255-byte boundary and malformed UTF-8 parsing. Log `/tmp/pki-keyhandle-domain-ownership-admission-green.log`, SHA-256 `e9feb8cf3f4d048da4b515eac4e0ade278b911405ce159a702554468cc00e58f`.
- **Architecture:** `ArchitectureRulesTest` passed 50/50 with the added rule forbidding `java.nio.charset` dependencies in domain `KeyHandle`. Log `/tmp/pki-keyhandle-domain-ownership-green-architecture.log`, SHA-256 `2b4102dff60a4114fbcb206f28c91f20293db533a823776d3d95d0e62b52958d`.
- **Partial runners:** 22 planned, 0 stale/missing. Log `/tmp/pki-keyhandle-domain-ownership-runner-verify.log`, SHA-256 `b9382af68e03e723f4017dce9d5fad8d46984e2ac109434fcb8e44068180f302`.
- **Full reactor:** `mvn -B test -DskipITs=false` passed all 23 projects; architecture rules passed 50/50. Log `/tmp/pki-full-maven-20261021-keyhandle-domain-boundary.log`, SHA-256 `0962d4e76fa8e5d77c6de7863f3018db84a2083eef1bb89472337e9074b4340a`.
- **Partial acceptance profile:** build succeeded and remains observational: 139 passed, 0 failed, 464 undefined, 16 errors, and 544 filtered. `KmsKeyHandleAdmissionPartialScenario` passed all 6 selected scenarios. This is not promotion evidence. Maven log `/tmp/pki-partial-acceptance-20261021-keyhandle-domain-boundary.log`, SHA-256 `edfaeb2ca2f1821a19d05d8b809ccba9186ad23d7c102dfb740c4b55fb86d020`; report `/tmp/pki-partial-acceptance-report-20261021-keyhandle-domain-boundary.log`, SHA-256 `d646bb82e2d89c556cb08b9b38c44ff4a2b7d0f619f8e214a29f6a66a8d9ade7`.
- **Current matrix:** 20 feature files, 230 scenario definitions, 492 expanded cases, 22 profile-only partial runners; six existing implemented declarations still lack executed evidence and no dormant suite was found. Matrix `/tmp/pki-requirement-matrix-20261021-keyhandle-domain-boundary.txt`, SHA-256 `3d1cc8f9c8a7149a5a3b95e43b38716a3568b2f968046e081ca7a69039162d89`.
- **Purity and whitespace:** a scoped source scan found no `java.nio.charset`, `StandardCharsets`, `getBytes`, or UTF-8 length helper in domain `KeyHandle`. Both `git diff --check` and `git diff --cached --check` passed.

This is a path-audited removal of the `KeyHandle` wire-length check only. It does not close D-008, promote `REQ-KMS-ENCRYPTION-001`, or complete the overall domain-purity objective.

## Follow-up shared Unicode validation and final verification

A subsequent `SigningRequestBinding` wire-boundary slice extracted the same malformed-surrogate predicate to domain `UnicodeText`; `KeyHandle` delegates to this helper without changing its nonempty, well-formed-text, or opaque-token behavior. The combined JavaSpec run passed 8/8, the KMS domain module passed 66 tests, and the final architecture rule set passed 51/51. The full 23-project reactor passed after both boundary changes (log `/tmp/pki-full-maven-20261021-signing-binding-domain-wire-boundary.log`, SHA-256 `5cf8cad13da75718203dbdf80336d8327630481ef5d1c84384b2cd8d0eeda50b`). The separate signing-binding receipt is `BL-PKI-M2-KMS-SIGNING-BINDING-DOMAIN-WIRE-BOUNDARY-20261021-001`.
