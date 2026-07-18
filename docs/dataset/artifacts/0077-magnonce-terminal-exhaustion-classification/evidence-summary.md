# Episode 0077 evidence summary

## Behavior

`MagnonceAuthorityStateBasename.reserve(UUID)` classifies valid terminal `CLOSED(2^32)` as typed nonce exhaustion before successor-token validation. Valid lifecycle `CLOSED(n<2^32)` remains a typed non-echoing invalid state and is unchanged. This is one pure-domain allocation-classification decision for ADR 0013 / REQ-KMS-ENCRYPTION-005 cases 19 and 33.

## JavaSpec RED → GREEN

- Fixed JavaSpec `1.0.0-RC4` JAR SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f` was captured before baseline and authoring.
- The existing subject passed 3/3 under the authoritative Java 21 baseline. An earlier no-profile Java 8 compatibility failure is setup noise.
- One specification edit admitted the behavior. The first selected run was genuinely RED but BROKEN because the narrow helper catch let the wrong existing exception escape. An assertion-only correction then recorded explicit FAILED expectation evidence: `InvalidMagnonceAuthorityStateBasenameException` instead of `EncryptionNonceExhaustedException`.
- The smallest GREEN adds a terminal CLOSED guard before token validation. Selected passed 1/1, subject 4/4, full domain 64/64, and Maven clean verify passed 64 tests plus JavaSpec 64/64 with zero pending.

## Provenance, scope and claims

The sealed RAW_EVENT_STREAM contains 215 canonical chained events and 42 exact assistant/start/end tool triples, including six source-parallel assistant groups. Commit `acd9dfda8aec71dae9acc5b45eb4559fd3bed085` is the direct child of `130d5fd65015a51d971fb3256864d3f3824da1c8` and changes exactly the two authorized pure-domain paths. Runtime/metadata registry mismatch, setup failures, minimized output, project agent-contract warnings and lack of dataset-writer runtime replay remain disclosed.

Episode 0077 belongs to `kms-aes-gcm-vocabulary` with episodes 0063–0076. It is partial domain evidence only: filesystem, lifecycle orchestration, application, adapters, provider execution, persistence, decryption, RL, preference, evaluation and complete acceptance remain unclaimed. Independent curator review is required.
