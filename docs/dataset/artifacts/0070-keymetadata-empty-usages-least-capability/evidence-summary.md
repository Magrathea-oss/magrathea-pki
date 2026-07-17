# Episode 0070 evidence summary

## Behavior

`KeyMetadata` now admits an empty intrinsic usage set as an immutable least-capability state. Empty usages independently permit no content signing, encryption, or decryption for EC_P256 and AES_256. The empty set survives activation, disable, begin-destruction, and complete-destruction copies.

Member-wise compatibility remains fail-closed: every nonempty EC_P256 usage must be SIGN, and every nonempty AES_256 usage must be ENCRYPT or DECRYPT. Null components and incompatible members still produce the stable non-echoing `INVALID_KEY_METADATA` failure.

## RED → GREEN

- Pre-edit JavaSpec domain baseline: 55/55, zero pending.
- Meaningful RED: the selected new example compiled and executed, then was BROKEN by `InvalidKeyMetadataException` while constructing empty-usage EC_P256 metadata; 0 passed, 1 broken.
- Smallest GREEN: remove the independent nonempty guard, express EC_P256 compatibility as an all-members SIGN predicate, and align the fixed invalid-metadata message.
- Final selected example: 1/1.
- Complete `KeyMetadataSpec`: 8/8.
- Full KMS domain JavaSpec: 56/56, zero pending.
- JDK 21 KMS module Maven clean verify: exit 0.
- JDK 21 full reactor Maven clean verify: exit 0.
- Regression evidence: REQ-KMS-SIGNING-003 returns typed key-usage denial and performs no signing-provider operation.

## Provenance and scope

The sealed RAW_EVENT_STREAM has 318 chained events and 57 exact assistant/start/end tool triples. The launcher fingerprint captured the exact selected JavaSpec JAR, version, and SHA-256 before baseline. `KeyMetadata` is an existing subject, so no `describe` or production generation boundary applies.

Commit `35841407c9bf746f66c1de14cd26d0ff8b46f7a4` is the direct child of `33b3461eaa2ed79c6655dad8f5b53148e8940cd9` and changes exactly three authorized KMS domain production/specification paths. Pre-existing untracked `.ide/` data is excluded.

The runtime tool-registry fingerprint differs from metadata/handoff and remains a disclosed non-blocking warning pending independent review. The privacy validator passes the 24-pair minimized candidate; private roots and harness trailers are absent. No source-parallel call was falsely serialized.

## Partition and claims

Episode 0070 belongs to `kms-aes-gcm-vocabulary` and must co-partition with episodes 0063–0069 because it is a continuation and regression repair in the same vocabulary/eligibility family.

No Gherkin, glue, application, provider, persistence, cryptographic execution, RL, preference, evaluation, or broader scenario completion is claimed. Promotion remains blocked pending independent dataset-curator review.
