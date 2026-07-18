# Resume capsule — 0077-magnonce-terminal-exhaustion-classification

- Commit `acd9dfda8aec71dae9acc5b45eb4559fd3bed085`; tree `401936873c78ce797ad2604d6147fa5beaf69904`; ADR 0013 / REQ-KMS-ENCRYPTION-005 cases 19 and 33.
- Behavior: valid terminal `CLOSED(4294967296)` allocation reports `EncryptionNonceExhaustedException` / `ENCRYPTION_NONCE_EXHAUSTED` before successor-token validation; lifecycle `CLOSED(n<4294967296)` remains the typed non-echoing invalid-state path without mutation.
- Existing-subject boundary: subject/spec existed at base; no describe or generation required. Java 21 subject baseline 3/3 preceded specification authoring.
- RED: initial selected run was BROKEN on the wrong existing exception; an assertion-only correction produced explicit FAILED expectation evidence (`InvalidMagnonceAuthorityStateBasenameException` versus `EncryptionNonceExhaustedException`) before production changed.
- Verified: fixed RC4 SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`; selected 1/1; subject 4/4; full 64/64; Maven clean 64 tests and JavaSpec 64/64; zero pending; exact two paths.
- Warnings: runtime registry `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; initial wrong Java profile and a successful clean run with a removed log are setup noise; project agent-contract wording drift remains; dataset-writer did not runtime replay.
- Partition: `kms-aes-gcm-vocabulary`; co-partition with episodes 0063–0076.
- Next: independent curator review of exact raw/candidate hashes, parallel-source chronology, RED correction, GREEN, two-path scope, warnings, claims and partition.
