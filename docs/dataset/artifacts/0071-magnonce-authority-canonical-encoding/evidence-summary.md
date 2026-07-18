# Episode 0071 evidence summary

## Behavior

`MagnonceAuthority` is an immutable pure-domain value combining an existing strict `KeyHandle` and `NonceFixedField`. It emits the exact ADR 0013 MAGNONCE v1 authority bytes in network byte order, preserves exact UTF-8 handle bytes without normalization, owns fixed-field bytes defensively, returns a fresh encoding, and rejects null construction through stable non-echoing `INVALID_MAGNONCE_AUTHORITY`.

The specification fixes a complete 66-byte decomposed-Unicode vector and verifies the 60-byte and 314-byte boundaries, exact header fields, checksum domain `MAGNONCE-AUTHORITY-V1`, SHA-256 checksum, record equality/hash, and defensive boundaries.

## RED → GREEN

- Pre-authoring domain baseline: 57/57, zero pending.
- JavaSpec `describe` created only the initial specification; both production paths remained absent.
- Structural RED: dry-run reported the missing record and exact target path without writes.
- Generation first created the production record and emitted the exact `Generated record skeleton:` line.
- Generated RED: the record shell lacked `encode()` and canonical `keyHandle()`; compilation reported five missing-member diagnostics.
- Final selected/subject: 1/1. Full domain/Maven: 58/58, zero pending, BUILD SUCCESS.
- RED JSON reports were not emitted because failure occurred before report creation; exact console output is sealed.

## Provenance, scope and claims

The sealed RAW_EVENT_STREAM has 317 canonical chained events and 51 exact singleton tool triples. Commit `870bc194d38d01adaea56c60c864a38efa684c82` is a direct child and changes exactly three authorized domain paths. The executable fingerprint preceded baseline. The runtime/metadata tool-registry mismatch remains disclosed.

Episode 0071 belongs to `kms-aes-gcm-vocabulary` with episodes 0063–0070. It is partial domain evidence for cases 01/04, not case completion. Directory/filename state, UUIDs, reservation transitions, filesystem durability, parsing, orchestration, provider, application, adapters, persistence, RL, preference and evaluation remain unclaimed. Promotion awaits independent curator review.
