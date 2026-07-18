# Episode 0072 evidence summary

## Behavior

`MagnonceAuthority.parse(byte[])` accepts only exact canonical ADR 0013 MAGNONCE v1 authority bytes and reconstructs an equal immutable domain value. It validates bounded structure before extraction, owns caller bytes defensively, verifies the domain-separated SHA-256 checksum, strictly decodes and byte-round-trips UTF-8 without normalization, and rejects malformed input through stable non-echoing `INVALID_MAGNONCE_AUTHORITY`.

## RED → GREEN

- Pre-authoring JavaSpec and Maven baselines: 58/58, zero pending, BUILD SUCCESS.
- Existing subject/specification: no `describe` or generation was required or repeated.
- Meaningful RED: selected compilation failed solely because `MagnonceAuthority.parse(byte[])` was absent; no RED report was emitted.
- First selected GREEN: 1/1. A specification-only refinement then added acceptance at canonical 60-byte and 314-byte boundaries; production did not change.
- Final selected 1/1, complete subject 2/2, full domain/Maven 59/59, zero pending, BUILD SUCCESS.
- Rejections cover null, truncation/trailing bytes, all header/length violations, checksum-valid malformed UTF-8, and checksum mismatch.

## Provenance, scope and claims

The sealed RAW_EVENT_STREAM has 256 canonical chained events and 50 exact tool triples. Six source-parallel groups are preserved in validation and omitted from the 20-pair candidate without false serialization. Commit `5ab27429b225666a2c8c95bf6d52ee79aa51a7c1` is a direct child of `bf37ac66c141861ff8e373ea0781f00c6194146d` and changes exactly two authorized paths. Executable fingerprinting preceded baseline. Runtime/metadata registry mismatch remains disclosed. The PT21M01.042S trace includes a PT9M59.145S event gap before sequence 153; no event is invented.

Episode 0072 belongs to `kms-aes-gcm-vocabulary` with episodes 0063–0071. It is partial domain evidence for case 24 parsing, not case completion. Filename/directory state, UUIDs, transitions, filesystem/custody, orchestration, provider, application, adapters, persistence, RL, preference and evaluation remain unclaimed. Promotion awaits independent curator review.
