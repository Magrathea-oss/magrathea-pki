# Resume capsule — JavaSpec enum support regeneration stop

- Commit/tree: `ad6338089b8124982201fe61def19a10a953922a` / `16c5815a01f28e6da900ed9596a4a24eff7e813a`
- Owning agent: `spec-driven` after framework repair
- Intended behavior: exact nine-token `KeyUsage` enriched enum (ADR 0001/0003; partial REQ-X509-PROFILE-INTEGRITY-001/010/011)
- Last verified stop: clean Maven baseline and direct JavaSpec `run --generate` both failed because `SubjectPublicKeyProfileSpecSupport` was absent and direct generation omitted it.
- Source state: unchanged; `KeyUsage.java` and `KeyUsageSpec.java` remain absent; no `describe` or edits occurred.
- JavaSpec: launcher 1.0.0-RC1, SHA-256 `a36f21795708fd76b85ad770e8a3ab7cd2f0a9e82619873da6fbd4eccec96a91`.
- Secondary gap: Maven has no pre-test support generation and pins 0.1.0-SNAPSHOT, but this is not the direct JavaSpec omission cause.
- Next permitted action: framework/scaffolding owners resolve and independently verify support regeneration; then `spec-driven` restarts from this unchanged commit and establishes a green baseline before `KeyUsage describe`.
