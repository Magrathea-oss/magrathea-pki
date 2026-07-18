# Resume capsule — 0076-magnonce-admission-closure

- Commit `b44e0b8555f0d152db831f49becdbdffb4e6ef51`; tree `8cb8a777f9ba31cce7face16547a21f60a8f6773`; ADR 0013 / REQ-KMS-ENCRYPTION-005 cases 30, 31, 32 and 34.
- Behavior: OPEN(n) closes to checksum-valid same-authority CLOSED(n) without consuming a counter using a fresh UUIDv4; CLOSED repeated closure returns the identical instance without token validation or replacement.
- Existing-subject boundary: subject/spec existed at base; no describe or production generation required. Base hashes are preserved; subject baseline 2/2 preceded one semantic spec edit.
- Verified: fixed RC4 SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`; compilation RED on absent `close(UUID)`; selected 1/1; subject 3/3; full 63/63; Maven clean 63 tests and JavaSpec 63/63; post-clean reruns 1/1, 3/3, 63/63; zero pending; exact two paths.
- Warnings: runtime registry `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; one non-authoritative skipped dry-run and one zero-usage WebSocket transport restart are disclosed; project agent-contract wording drift remains; dataset-writer did not runtime replay.
- Partition: `kms-aes-gcm-vocabulary`; co-partition with 0063–0075.
- Next: independent curator review of exact raw/candidate hashes, chronology, single behavior, privacy/minimization, RED/GREEN, report hashes, two-path scope, warnings, claims and partition.
