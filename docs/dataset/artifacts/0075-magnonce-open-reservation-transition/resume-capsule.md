# Resume capsule — 0075-magnonce-open-reservation-transition

- Commit `a64c51f8bdaec7f0913d854d894da9f130ff5af1`; tree `34f3f84f126039bd2124657f197d29a6efa739ef`; ADR 0013 / REQ-KMS-ENCRYPTION-005 cases 04, 05 and 18.
- Behavior: OPEN reservation selects current counter through `NonceHighWater`, returns a defensive nonce and immutable checksum-valid same-authority successor; ordinary successor OPEN(n+1), final successor CLOSED(2^32).
- Existing-subject boundary: subject/spec existed at base; no describe or production generation required. Pre-edit hashes are preserved; authoritative fresh baseline 61/61 and selected baseline 1/1 preceded one semantic spec edit.
- Verified: fixed RC4 SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`; compilation RED on absent `reserve(UUID)`/`Reservation`; selected 1/1; subject 2/2; fresh full 62/62; installed Maven 62/62; zero pending; exact two paths.
- Warnings: runtime registry `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; two setup failures and one unexecuted WebSocket transport fragment are disclosed; project agent-contract wording drift remains; dataset-writer did not runtime replay.
- Partition: `kms-aes-gcm-vocabulary`; co-partition with 0063–0074.
- Next: independent curator review of exact raw/candidate hashes, chronology, single behavior, privacy/minimization, RED/GREEN, report hashes, two-path scope, warnings, claims and partition.
