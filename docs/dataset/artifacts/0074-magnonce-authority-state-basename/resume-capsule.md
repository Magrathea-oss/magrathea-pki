# Resume capsule — 0074-magnonce-authority-state-basename

- Commit `0a9c57729449be1fe25ea642e002ff18059df85b`; tree `a71d00f7c7b7b6b1bd314213599d9266c8cec323`; ADR 0013 / REQ-KMS-ENCRYPTION-005 cases 01, 18, 19, 22, 23 and 34.
- Behavior: immutable canonical authority-checksum-bound OPEN/CLOSED state basename with bounded counter, UUIDv4 token, exact checksum framing, strict render/parse and stable non-echoing typed rejection.
- New-subject boundary: all three paths were absent at base; `describe` created only the initial spec; production stayed absent through first spec edit, generator naming correction and meaningful structural RED; generation call `call_zvPIqBf0UuKcXeuIY8xuXyqK|fc_0344cc937f35170f016a5b880cfaa8819189b0c00c8e949511` first created the production subject with the matching `Generated record skeleton:` line.
- Verified: fixed RC4 SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`; Maven pre-authoring baseline exit 0; structural/generated RED; selected/subject 1/1; full domain 61/61; clean Maven exit 0; zero pending; exact three paths.
- Fresh support proof: selected and clean Maven outputs use nested `MagnonceAuthorityStateBasename.State`, never package-level `State`; clean Maven uses `UUID` and compiled.
- Warnings: runtime registry `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; setup corrections and installed agent-contract project-policy wording drift remain disclosed; dataset-writer did not runtime replay; the corpus audit-corrections helper remains pinned to the pre-0074 count.
- Partition: `kms-aes-gcm-vocabulary`; co-partition with 0063–0073.
- Next: independent curator review of exact raw/candidate hashes, fresh fingerprint/cleanup/describe/generate chronology, generator/helper corrections, RED/GREEN, nested-type/UUID support proof, reports, exact scope, privacy, warnings and partition.
