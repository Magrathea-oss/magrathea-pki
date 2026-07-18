# Resume capsule — 0071-magnonce-authority-canonical-encoding

- Commit `870bc194d38d01adaea56c60c864a38efa684c82`; tree `5ed4556a2bed954806d8205b25376a20cfb00ba9`; ADR 0013 / REQ-KMS-ENCRYPTION-005 cases 01 and 04.
- Behavior: immutable `MagnonceAuthority(KeyHandle, NonceFixedField)` emits exact network-order MAGNONCE v1 authority bytes with domain-separated SHA-256, exact unnormalized UTF-8 handle bytes, defensive ownership and fresh encoding arrays.
- New subject: `describe` created the specification; production stayed absent through structural RED; JavaSpec generation first created the production record with the exact generated line.
- Verified: baseline 57/57; structural/generated RED; selected/subject 1/1; domain/Maven 58/58; zero pending; BUILD SUCCESS. RED reports were not emitted and are not claimed.
- Registry warning: runtime `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; preserve `valuesAgree=false`.
- Partition: `kms-aes-gcm-vocabulary`; co-partition with 0063–0070.
- Next: independent curator review. Do not claim complete cases 01/04 or broader state, filesystem, orchestration, provider, application, persistence or training outputs.
