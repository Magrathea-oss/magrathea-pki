# Resume capsule — 0078-magraead-pre-provider-canonical-aad

- Commit `5596e03ea6ef4a759e0233f8d1e2078d6eb33154`; tree `e33d20290f70e06a4b98f4cb662f1fd5fec1b276`; ADR 0013 / REQ-KMS-ENCRYPTION-001.
- Behavior: `MagraeadEnvelope.canonicalAad(KeyHandle, int)` constructs exact defensive MAGRAEAD v1 pre-provider AAD for ciphertext lengths 0..1,048,576; instance `canonicalAad()` delegates with the actual ciphertext length.
- Existing-subject boundary: subject/spec existed at base; no describe or generation required. Fixed RC4 and Java 21 subject baseline 1/1 preceded specification authoring.
- RED: missing `canonicalAad(KeyHandle,int)` produced seven compilation errors before production changed; RED commit `a066c04b59ee4d2af1be9a849b5d6c62f795012a` contains only the one JavaSpec edit.
- Verified: selected 1/1; complete subject 2/2; full domain 65/65; Maven domain verify exited zero; zero pending; exact two paths; report hashes captured.
- Warnings: runtime registry `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; initial wrong-profile setup is excluded; Maven `-q` has no textual summary; agent-contract wording drift remains; dataset-writer did not runtime replay.
- Partition: `kms-aes-gcm-vocabulary`; co-partition with episodes 0063–0077 and the existing framework-regression family.
- Next: independent curator review of exact raw/candidate hashes, compilation RED, two-commit chronology, GREEN evidence, privacy minimization, claims and partition.
