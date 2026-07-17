# Resume capsule — 0067-magraead-v1-envelope

- Commit `07fe1688f2f8fd8b1693608e2638b1b486d79546`; tree `4e33a7e1fbb6c567ab7d76f490573d604519bac7`; requirements ADR-0013 and REQ-KMS-ENCRYPTION-001.
- Behavior: exact bounded MAGRAEAD v1 framing/network order; strict byte-preserving UTF-8 handle; checked total validation; exact encoding and canonical internal AAD; stable non-echoing malformed rejection; defensive bytes and content value semantics.
- Generation: successful `describe`; production absent through specification authoring and structural RED; `call_gfN0P2Kz4xfBGQmt3R0CM06n|fc_01256160ea0a33d3016a59d7fec88c81918a5846a46a245407` first created production with exact `Generated record skeleton:` output.
- Files: exactly three paths and committed hashes in `verification-evidence.json`.
- Verified: baseline 52/52; structural/generated RED; selected and subject 1/1; domain/Maven 53/53; zero pending; seal/chain/privacy/scope PASS.
- Chronology warning: four pre-generation framework naming stops required bounded evidence corrections; after production, one generated-proxy byte-array reference-equality failure required a behavior-preserving specification correction before GREEN.
- Registry warning: runtime `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; preserve `valuesAgree=false`.
- Partition: `kms-aes-gcm-vocabulary`; co-partition with episodes 0063, 0064, 0065, 0066, and future continuations.
- Next: independent read-only curator review. Do not claim cryptographic execution, nonce durability, provider/JCA, plaintext, caller AAD, decryption mapping, application, adapter, persistence, RL, preference, evaluation, or scenario completion.
