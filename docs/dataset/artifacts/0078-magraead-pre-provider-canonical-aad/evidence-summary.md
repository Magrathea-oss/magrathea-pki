# Evidence summary — 0078-magraead-pre-provider-canonical-aad

## Admission

Accepted as one sealed `RAW_EVENT_STREAM` pure-domain JavaSpec behavior from `spec-driven` v9. The existing `MagraeadEnvelope` subject and specification were present at base `c06edfdc5174ebf5e5c3fb5da1d3b3c9ccfa90dc`.

## Provenance and chronology

- Seal: complete, exit 0, 329 canonical events, SHA-256 chain valid.
- Tools: 53 assistant calls, 53 starts, 53 ends; names/arguments and chronological pairing are exact; no parallel tool-call groups.
- Runtime registry: `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d`; metadata/handoff registry: `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5` (warning preserved).
- JavaSpec: 1.0.0-RC4, selected JAR SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`, fingerprinted before baseline.
- Base → RED → GREEN: `c06edfdc5174ebf5e5c3fb5da1d3b3c9ccfa90dc` → `a066c04b59ee4d2af1be9a849b5d6c62f795012a` → `5596e03ea6ef4a759e0233f8d1e2078d6eb33154` with direct ancestry and exact two-path scope.

## RED/GREEN

- Java 21 existing-subject baseline: 1/1, zero pending.
- RED: seven compilation errors prove the new static API was absent; production had not changed.
- RED commit: specification only. GREEN commit: production only.
- Selected GREEN: 1/1. Complete subject: 2/2. Full domain: 65/65. Maven domain verify: exit 0.
- Post-edit hashes: production `c5355b42563c931a5d535f33d27aa6e50b21c06ee501f4230c1510aa4b0c7a45`; specification `f209d55948683ff892482d0a2dba8c4970537b70b26b2def607b259c27b4b78c`.

## Scope and curation

The exact AAD bytes cover magic, version, scheme, flags, unsigned-u16 strict UTF-8 handle length/bytes and unsigned-u32 ciphertext length in network order. Null/out-of-range requests use the stable non-echoing typed envelope failure, every result is fresh, and the instance method delegates. Provider execution and broader layers remain unclaimed. The derived candidate is quarantined pending independent curator review; no RL/preference/evaluation output exists.
