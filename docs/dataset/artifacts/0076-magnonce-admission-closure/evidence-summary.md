# Episode 0076 evidence summary

## Behavior

`MagnonceAuthorityStateBasename.close(UUID)` performs one pure-domain MAGNONCE admission-closure transition. OPEN(n) closes to checksum-valid CLOSED(n) with the same authority and counter using a fresh distinct UUIDv4. CLOSED returns the exact same instance without validating or replacing its token, preserving byte-for-byte filename identity.

## JavaSpec RED → GREEN

- Fixed JavaSpec `1.0.0-RC4` JAR SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f` was captured before baseline and authoring.
- The subject/specification existed at base. Subject JavaSpec passed 2/2 before one semantic specification edit.
- A dry-run produced only a skipped setup diagnostic and is not RED evidence. The subsequent selected compile established genuine RED with eight missing `close(UUID)` diagnostics.
- The smallest GREEN production edit adds only `close(UUID)`: counter-preserving OPEN→CLOSED with transition UUID validation, and identity-preserving CLOSED idempotence.
- Selected passed 1/1; subject passed 3/3; full domain passed 63/63; Maven clean verify passed 63 tests plus JavaSpec 63/63. Post-clean selected, subject and full reruns passed 1/1, 3/3 and 63/63 with zero pending.

## Provenance, scope and claims

The sealed RAW_EVENT_STREAM has 298 canonical chained events and 47 exact executed tool triples. One zero-usage WebSocket transport response caused an agent restart after baseline but no tool execution; subsequent chronology is complete. Commit `b44e0b8555f0d152db831f49becdbdffb4e6ef51` is the direct child of `22b1a73f596e516ab5564ad4a3f77d17cf39e74b` and changes exactly the two authorized pure-domain production/specification paths. Runtime/metadata registry mismatch, dry-run setup correction, transport gap, project agent-contract warnings, minimized outputs and lack of dataset-writer runtime replay remain disclosed.

Episode 0076 belongs to `kms-aes-gcm-vocabulary` with episodes 0063–0075. It is partial domain evidence for cases 30, 31, 32 and 34—not complete acceptance. Exact-source rename/fsync, competition, lifecycle coordination/drain, restart orchestration, application, adapters, providers, persistence, RL, preference and evaluation remain unclaimed. Independent curator review is required.
