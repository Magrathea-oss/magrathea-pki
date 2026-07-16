# Evidence summary — 0060-policy-denial-event-canonical-secret-minimized

- Sealed trace: `1b85766d-1e19-4805-9312-3dcec047ff3a`; events `e4352aa0102018a7eb157fdb06e0e9e2f6062fc2e1f99517c3f114f3b26d9ad5`; metadata `bf817c3c4ea721df1611221c731293407c83becb8fc98cdb1357dbcdcbb4710d`; seal `a9c9b4bdd3871634c1a1a46c06e5a6423d257446b8957528f13010693f2a441d`.
- Launcher provenance preceded baseline: JavaSpec `1.0.0-RC4-dev-4a140c9`, JAR `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`.
- New-subject boundary: all five paths were absent; `describe` created only the initial specification/support; production remained absent through the first spec edit and non-writing dry-run; `javaspec run --generate` first created `PolicyDenialEvent.java` with the exact `Generated record skeleton:` result.
- RED: missing record dry-run, then generated record compilation RED with three pending stubs plus absent package-level type/outcome vocabularies and typed exception.
- Incident-0006 avoidance: generated support imports package-level `PolicyAuditEventType` and `PolicyDenialOutcome`; `PolicyDenialEvent` declares no nested classes.
- GREEN: selected 1/1, full domain 46/46, zero stubs, Maven module 46 tests/JavaSpec 46/46, and full reactor exit 0; all gates were rerun after reflection tightened constructor shape.
- Invariants: exact eight fields; one-value type/outcome; non-null; caller nonblank and <=512 UTF-8 bytes without normalization; 0..64 non-null unique canonically sorted defensive/unmodifiable rule IDs; full `Instant`; exact equality/hash; stable non-echoing typed error.
- Secrecy reflection excludes prohibited secret/provider/expression/transport/trace/`SigningOperationId` fields and APIs.
- Scope: direct child `b84aa6f3ea28ba0dae491df69879f28e85e36e1c` of `1feaf901240b203930415df777caf34972909938`, exactly five authorized files, patch `7014fceaac9b801627a21ef454c8ecacf0c429e3e5b22abfd97a03dc21f178ea`.
- Registry warning: runtime `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; `valuesAgree=false` is preserved.
- Privacy: immutable raw evidence remains unsanitized; the derived candidate neutralizes private roots and removes only harness trailers.
- Partition: `kms-key-policy-identity`, co-partitioned with episodes 0050–0059.
- Curation: behavior verified; candidate quarantined pending independent curator review; no dataset-writer runtime replay, RL, preference, or evaluation output.
