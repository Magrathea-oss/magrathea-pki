# Episode 0043 evidence summary

## Behavior

`SigningUncertainResult` is one atomic pure-domain terminal-uncertainty value. It is an immutable zero-component record with stable code `SIGNING_OUTCOME_UNCERTAIN`, reports `SigningTerminalOutcome.OUTCOME_UNCERTAIN`, and has exact record value semantics. Its public shape contains only `code`, `outcome`, and standard record methods, so it carries no signature, provider/failure detail, content, digest, exception, secret, retry instruction, or mutable state. Uncertainty means the provider effect or exact result cannot be established; this value never authorizes re-signing.

No retry policy, transition, event, journal, replay coordination, application, or infrastructure behavior is added.

## Chained trace integrity

- Primary implementation trace: `3ee68c90-c7c4-414d-b312-8c7d90f1785b` — complete, exit 0, 344 events
  - events SHA-256 `80b66d6b03ce9528bd0f93946eae0d6497d0ce179ff546f9db7e4fc26e29df75`
  - metadata SHA-256 `098936c22d26418fb0bcf7dbe3e0b2101b147cbc50d213c79fe0890ae43847bb`
  - seal SHA-256 `618c930dae4c3a0050a24e33c289d567f7ab1c66226e98e8d7440d15bf369937`
  - final event hash `934380f826da9de1ddb714d48d993e1d96c3a3dbb04139f22d4e60c7aaaeb15b`
  - tool proof: 54 assistant calls / 53 starts / 53 ends; the only unexecuted call was streamed at source sequence 324 immediately before a provider WebSocket failure
- Continuation trace: `82f8ecd6-a28e-4cb8-9962-0fd501cf30c0` — complete, exit 0, 209 events
  - events SHA-256 `d1ceb9caca0f2512be55975e1e93157ff42b182ec11c4140a86e47d55d6422a8`
  - metadata SHA-256 `4b17494ff35c91e8a15c1ee469dbc04eb8e5d643ba9c5230089479c8d993a39e`
  - seal SHA-256 `9e9a203b6b245f2df69061ff06074ad7b134478d11244cc1f4b3e9c43daa3ffa`
  - final event hash `b81a444ecf3c2a758107eac03d54c73c19606e969c7c57cf131e0ce682c1172e`
  - tool proof: 35/35/35
- Both canonical hash chains validate independently from zero-hash genesis.
- Both traces are `spec-driven`, prompt `bdd-java-spec-driven-v9`, `RAW_EVENT_STREAM`, workflow `bdd-java`, tool registry `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`.
- JavaSpec: RC4-dev-4a140c9, selected JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`.

V2 has no dedicated `traceChain` property. It nevertheless permits this non-flattened representation: `provenance` records the single base-to-final repository interval; `artifacts` references the local `trace-validation.json`, which records both complete immutable events/metadata/seal triples; selected raw events retain source trace IDs, source sequences, and timestamps; and the manifest retains external trace references. No seal or stream is rewritten as a synthetic combined trace.

## RED/GREEN and continuation

- Base: `2895a07059ebf936a7642379cf8133fa76d72d9c` / `44df301ca24ce576a4354ad25bd314899f414561`; subject and spec absent.
- After correcting an invalid root-relative launcher command, exact launcher provenance preceded baseline. The first baseline passed 29/29 but exited 70 because the requested ignored report directory did not exist; after creating that directory, the authoritative Java 21 baseline passed 29/29 with zero pending.
- `javaspec describe` generated the initial specification/support and explicitly no production class. Production remained absent through first spec edit and structural RED.
- Structural and generation dry-run RED reported the missing record without writing production.
- `javaspec run --generate` first created the exact zero-component record skeleton, emitted `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/signing/SigningUncertainResult.java`, retained two stubs, and remained RED: 0 passed, 1 failed, 1 broken.
- The smallest GREEN replaced only the two generated stubs with fixed outcome and code values.
- Primary gates passed selected 1/1, subject 1/1, full 30/30, Maven verify, zero stubs, and Surefire 30/30.
- A provider WebSocket failure then left one hash call unexecuted; three automatic retries ended `fetch failed`. No commit occurred in the primary trace.
- The continuation explicitly named the primary, read unchanged files, observed hashes `fb7280bebca7c6100f07e80df50569b557c7718229eb6cecfe29eceb82d616b8` and `963e9cbe52a3e5dcd9c33df829e8bede8c3859815445dcfc9d487b2eb4273bdb`, reran OpenJDK 21 selected 1/1, full 30/30, Maven/Surefire 30/30 with zero pending/stubs, and committed exactly the same bytes at `491fc2cd80f2ed88b685e38b647a66ab375b5a42` / `fe4fec1ac367985d0648093d9ad1af1fb6aba858`.
- Independent reconstruction from the primary generated reads and bounded edits exactly matches continuation and commit bytes.

A pristine archive omits ignored `trust-engine-kms-domain/target/generated-sources/javaspec/spec/com/magrathea/trustengine/kms/signing/SigningUncertainResultSpecSupport.java`. Run `mvn -pl trust-engine-kms-domain verify` before direct selected/full JavaSpec replay. Dataset-writer performed no runtime domain replay and makes no replay claim.

The structured view is quarantined pending independent curator review and co-partitioned with episodes 0035–0042 in `kms-signing-operation-identity`. No RL, preference, or evaluation artifact exists.
