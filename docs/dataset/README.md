# Magrathea PKI JavaSpec Dataset

This directory retains the replacement Magrathea PKI JavaSpec corpus and its audit history.

## Current classification

- `raw/v2/` contains 51 immutable structured episode records derived from sealed `spec-driven` raw event streams.
- All 51 raw behaviors remain historically `BEHAVIOR_VERIFIED`.
- Episodes `0020` through `0050` have final `CURATED_SFT` exports after independent curator approval. Episode `0050` was promoted only after a fresh independent rereview approved its append-only provenance correction and exact byte-reviewed candidate. Episode `0051` remains `BEHAVIOR_VERIFIED` with a quarantined structured view pending independent review.
- Episode `0031-keymetadata-complete-terminal-destruction` records the metadata-level continuation from `DESTROYING` to `DESTROYED` without claiming operation identity, orchestration, provider destruction, tombstones, persistence, audit, retries, reconciliation, or sanitization.
- Episode `0032-destruction-operation-id-opaque-token` records the new-subject `DestructionOperationId` value object: an immutable Java record preserving the exact supplied opaque token and rejecting null. No allocation, uniqueness, retry/idempotency association, use-case, persistence, audit, provider, tombstone, or full destruction-completion behavior is claimed.
- Episode `0033-keymetadata-permits-content-signing` records the pure-domain conjunction of lifecycle cryptographic usability and `KmsKeyUsage.SIGN` membership. Signing execution, typed application denials, provider non-invocation, hashing, ECDSA, DER encoding, adapters, authorization, persistence, audit, and full requirement completion remain unclaimed.
- Episode `0034-sha256-prehashed-digest` records a SHA-256-bound immutable digest value that accepts exactly 32 bytes, rejects other lengths with `InvalidDigestLengthException`, defensively copies arrays, and has content value equality. No signing operation, use case, adapter, provider mechanism, or additional algorithm is claimed.
- Episode `0035-signing-operation-id-canonical-base64url` records an exact canonical signing-operation identity: 22 ASCII unpadded base64url characters decoding canonically to 16 bytes, exact token/value semantics, and typed non-echoing `INVALID_SIGNING_OPERATION_ID` rejection. No request binding, HMAC, coordination, journal, persistence, replay, use case, adapter, or provider behavior is claimed.
- Episode `0036-signing-operation-kind-sign-content` records the initial audited provider-neutral operation vocabulary: only `SIGN_CONTENT`, explicit stable wire token `SIGN_CONTENT`, exact case-sensitive `Optional` lookup, and `SIGN_PREHASHED` remaining unknown. No request binding, fingerprint/HMAC, scheme, signing execution, state machine, event, journal, application, or infrastructure behavior is claimed.
- Episode `0037-signing-request-fingerprint-opaque-32-byte` records an immutable opaque 32-byte commitment value with defensive input/output copying, content equality/hash semantics, and stable typed non-echoing `INVALID_SIGNING_REQUEST_FINGERPRINT` rejection. No HMAC computation, content handling, digest/correlation identifier, request binding, coordinator, journal, application, or infrastructure behavior is claimed.
- Episode `0038-signing-scheme-stable-vocabulary` records the initial pure-domain audited signing-scheme vocabulary: only `SHA_256_WITH_ECDSA`, explicit stable wire token `SHA_256_WITH_ECDSA`, and exact case/whitespace-sensitive null-safe `Optional` lookup. It does not depend on application `ContentSigningAlgorithm` and claims no additional algorithm, request binding, HMAC, signing execution, state machine, journal, event, application, or infrastructure behavior.
- Episode `0039-signing-request-binding-exact-identity` records the immutable exact six-component audited `signContent` identity: `SigningOperationId`, trusted caller identity, `KeyHandle`, `SigningOperationKind`, `SigningScheme`, and `SigningRequestFingerprint`. Record equality/hash uses every component without normalization or derived data; stable non-echoing `INVALID_SIGNING_REQUEST_BINDING` rejects null components and caller identities that are blank or exceed 512 UTF-8 bytes. No HMAC, content handling, conflict classification, state, event, journal, application, or infrastructure behavior is claimed.
- Episode `0040-signing-terminal-outcome-stable-vocabulary` records the complete initial terminal-result vocabulary: exactly `SUCCESS`, `FAILURE`, and `OUTCOME_UNCERTAIN`, explicit same-spelling stable wire tokens, and null-safe exact case/whitespace-sensitive lookup. `OUTCOME_UNCERTAIN` means provider effect and result cannot be established and does not imply retry safety. No result payload, failure code, state transition, release eligibility, retry behavior, event, journal, application, or infrastructure behavior is claimed.
- Episode `0041-signing-success-result-exact-p256-der` records the immutable exact EC P-256 DER ECDSA-Sig-Value terminal-success payload. It defensively copies input/output, uses byte-content equality/hash semantics, accepts only a DER SEQUENCE of exactly two minimally encoded positive in-range `r`/`s` INTEGERs with no trailing bytes and at most 72 bytes, represents `SUCCESS`, and rejects invalid provider values with stable non-echoing `SIGNING_PROVIDER_INVALID_RESULT`. No operation identity, journal commitment, failure/uncertain result, transition, release/replay, application, or infrastructure behavior is claimed.
- Episode `0042-signing-failure-result-code-only` records the immutable one-component definite provider-failure result. It carries only `SigningFailureCode.SIGNING_PROVIDER_FAILURE`, uses exact stable wire-token lookup, rejects null construction with a fixed non-echoing message, has record value semantics, reports `FAILURE`, and by shape excludes signatures and arbitrary provider details. No free-form failure parameter, uncertain result, transition, event, journal, replay, application, or infrastructure behavior is claimed.
- Episode `0044-signing-terminal-result-closed-union` records the sealed terminal-result union permitting exactly the existing success, failure, and uncertain result records with their existing outcomes and payload invariants unchanged. Curator trace `730854ab-7b51-4687-b1c0-a005de523a62` withheld the initial promotion after independently disproving the recorded repository-validator exit-0 claim. The immutable raw and quarantine remain preserved; a correction overlay resolved validator scope, and fresh independent curator trace `1a93e207-0604-4b55-9d29-0ee5d0f14e77` approved the byte-identical final export.
- Episode `0047-signing-audit-event-id` records the stable exact composite identity of a `SigningOperationId` and `SigningAuditEventPhase`, whose closed exact wire vocabulary is `INTENT` and `TERMINAL`. Record equality preserves replay identity and distinguishes phases; null construction is rejected with a fixed non-echoing typed error. No event payload/type mapping, commitments, persistence, transitions, ports, application, or infrastructure behavior is claimed.
- Episode `0048-signing-audit-event-type` records the complete initial four-token signing audit-event vocabulary and intrinsic semantic mapping: `KEY_SIGNING_INTENT` maps to `INTENT` with no terminal outcome; `KEY_USED_FOR_SIGN`, `KEY_SIGNING_FAILED`, and `KEY_SIGNING_OUTCOME_UNCERTAIN` map to `TERMINAL` with `SUCCESS`, `FAILURE`, and `OUTCOME_UNCERTAIN`. Exact lookup is case- and whitespace-sensitive. No event record, payload, commitment, persistence, port, transition, application, or infrastructure behavior is claimed.
- Episode `0049-signing-operation-kind-sign-prehashed` expands the existing operation-kind comparison vocabulary to exactly `SIGN_CONTENT` and `SIGN_PREHASHED`, with exact same-spelling stable tokens and case-/whitespace-sensitive null-safe lookup. `SIGN_PREHASHED` supports operation-ID binding-conflict comparison only; audited signPrehashed orchestration and provider support remain unclaimed.
- Episode `0050-policy-id-canonical-base64url` records the new-subject provider-neutral `PolicyId`: an immutable exact token value accepting only 22 ASCII unpadded base64url characters that decode canonically to exactly 16 bytes, with exact record equality/hash and stable non-echoing `INVALID_POLICY_ID` rejection. Independent curator trace `519397f1-42ab-407f-a12f-e53d688d2872` required correction because sealed event sequence 0 reports runtime tool-registry fingerprint `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d`, while metadata/handoff report `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; immutable raw and evidence agreement claims are superseded only by an append-only overlay. Fresh independent curator trace `900127d9-a755-4c12-baec-2d8b9b8d89c3` accepted the disclosed mismatch as a non-blocking provenance warning and approved exact candidate SHA-256 `800a0f5575e212c60186422bb07f2c41ea6f076eb8ca11270a649175a924be40` for byte-identical status-only promotion. It claims no other identifiers, configured-policy rules, denial ordering or audit, application, adapter, provider, persistence, or full acceptance behavior.
- Episode `0051-policy-version-canonical-unsigned-decimal` records the new-subject provider-neutral `PolicyVersion`: an immutable long-backed value restricted to 1 through `Long.MAX_VALUE`, with exact record semantics and strict minimal ASCII unsigned-decimal parsing/formatting. Null, empty, signed, whitespace-bearing, leading-zero, non-ASCII, non-positive, and overflowing values fail with stable non-echoing `INVALID_POLICY_VERSION`. Runtime tool-registry fingerprint `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; the warning is disclosed from initial recording and no values-agree claim is made. No policy rules, evaluation, denial audit, application, adapter, provider, persistence, or full acceptance behavior is claimed.
- Episodes 0020–0022, 0024–0025, and 0027–0029 remain in partition family `kms-key-lifecycle-state`. Incident `incident-0005-terminal-destruction-source-state-conflict` is retained as non-training historical stop evidence and co-partitioned in that correction family; its resolution overlay is not rewritten. Episodes 0023, 0026, 0030, 0031, and 0033 remain in `kms-key-metadata` and are co-partitioned with episode 0019. Episode 0032 is in `kms-destruction-operation-identity` and is co-partitioned with episode 0018 and the destruction family 0027–0031. Episode 0034 starts partition family `kms-sha256-prehashed-digest`; episodes 0035–0049 are co-partitioned in `kms-signing-operation-identity`; episodes 0050–0051 are co-partitioned in `kms-key-policy-identity`.
- All episode 0020–0051 quarantine inputs remain under `curated/quarantine/` unchanged as immutable byte-review evidence. Final status is supplied by independent-review, correction, and promotion overlays plus the mutable manifest. Episodes 0031–0033 preserve both sealed tool-registry fingerprints as provenance warnings; episode 0044 preserves its disclosed runtime/metadata versus handoff fingerprint difference; episodes 0048–0050 preserve their runtime versus metadata/handoff fingerprint disagreements as independently accepted non-blocking provenance warnings. Episode 0050 prior `PASS_VALUES_AGREE` claims remain immutable historical errors and are not effective status; its fresh rereview approval and promotion overlay preserve both fingerprint values without normalization. Episode 0051 records the same runtime-versus-metadata/handoff disagreement directly as `valuesAgree=false` and remains pending independent review. Episodes 0022–0051 retain pre-existing installed agent-contract policy-text failures only as an external governance warning. Episodes 0050–0051 have no RL, preference, or evaluation output and are not evaluation-eligible.
- No preference or evaluation record exists.
- Both RL sidecars are under `rl/v1/quarantine/`. Their shared full `trajectory-boundaries.json` artifacts disclose later actions and observations when referenced from earlier states.
- Incident `incident-0002-javaspec-boolean-record-component-generation` is quarantined because its original derived cleanup claim contradicted its sealed final worktree. Its trace ended with three untracked slice files even though HEAD and the committed tree were unchanged.

Historical `CURATED_SFT_CANDIDATE` values inside immutable raw V2 records are preserved as recorded facts. `manifest.jsonl` distinguishes `recordedCurationStatus` from the current `effectiveCurationStatus`, sets `promotionBlocked`, and points to quarantined derived views. It is the mutable classification and correction index; it does not rewrite sealed history.

## Admission policy

A numbered episode requires a sealed `RAW_EVENT_STREAM` from `spec-driven`, chronological JavaSpec RED/GREEN evidence, executable launcher provenance, bounded domain-only changes, and schema/hash validation. A passing behavior establishes behavior verification only. SFT promotion additionally requires a faithful structured view containing actual assistant tool names and arguments, linked observations, bounded patch/action evidence, and RED/GREEN chronology; missing details must never be fabricated.

Raw V2 episodes are immutable, unsanitized sealed evidence and may retain private machine paths that were directly observed. They must never retain credentials or secret material. Private-path and harness-trailer privacy gates apply to newly derived SFT message views, which must pass the workflow-owned `validate-sft-candidate.py`; neutralization never rewrites raw evidence. Mutable metadata and incidents remain subject to the repository private-path scan. Regression fixtures under `scripts/fixtures/privacy-scope/` lock this boundary: an observed raw private path is allowed, raw secret material remains blocked, and a derived private path fails with `SFT-PRIVATE-PATH-001` while its neutralized form passes.

Canonical requirement IDs never use an invented `-PARTIAL` suffix. Where immutable records contain that historical spelling, the manifest supplies `requirementReferenceCorrection.canonicalRequirementIds` and separately classifies coverage as `PARTIAL_DOMAIN_EVIDENCE`.

## Layout

- `manifest.jsonl` — mutable corpus classification, portable trace references, and correction index.
- `raw/v2/` — immutable authoritative structured episodes.
- `artifacts/` — retained evidence plus non-destructive superseding corrections.
- `curated/sft-candidates/` — active candidates; intentionally empty.
- `curated/quarantine/` — retained prior derived views, not promotion-eligible.
- `curated/sft/` — independently approved SFT views; contains episodes 0020 through 0050.
- `incidents/` — incident records, including explicit quarantine disposition.
- `rl/v1/sidecars/` — admitted RL sidecars; intentionally empty.
- `rl/v1/quarantine/` — the two retained, inadmissible RL sidecars.

Portable sealed-trace references use `trajectory://<relative-path>`. Manifest entries for episodes `0001`–`0011` and incidents `0001`–`0003` include events, metadata, and seal SHA-256 digests and byte sizes. Routine validation does not depend on a private machine path. Optional trace validation resolves these URIs against `MULTI_AGENT_TRAJECTORY_DIR` (default `~/.pi/agent/trajectories`).

## Validation

The workflow schemas remain authoritative and external to this repository:

- `~/.pi/agent/skills/multi-agent/schemas/bdd-java-episode-v2.schema.json`
- `~/.pi/agent/skills/multi-agent/schemas/bdd-java-rl-episode-v1.schema.json`

Run routine repository and dataset-owned checks from the repository root:

```bash
./scripts/validate-dataset
./scripts/validate-rl-dataset
MULTI_AGENT_SKILL_ROOT="${MULTI_AGENT_SKILL_DIR:-$HOME/.pi/agent/skills/multi-agent}"
python3 "$MULTI_AGENT_SKILL_ROOT/enforcement/packs/pi-java-multiagent/validators/validate-agent-contracts.py" \
  --root "$MULTI_AGENT_SKILL_ROOT" \
  --project-root "$PWD"
python3 docs/dataset/scripts/validate-audit-corrections.py
```

The installed `pi-java-multiagent` validator above is the current agent-contract validation entry point. Immutable raw episodes retain their originally observed `./scripts/validate-agent-contracts` commands as historical evidence; those observations are not current replay instructions.

When the sealed trajectory store is available, also run:

```bash
python3 docs/dataset/scripts/validate-audit-corrections.py --sealed-traces
```

The optional audit verifies trace digest/size/seal equality and exact assistant tool-call / execution-start / execution-end pairing. Episode `0005` must prove `45/45/45` with identical tool-call ID sets.
