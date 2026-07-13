# Magrathea PKI JavaSpec Dataset

This directory retains the replacement Magrathea PKI JavaSpec corpus and its audit history.

## Current classification

- `raw/v2/` contains 31 immutable structured episode records derived from sealed `spec-driven` raw event streams.
- All 31 raw behaviors remain historically `BEHAVIOR_VERIFIED`.
- Episodes `0020` through `0030` have final `CURATED_SFT` exports. Episode `0030-keymetadata-begin-terminal-destruction` was approved by independent curator trace `f02d6c09-7056-427b-8f87-d3f9c010f21e`; its export is byte-identical to reviewed SHA-256 `596d4248f91c20ec4464def68e35645653311f5cc87a8ca0fe94c90314a1df0e`.
- Episode `0031-keymetadata-complete-terminal-destruction` records the metadata-level continuation from `DESTROYING` to `DESTROYED` without claiming operation identity, orchestration, provider destruction, tombstones, persistence, audit, retries, reconciliation, or sanitization. Its SFT view remains quarantined pending independent curator review of the sealed tool-registry metadata mismatch.
- Episodes 0020–0022, 0024–0025, and 0027–0029 remain in partition family `kms-key-lifecycle-state`. Incident `incident-0005-terminal-destruction-source-state-conflict` is retained as non-training historical stop evidence and co-partitioned in that correction family; its resolution overlay is not rewritten. Episodes 0023, 0026, 0030, and 0031 remain in `kms-key-metadata` and are co-partitioned with episode 0019.
- Other derived views remain under `curated/quarantine/` with promotion blocked. The episode 0020–0030 reviewed inputs are retained there unchanged as immutable byte-review evidence, while episode 0031 awaits review. Episodes 0022–0031 retain four pre-existing installed agent-contract policy-text failures only as an external governance warning. No RL, preference, or evaluation artifact was emitted for episode 0031.
- No preference or evaluation record exists.
- Both RL sidecars are under `rl/v1/quarantine/`. Their shared full `trajectory-boundaries.json` artifacts disclose later actions and observations when referenced from earlier states.
- Incident `incident-0002-javaspec-boolean-record-component-generation` is quarantined because its original derived cleanup claim contradicted its sealed final worktree. Its trace ended with three untracked slice files even though HEAD and the committed tree were unchanged.

Historical `CURATED_SFT_CANDIDATE` values inside immutable raw V2 records are preserved as recorded facts. `manifest.jsonl` distinguishes `recordedCurationStatus` from the current `effectiveCurationStatus`, sets `promotionBlocked`, and points to quarantined derived views. It is the mutable classification and correction index; it does not rewrite sealed history.

## Admission policy

A numbered episode requires a sealed `RAW_EVENT_STREAM` from `spec-driven`, chronological JavaSpec RED/GREEN evidence, executable launcher provenance, bounded domain-only changes, and schema/hash validation. A passing behavior establishes behavior verification only. SFT promotion additionally requires a faithful structured view containing actual assistant tool names and arguments, linked observations, bounded patch/action evidence, and RED/GREEN chronology; missing details must never be fabricated.

Canonical requirement IDs never use an invented `-PARTIAL` suffix. Where immutable records contain that historical spelling, the manifest supplies `requirementReferenceCorrection.canonicalRequirementIds` and separately classifies coverage as `PARTIAL_DOMAIN_EVIDENCE`.

## Layout

- `manifest.jsonl` — mutable corpus classification, portable trace references, and correction index.
- `raw/v2/` — immutable authoritative structured episodes.
- `artifacts/` — retained evidence plus non-destructive superseding corrections.
- `curated/sft-candidates/` — active candidates; intentionally empty.
- `curated/quarantine/` — retained prior derived views, not promotion-eligible.
- `curated/sft/` — independently approved SFT views; contains episodes 0020 through 0030.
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
