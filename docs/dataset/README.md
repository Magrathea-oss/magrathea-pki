# Magrathea PKI JavaSpec Dataset

This directory retains the replacement Magrathea PKI JavaSpec corpus and its audit history.

## Current classification

- `raw/v2/` contains 28 immutable structured episode records derived from sealed `spec-driven` raw event streams.
- All 28 raw behaviors remain historically `BEHAVIOR_VERIFIED`.
- Episodes `0020-pending-audit-lifecycle-identity`, `0021-key-lifecycle-cryptographic-usability`, `0022-key-lifecycle-audit-backed-activation`, `0023-key-metadata-audit-backed-activation`, `0024-disabled-lifecycle-vocabulary`, `0025-operator-disable-transition`, `0026-keymetadata-operator-disable`, and `0027-destruction-lifecycle-vocabulary` have final `CURATED_SFT` exports approved by independent curator traces `343fad50-4b16-49ec-b7a5-757f996a66e9`, `d71afa5f-ecd0-4ffd-acb8-590be84e25e4`, `99e51796-aaaa-47fd-9b6b-fb76c255f8f8`, `e4e93291-7f01-4733-b69d-80ee7bc2cefc`, `a37d8002-9518-4c41-b986-5cba6367cc3c`, `44fffc1a-b5ea-4b6b-ae13-9ee9640cd2a1`, `cb57791c-cf9e-4653-8549-6ef6509dea39`, and `523bcd83-9c90-43f4-8c75-d5364e4f2878`, respectively. Their exports are byte-identical to reviewed SHA-256 values `7cbc805e4dca57e12d39df8dbdc6b29f3464cbbbdd605e8826c7f7125741d065`, `7909998065e36cb35a53f1f40cd8fba4409b787c4f840c5ca0b7c4e8d963e85e`, `896748d983bddf09b28bd0c31becc11be4958bb63e2905f52196e4753099d453`, `1c2def0b28a65da6ee7af3995ae4b8ec38e2e7616e41ab9757f0c160066d2472`, `8742432474330a4d4ce1a543c59c4fea15caa0d4d876825dbd84037239e07ef5`, `0095380da039c18e88b0e254d0397aea6ece018bed7a3306cddadb3aca16eb44`, `a4f439b1d8b3b712cd11459b9904b33b5c693c9b9688b4f64666106ed2f77276`, and `03ca26ced3aaed6f1606e432096c7ccb8e2b49fdf4a43a366e2b435fe89b706b`. Episodes 0020–0022, 0024–0025, and 0027 remain in partition family `kms-key-lifecycle-state`; episodes 0023 and 0026 remain in `kms-key-metadata` and are co-partitioned with episode 0019.
- Episode `0028-begin-terminal-destruction` is `BEHAVIOR_VERIFIED`; its structured SFT view remains quarantined pending independent curator review. It resolves incident 0005 through an append-only resolution overlay. No RL, preference, or evaluation artifact was emitted.
- Other derived views remain under `curated/quarantine/` with promotion blocked. The episode 0020–0027 reviewed inputs are retained there unchanged as immutable byte-review evidence. Episodes 0022–0027 retain four pre-existing installed agent-contract policy-text failures only as a non-blocking external governance warning. No RL, preference, or evaluation artifact was emitted for episode 0027.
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
- `curated/sft/` — independently approved SFT views; contains episodes 0020 through 0027.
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
