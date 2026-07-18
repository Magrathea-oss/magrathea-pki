# Episode 0074 evidence summary

## Behavior

`MagnonceAuthorityStateBasename` is one immutable authority-checksum-bound canonical MAGNONCE value. It renders and strictly parses OPEN/CLOSED state, the exact bounded next counter, a canonical lowercase RFC 4122 UUIDv4 token, and a 64-lowercase-hex SHA-256 checksum. The checksum binds `MAGNONCE-STATE-NAME-V1`, the existing authority checksum, state byte, unsigned-u64 counter, and UUID bytes. Stable rejection does not echo input.

## Fresh JavaSpec RED → GREEN

- Fixed JavaSpec `1.0.0-RC4` JAR SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f` was captured before cleanup, baseline, or authoring.
- Installed Maven cleaned stale outputs and established the pre-authoring module baseline. The absent wrapper and one direct-post-clean invocation without Maven-generated support are disclosed setup failures, not RED evidence.
- The subject/specification/exception were absent at base. `describe` created only the initial specification. Production remained absent through the semantic edit, one no-write generator naming correction, and meaningful missing-subject RED.
- Generation call `call_zvPIqBf0UuKcXeuIY8xuXyqK|fc_0344cc937f35170f016a5b880cfaa8819189b0c00c8e949511` first created the exact production path and reported `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/encryption/MagnonceAuthorityStateBasename.java`. The generated skeleton remained compilation RED on missing behavior; a generated-accessor/private-helper name collision was corrected without weakening before GREEN.
- Selected and subject runs passed 1/1; full domain passed 61/61; clean Maven module verify exited 0. Final reports show zero pending generation and stubs.
- Fresh selected and clean Maven regenerated support use `MagnonceAuthorityStateBasename.State`, never package-level `State`; clean Maven support uses `UUID` and compiled.

## Provenance, scope and claims

The sealed RAW_EVENT_STREAM has 397 canonical chained events and 74 exact tool triples. Parallel tool calls are preserved as grouped assistant actions. Commit `0a9c57729449be1fe25ea642e002ff18059df85b` is a direct child of `6c8de66abf05268fcf4fdc0698d5d0fc53d6ebf1` and changes exactly the three authorized pure-domain production/specification paths. Runtime/metadata registry mismatch and the installed project agent-contract wording drift remain disclosed. Candidate output minimizes only broad repetitive successful listings and neutralizes private roots.

Episode 0074 belongs to `kms-aes-gcm-vocabulary` with episodes 0063–0073. It is partial domain evidence for cases 01, 18, 19, 22, 23 and 34—not acceptance completion. Transitions, reserve/close, directories/filesystems, application, adapters, providers, persistence, RL, preference and evaluation remain unclaimed. The corpus audit-corrections helper is still pinned to the pre-0074 count and therefore warns after this append; episode-local schema/privacy/hash checks pass. Independent curator review is required.
