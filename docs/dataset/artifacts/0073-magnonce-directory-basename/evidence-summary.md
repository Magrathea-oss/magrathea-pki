# Episode 0073 evidence summary

## Behavior

`MagnonceDirectoryBasename.from(KeyHandle)` derives an immutable canonical MAGNONCE v1 per-key basename as `magnonce-<64 lowercase SHA-256 hex>.v1`. The digest binds ASCII `MAGNONCE-DIR-V1`, the unsigned-u16 big-endian exact UTF-8 byte length, and exact KeyHandle UTF-8 bytes. It preserves decomposed/composed Unicode distinction without normalization and exposes no path or filesystem operation.

## RED → GREEN

- Exact JavaSpec executable fingerprint preceded the authoritative Java 21 baseline: 59/59, zero pending. Three earlier setup invocations ran no examples and changed no files.
- JavaSpec `describe` created the initial specification only; production remained absent through the first specification edit and structural RED.
- Generation call `call_m0bD7fzG0ZvQHDryt69SnqMR|fc_01a52e9fb701f3c5016a5b2302b0208191aab7bc3559aabc52` first created the exact production path and reported `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/encryption/MagnonceDirectoryBasename.java`. The generated empty record remained compilation RED on missing `from(KeyHandle)` and `value()`.
- Final selected and subject 1/1, full domain 60/60, zero pending, and Maven module verify exit 0 passed. Maven's redirected quiet log is empty, so no Maven test count is claimed. Both RED reports were absent and are not claimed.

## Provenance, scope and claims

The sealed RAW_EVENT_STREAM has 328 canonical chained events and 53 exact singleton tool triples. Commit `8de643220c2cad611c1b889a42e5e56c97b9c51f` is a direct child of `7f6d7252e9aa8925bbd03f849932e914d49be9d7` and changes exactly two authorized new domain/specification paths. Runtime/metadata registry mismatch remains disclosed. The trace duration is PT9M12.538S with a PT59.280S largest event gap before sequence 216.

Episode 0073 belongs to `kms-aes-gcm-vocabulary` with episodes 0063–0072. It is partial domain evidence for case 21 basename derivation, not case completion. Directory lookup, root/path resolution, filesystem state, nonce state, custody, orchestration, provider, application, adapters, persistence, RL, preference and evaluation remain unclaimed. The 26-pair candidate proactively minimizes only repetitive successful suite output and awaits independent curator review.
