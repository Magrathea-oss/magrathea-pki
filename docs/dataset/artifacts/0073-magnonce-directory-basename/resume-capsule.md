# Resume capsule — 0073-magnonce-directory-basename

- Commit `8de643220c2cad611c1b889a42e5e56c97b9c51f`; tree `5426d4f41ff07ed76ce2373471ba91f4a5e9ea65`; ADR 0013 / REQ-KMS-ENCRYPTION-005 case 21.
- Behavior: immutable canonical per-key basename using SHA-256(ASCII `MAGNONCE-DIR-V1` || unsigned-u16 big-endian exact KeyHandle UTF-8 length || exact bytes), lowercase rendering, no normalization or filesystem operation.
- New-subject boundary: `describe` created only the initial spec; production stayed absent through first spec edit and structural RED; generation tool call `call_m0bD7fzG0ZvQHDryt69SnqMR|fc_01a52e9fb701f3c5016a5b2302b0208191aab7bc3559aabc52` first created the exact production path with the matching `Generated record skeleton:` line.
- Verified: authoritative JavaSpec baseline 59/59; structural/generated compilation RED; selected/subject 1/1; full domain 60/60; Maven exit 0; zero pending; exact two paths. RED reports were not emitted.
- Warnings: runtime registry `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; three setup attempts ran no examples; Maven quiet log is empty; preserve partial-case scope.
- Partition: `kms-aes-gcm-vocabulary`; co-partition with 0063–0072.
- Next: independent curator review of exact raw/candidate hashes, new-subject generation chronology, proactive successful-output minimization, RED/GREEN evidence, exact scope, warnings and partition.
