# Evidence summary — 0066-nonce-high-water-reservation

The sealed `spec-driven` RAW_EVENT_STREAM records one pure-domain new-subject behavior: `NonceHighWater` admits the inclusive unsigned-counter domain 0..2^32, reserves the current counter below exhaustion, advances exactly once, constructs the exact 12-byte nonce as the eight-byte fixed field plus a four-byte network-order counter, and permanently refuses at 2^32. Its nested reservation privately owns nonce bytes and applies content equality/hash.

JavaSpec launcher `1.0.0-RC4-dev-4a140c9` and JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6` were captured before the Java 21 baseline. The 270-envelope chain and 49 executed tool triples validate. One additional assistant tool proposal never started because the provider response terminated; it has no observation and the harness later executed a replacement. Runtime registry `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; `valuesAgree=false` is preserved.

The unusually long trace spans 2:56:27.466 and includes a 2:49:56.567 event gap around that provider termination and harness retry. No implementation action or observation is invented for the gap.

The subject and specification were absent at base. `describe` created the initial specification while production stayed absent. An initial generator ambiguity stopped without production; a bounded naming-evidence correction preserved behavior. The subsequent structural RED was meaningful. Generation call `call_rdjQSpqZQvGEY6Yo7BFbQ4Y2|fc_0092f442d8a98f1f016a5995bca5f0819185fe1f562c7c35b6` first created the production path and emitted the exact `Generated record skeleton:` line; compilation remained RED on absent reservation behavior.

Baseline 51/51 passed. The bounded GREEN passed selected and complete subject 1/1, full domain 52/52, and Maven 52/52 with zero pending and `BUILD SUCCESS`. The exact direct-child commit changes four authorized paths.

The privacy-safe candidate keeps 24 causal tool pairs, neutralizes private roots, excludes harness trailers, and proactively omits discovery/repetitive output while retaining all semantic edits, both RED stages, all GREEN gates, hashes, complete staged patch, commit, and final scope. It remains quarantined for independent curator review and is co-partitioned with episodes 0063–0065 in `kms-aes-gcm-vocabulary`.
