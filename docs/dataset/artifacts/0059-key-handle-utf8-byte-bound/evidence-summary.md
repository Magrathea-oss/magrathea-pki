# Evidence summary — 0059-key-handle-utf8-byte-bound

- Sealed trace: `9bb182bb-8a2f-4ea8-8db8-02cf6a0a2c49`; events `9d6136998b7d341e04c68a045e2ab6681860088ef82869ef14442861f739b95d`; metadata `4a1c9b531489a77ae455aa06631d7e0e2037295dc3f51e2938c7f44ad3110c4d`; seal `35bf058c112bc7237a93904251c2112a2bf89075fa53d730d7c5b8d2e1e31aa8`.
- Existing subject: `KeyHandle`; `productionCreationMode=NOT_APPLICABLE_EXISTING_SUBJECT`; no describe/generate action was required.
- Launcher provenance preceded baseline: JavaSpec `1.0.0-RC4-dev-4a140c9`, JAR `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`.
- RED: selected compilation exited 1 because `InvalidKeyHandleException` was absent; the example did not execute and generation was not required.
- GREEN: selected 1/1, complete `KeyHandleSpec` 2/2, full domain 45/45, Maven module verify exit 0, full reactor verify exit 0, zero pending.
- Boundary: 85 euro signs are exactly 255 UTF-8 bytes and remain exact; adding one ASCII byte yields 256 bytes and raises a fixed non-echoing typed exception.
- Preserved: existing ASCII token, null `NullPointerException` contract, exact token, record equality/hash, and no normalization.
- Scope: direct child `68ee16848a66e990950b9e6993b37b9f6e98b6f3` of `61d9c3609abf93f2fb719bdef93902ab1f750804`, exactly three authorized files, patch `cf31b2ee7516dac694254dc851d8bb869c6d3f85d0b8ff93fd34fd71fec74af4`.
- Incident relationship: closes only the separate finite-bound gap recorded by incident-0006; does not retry `PolicyDenialEvent` or add policy behavior.
- Registry warning: runtime `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; `valuesAgree=false` is preserved.
- Privacy: raw evidence remains immutable; derived candidate neutralizes private roots and removes only the reactor harness trailer.
- Partition: `kms-key-policy-identity`, co-partitioned with episodes 0050–0058.
- Curation: behavior verified; candidate quarantined pending independent curator review; no runtime replay, RL, preference, or evaluation output.
