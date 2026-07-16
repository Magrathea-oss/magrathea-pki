# Resume capsule — 0051-policy-version-canonical-unsigned-decimal

- Commit: `aa1252c783d794911cce14141d1e7d1ed10c80e0`; tree: `83bbf8123e7a1aa9a832bc07e3b6e9990e11d6e0`.
- Requirements: ADR-0012, REQ-KMS-KEY-POLICY-001, REQ-KMS-KEY-POLICY-002, REQ-KMS-KEY-POLICY-005.
- Behavior: positive immutable `PolicyVersion`, canonical minimal ASCII unsigned-decimal round-trip, and stable non-echoing `INVALID_POLICY_VERSION`.
- Generation: `call_uKvgirZpRQIvt5Fe0WnnYAfI|fc_0554471301f12f0f016a58737da48c819184d8285b4322bef6` → `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/policy/PolicyVersion.java`.
- Files/hashes: `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/policy/PolicyVersion.java` `db6111e98deffb4687f8a998c16ebed39dd9ea051e575ef9730e6bb0f41712f8`; `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/policy/InvalidPolicyVersionException.java` `ebdf787215aec39ca659d716676e5df924bb555cb62b9e933341f4fb174fb712`; `trust-engine-kms-domain/src/test/java/spec/com/magrathea/trustengine/kms/policy/PolicyVersionSpec.java` `692d504f14b7de851ae4bd6ec9b37727da49f0dac6321b124647134770fd4192`.
- Last verified: baseline 36/36; structural/generated RED; selected/full 1/1; domain 37/37; Maven test exit 0; zero pending.
- Last failure: missing-record structural RED, then generated compilation RED; initial no-profile baseline exit 64 disclosed.
- Provenance warning: runtime registry `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; `valuesAgree=false`.
- Unresolved: independent curator review; no dataset-writer runtime replay; no other policy rule/evaluation/application/infrastructure behavior.
- JavaSpec: `1.0.0-RC4-dev-4a140c9` JAR `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`.
- Next: read-only curator review of exact source/candidate/seal hashes, warning, privacy, and partition; never silently rewrite immutable bytes.
