# Event-sourced signing frame domain-separator immutability — 2026-10-21

## Requirement and boundary

- **Traceability:** `REQ-KMS-KEY-AUDIT-002`, ADR 0011, the canonical request-binding and journal-commitment contract; related strict-text boundary evidence is `BL-PKI-M2-KMS-FRAME-BINDING-BOUNDED-UTF8-20261021-001`.
- **Subject:** infrastructure `FrameConstants`, used by `FrameBinding`, `FrameCommitment`, and event-sourced journal operations.
- **Behavior:** callers can obtain the five canonical domain-separator byte sequences without receiving mutable references to shared protocol state. The existing ASCII literals, canonical bytes, HMAC inputs, and commitment preimages remain unchanged.

## RED / GREEN evidence

- **Architecture RED:** `kms_frame_domain_separators_are_not_public_mutable_arrays` failed against the five public `byte[]` fields; **1 failure / 62 architecture rules**, no errors. Log `/tmp/pki-kms-frame-constants-immutability-architecture-red.log`, SHA-256 `700c5f8a7fef8899640045e70e6bd1fe17014fa7e8321ffd4b92f92918af6496`.
- **Architecture GREEN:** the same rule passed; **62/62**. Log `/tmp/pki-kms-frame-constants-immutability-architecture-green.log`, SHA-256 `0293330735147f85ddda5478a469756a181e48b57a554c33467030b9da8a1c7a`.
- **Focused Gherkin:** `KmsKeyAuditCucumberTest` passed **52 scenarios / 772 steps** with canonical signing, response-loss, restart/recovery, and malformed-identity coverage; log `/tmp/pki-kms-frame-constants-immutability-cucumber-green.log`, SHA-256 `845a55956c59078d5c5a862778a79bd1664308ed8f9e6780841913102a6ffae0`.
- **Full reactor:** `mvn -B test -DskipITs=false` succeeded across **23/23 projects**; architecture rules **62/62**. Log `/tmp/pki-full-maven-20261021-domain-boundary-current.log`, SHA-256 `39a2ea7ac9d3eb7ec0fbeba17e4a494354c17c9c880d46570f85880bcab57411`.
- **Requirement matrix:** **239 scenario definitions / 503 expanded cases**, no status change; `/tmp/pki-requirement-matrix-20261021-current.txt`, SHA-256 `1fc93593f5a5162d4b75b4864c18c744fec91aef0c848d5ba6ec49e7d4525470`.

## Change

The five byte-array fields are now private. Public accessors return defensive clones, and all frame-binding, commitment, append, and query code uses those accessors. The ASCII domain-separator literals and `US_ASCII` conversions did not change. Audit confirmed `FrameBinding` uses strict bounded UTF-8 for caller identity and KeyHandle, and ASCII only for the validated operation-ID grammar and fixed enum tokens; `FrameCommitment` similarly bounds key-identifier UTF-8 and uses canonical ASCII operation IDs, fixed-width numeric/time bytes, and lowercase 64-character commitments. `FrameConstants` remains a manual journal-format component and does not close D-008 serialization-delegation debt.

No Gherkin scenario or requirement status changed. Full-CRL work and KMS signing requirements remain partial. `git diff --check` and `git diff --cached --check` passed; pre-existing staged changes were left untouched.
