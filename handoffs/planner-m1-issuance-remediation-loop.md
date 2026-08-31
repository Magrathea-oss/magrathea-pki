# Checkpoint Handoff — M1 Browser TLS Client-Certificate Issuance (REQ-X509-CERT-ISSUANCE-011)

**Status:** REVIEW_REQUIRED (independent gate returned REVIEW_REQUIRED; DELEGATION_BUDGET_REACHED)
**Baseline:** `docs/baselines/BL-PKI-X509-ISSUANCE-MILESTONE1-20260815-001.md` (SHA-256 `36c85997bb3ec489186bb161030df4793625a618599b359fcc9aeb78ddb18653`)
**Reviewed revision:** HEAD `d9e23e30` (tree `531a7ddf...`); baseline binds remediation R1 `950768a4` (tree `524c9a76...`)

## What is already resolved (committed)
- `950768a4` remediation: CSR-001/CSR-007 demoted to `@partial`; CSR-004 fixture fixed to real RSA-SHA256 OID `1.2.840.113549.1.1.11`.
- `9165e89b` baseline receipts bound to committed hashes (MILESTONE1 + CSR-HONESTY).
- `9e527394` + `d9e23e30` ARC42 reconciliation: single inventory (19 features, 192 REQ IDs, 202 scenarios, 453 pickles; req statuses 108/58/8/14/4; expanded 298/129/8/14/4); issuance 11 implemented, CSR 6+2 partial; REQ-011 DER KU/EKU covered; A.2 evidence recorded.
- Fresh focused evidence at HEAD 9e527394 (code unchanged at d9e23e30): CSR suite 6/6 (38 steps, incl. REQ-CSR-004 `UNSUPPORTED_ALGORITHM`), issuance suite 11/11 (82 steps, incl. REQ-011). Log `/tmp/focused-x509-r3.log`, SHA-256 `1f43c262f2e183be9af81ffb0efe719c07a6d61036115cd05c6b13b94ba0ecf1`.
- Prior findings resolved by reviewer: RQR-M1-BASELINE-001 RESOLVED; RQR-M1-EVIDENCE-001 RESOLVED.

## Reviewer findings (REVIEW_REQUIRED, from requirements-quality-reviewer)
**Blockers/high:**
- `RQR-M1-BUDGET-001` (BLOCKER, owner planner): DELEGATION_BUDGET_REACHED — audit incomplete; no PASS may be reported from this run.
- `RQR-M1-PRODUCTION-010` (HIGH, owner story-driven/spec-driven): REQ-X509-CERT-ISSUANCE-010 path-length rejection is implemented in GLUE — `CertificateIssuanceSteps.java:308` performs the path-length rule and returns a typed error without invoking production; `IssuanceService.java` emits only generic `IllegalArgumentException`. Violates thin-glue and anti-fake-validation.
- `RQR-M1-ARC42-002` (HIGH, owner arc42): A.2 still states all eight CA-hierarchy requirements remain `@partial` while feature/A.7 say implemented; A.6 still lists CA-hierarchy `@partial`; A.3.1 area totals sum to 168 not 192; A.2 labels focused evidence as run at HEAD 9165e89b though the fresh run is attributed to 9e527394.

**Low:**
- `RQR-M1-BASELINE-HASH-LABEL` (LOW, owner arc42): baseline calls 40-hex Git object IDs "SHA-256"; they are valid Git object IDs but the algorithm label is inaccurate.

**Unverified claims (reviewer could not finish):** complete production typed-error behavior for issuance 007–009; complete production path for issuance 004–005 and CSR-008; post-verification working-tree cleanliness; "single authoritative inventory/all sections reconciled"; coverage/deployed e2e/production KMS custody not established.

## Required next actions (route to owning agents, then fresh independent review)
1. Route `RQR-M1-PRODUCTION-010` to `story-driven` (then `spec-driven` if pure-domain): move path-length validation from glue into production (`IssuanceService`), keep glue thin `extract -> delegate -> response`, re-run issuance suite, re-review.
2. Route `RQR-M1-ARC42-002` to `arc42`: fix A.2/A.6 CA-hierarchy `@partial` -> `@implemented-and-validated`; fix A.3.1 area totals to sum to 192; fix A.2 evidence HEAD label to 9e527394.
3. Fix `RQR-M1-BASELINE-HASH-LABEL` wording in the baseline (planner-owned artifact).
4. Re-run affected semantic gates; delegate a fresh independent review from this immutable baseline. No `PASS` until a fresh reviewer run returns `PASS`.
