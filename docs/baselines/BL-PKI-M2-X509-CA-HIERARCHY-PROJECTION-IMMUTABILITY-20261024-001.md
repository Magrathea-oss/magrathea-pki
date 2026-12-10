# CA hierarchy projection collection immutability

**Status:** `@implemented-and-validated` for defensive snapshots of the two top-level collections only. `CaHierarchy` remains a projection, not an aggregate root, per ADR 0015.  
**Date:** 2026-10-24  
**Trace:** ADR 0015, § “Aggregate roots, immutable documents, and projections” and its normative `CaHierarchy` classification. The ADR requires records to protect collection state.

## Behavior

`CaHierarchy` now snapshots both `rootCAs` and `intermediateCAs` with `List.copyOf` at construction. Later mutation of either input list cannot alter the projection, and callers cannot mutate either accessor result. This does not change the hierarchy's contents for valid immutable inputs.

## RED/GREEN and validation

- Focused baseline: the existing `CaHierarchySpec` passed **3/3** examples. Captured JSON output: `/tmp/pki-ca-hierarchy-projection-immutability-baseline-20261024.log`, SHA-256 `08e230c4d76d0786ea3f4c6703e0d8a1050a816d9a0b2b1eaa1cfb4ce7eefc1d`.
- Meaningful RED: both added examples failed against the original aliased lists (post-construction source mutation changed the projection; accessor mutation was allowed). Captured JavaSpec JSON: `/tmp/pki-ca-hierarchy-projection-immutability-red-20261024.log`, SHA-256 `f9a3632e4ba23fe1e26cae8fd49e5c646f35fd1b6cc5248cd88f3c2599e1af1c`.
- Focused GREEN: **5/5** examples passed, with zero failed, broken, skipped, or pending. Captured JavaSpec JSON: `/tmp/pki-ca-hierarchy-projection-immutability-green-20261024.log`, SHA-256 `836da73b46bbd1ba9ac9e6558211244e404d8cd68233ba433b0e9bbb7272a4cd`.
- X.509 domain Maven module: **287/287** passed. Log: `/tmp/pki-ca-hierarchy-projection-immutability-domain-20261024.log`, SHA-256 `bc2c967f1f32f31a451e1a7cd08c9437ba6099006e67c654169704abd5744f2d`.
- CA hierarchy partial acceptance: **4 scenarios / 46 steps passed**; partial requirement statuses were not promoted. Log: `/tmp/pki-ca-hierarchy-projection-immutability-partial-20261024.log`, SHA-256 `aba9b5040d176ce58485205d480cbc9309efda457d4b7d2939ce7402a2d44aa3`.
- Full `mvn -B test -DskipITs=false`: all **23 reactor projects succeeded**. Log: `/tmp/pki-ca-hierarchy-projection-immutability-full-reactor-20261024.log`, SHA-256 `2c5c854a2f3c5ad78d9ba008d4c8948a2b6a1216e7f450402b2cf56a6e3254e9`.

## Limits

These are shallow snapshots of the lists, not deep immutable copies of their `CaEntry` elements. `CaEntry` itself still refers to the domain `IssuedCertificate`, which carries protocol-shaped fields and raw bytes; ADR 0015's CA aggregate and signed-artifact separation remains unresolved. No certificate, CA lifecycle, persistence, or production-integration requirement is promoted by this projection invariant.
