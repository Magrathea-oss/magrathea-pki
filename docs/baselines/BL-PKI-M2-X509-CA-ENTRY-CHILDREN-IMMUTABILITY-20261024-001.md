# CA hierarchy entry child collection immutability

**Status:** `@implemented-and-validated` for the child-list snapshot and accessor contract only. This does not establish the ADR 0015 CA aggregate or protocol-document boundaries.  
**Date:** 2026-10-24  
**Trace:** ADR 0015, “Aggregate roots, immutable documents, and projections” (records must protect collection state); `CaEntry` is treated here as the collection-bearing CA hierarchy entry value, not an aggregate root.

## Behavior

`CaEntry` now snapshots its `children` list with `List.copyOf` during construction. Mutating the caller's original list no longer changes the entry, and callers cannot mutate the returned list. No production orchestration, persistence, or protocol behavior changed.

## RED/GREEN and validation

- Launcher: project `./bin/javaspec`, version `1.0.0-RC4`, JAR SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`.
- Baseline: the focused CaEntry JavaSpec discovered one specification with **4/4** examples passing; the X.509 domain Maven baseline passed **283/283**. Domain baseline log: `/tmp/pki-ca-entry-immutable-children-domain-baseline-20261024.log`, SHA-256 `beee76ef38d2952dde179d2e34fc71a4d9f1365b71fae2b32e5c5d13be413ebc`.
- Meaningful RED: the two new examples failed against the original mutable list: snapshot example observed size 1 instead of 0; accessor example did not throw `UnsupportedOperationException`. Log: `/tmp/pki-ca-entry-immutable-children-red-final-20261024.log`, SHA-256 `ac343cf5374c74480b156528853f2643202c9ae63d01718ba050bc1ca775c3b6`.
- Fixture correction: an initial probe inserted the entry into its own children list and JavaSpec reported `BROKEN` due to recursive formatting (`StackOverflowError`). The fixture was changed to use a distinct child, and only the subsequent two `FAILED` examples are used as RED evidence. Initial exploratory log: `/tmp/pki-ca-entry-immutable-children-red-20261024.log`, SHA-256 `7e0c6cbd70c51e474f8024dd90314963d2f0d73198378eb8b6cbc38e33139b88`.
- Focused GREEN: JSON formatter output reported **6/6** CaEntry examples passed, including both new examples. Captured output: `/tmp/pki-ca-entry-immutable-children-green-20261024.log`, SHA-256 `122307d533881d55570e433bff3d95f5dd6f37e8a9be3f59c23822636f6cf61d`.
- X.509 domain Maven module: **285/285** passed. Log: `/tmp/pki-ca-entry-immutable-children-domain-green-20261024.log`, SHA-256 `86ae628a798669a9fb604e13acac950aeb526e5004704e65bff9fac60bdf3299`.
- CA hierarchy partial acceptance: **4 scenarios / 46 steps passed**; requirements retain their existing `@partial` status. Log: `/tmp/pki-ca-entry-immutable-children-partial-20261024.log`, SHA-256 `43035ae1f5381470f66df7d01467f8c785e57091d9de22d4da9fcef79d046b8f`.
- Full `mvn -B test -DskipITs=false`: all **23 reactor projects succeeded**. Log: `/tmp/pki-ca-entry-immutable-children-full-reactor-20261024.log`, SHA-256 `3f910676a8c601d0427448d9316ef80bfa03267012c91b1c263ef0b3e4c5abea`.

## Limits

The list snapshot is shallow: child entries and their `IssuedCertificate` values are not deep-copied. In particular, `CaEntry` still refers to the byte-bearing domain `IssuedCertificate`, and the signed-certificate artifact/CA aggregate separation required by ADR 0015 remains unresolved. This slice does not promote any CA requirement or claim the full hierarchy projection immutable.
