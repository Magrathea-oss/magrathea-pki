# Validator catalog collection immutability

**Status:** `@implemented-and-validated` for the `ValidatorCatalog` collection snapshot contract; no requirement status changed.  
**Date:** 2026-10-24  
**Trace:** ADR 0015 immutable domain values; `features/x509/deployment-policy-snapshots.feature`, `REQ-X509-DEPLOYMENT-POLICY-003` (“Reject a validator invocation that is not provably compatible”).

## Behavior

`ValidatorCatalog` previously retained the caller-owned `Collection<ValidatorId>`, allowing later caller mutation to change which compiled validators the catalog exposed. It now validates duplicate IDs, then snapshots the collection with `List.copyOf`. Mutating the source collection no longer changes the catalog, and its accessor returns an unmodifiable collection. Tests compare collection values rather than relying on alias identity.

## RED/GREEN and validation

- Baseline: **8/8** focused JavaSpec examples passed. Log: `/tmp/pki-validator-catalog-immutability-baseline-20261024.log`, SHA-256 `9b141522d616428685dbda106a024b6bf2c5b2fbffed28115f81243632bb34c6`.
- Meaningful RED: the two new examples failed against the retained input collection: clearing the source erased the catalog contents, and adding through the accessor succeeded. JavaSpec reported **8 passed / 2 failed**. Log: `/tmp/pki-validator-catalog-immutability-red-20261024.log`, SHA-256 `5663697fc820d807cd42b6ced4d61caff2fa11e26c14809c7a76d1b4b4471e25`.
- Focused GREEN: **10/10** ValidatorCatalog JavaSpec examples passed. Log: `/tmp/pki-validator-catalog-immutability-green-20261024.log`, SHA-256 `2e00e0768402034af85ec35282a7c8f38f5838feee61bbb6cf51e0db20695a88`.
- X.509 domain module: **299/299** tests passed. Log: `/tmp/pki-validator-catalog-immutability-domain-20261024.log`, SHA-256 `aaa3f69e9428216180f07f2b14aa451dd62b7e7e8d4d976367487b7801d3233e`.
- Focused deployment-policy Gherkin: **49 scenarios / 322 steps passed**. Log: `/tmp/pki-validator-catalog-immutability-acceptance-20261024.log`, SHA-256 `aed9bde08be659948de24c15bd76165b243586cb92c1fca6b365982aded2cfde`.
- Fresh `mvn -B test -DskipITs=false`: all **23 reactor projects succeeded**; X.509 domain passed **299/299**, architecture rules **117/117**. The default acceptance profile skipped partial cases; it is not evidence for those requirements. Log: `/tmp/pki-validator-catalog-immutability-full-reactor-20261024.log`, SHA-256 `91607da29a5d916d1f433cfff34c596fa7f274e6b76c8e6e201ef629abc01e9d`.

No wire format, policy decision rule, or requirement status changed.
