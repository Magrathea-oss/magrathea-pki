# Semantic X.509 extension value immutability

**Status:** `@implemented-and-validated` for the two list-valued extension records only; certificate issuance requirements and the overall ADR 0015 recovery remain at their existing statuses.  
**Date:** 2026-10-24  
**Trace:** ADR 0015, “Aggregate roots, immutable documents, and projections” (value records protect collection state); ADR 0020, semantic `ExtensionValue` values selected from approved profiles.

## Behavior

`ExtensionValue.KeyUsageValue` and `ExtensionValue.ExtendedKeyUsageValue` now snapshot their input lists with `List.copyOf`. Mutating a constructor's source list cannot alter the value, and the exposed accessor lists cannot be changed. Their semantic contents and infrastructure OID/criticality/DER mapping are unchanged.

## RED/GREEN and validation

- Focused baseline: `IssuanceServiceSpec` passed **12/12** examples. Captured JSON: `/tmp/pki-extension-value-immutability-baseline-20261024.log`, SHA-256 `f9831a8d92e3cc99d8d7eb15f5a2eb331aab5f97890fced813e83e5671167d20`.
- Meaningful RED: both new examples failed on the original record constructors after mutation of their source lists. Captured JavaSpec JSON: `/tmp/pki-extension-value-immutability-red-20261024.log`, SHA-256 `9e22139b36dbd9d2e235d8da8b0877475e6b974ae9e9ca925051075dc3378b51`.
- Focused GREEN: **14/14** `IssuanceServiceSpec` examples passed, zero failed, broken, skipped, or pending. Captured JavaSpec JSON: `/tmp/pki-extension-value-immutability-green-20261024.log`, SHA-256 `a5c29c3c2a34e85f553703bfa45129b8a01320c4ead93e5224febdd81740dc8b`.
- X.509 domain Maven module: **289/289** passed. Log: `/tmp/pki-extension-value-immutability-domain-20261024.log`, SHA-256 `f85f859bdda335b10886a37bd4f204be730e4b3fd06253a04980d88d466ac3e4`.
- Certificate issuance acceptance: **5 scenarios / 49 steps passed**, including root, intermediate, and end-entity issuance. Log: `/tmp/pki-extension-value-immutability-issuance-acceptance-20261024.log`, SHA-256 `88540ee3057de0b3ccdf78a2d29c12ea4688e037438f28f337d32ebcd788cc82`.
- Full `mvn -B test -DskipITs=false`: all **23 reactor projects succeeded**, including architecture tests. Log: `/tmp/pki-extension-value-immutability-full-reactor-20261024.log`, SHA-256 `55e222d1e9cc652ba1bbee8c4c9406f7db032240a9482e509084d876ec8baef8`.

## Limits

This protects only the two extension-list values. It does not remove protocol-shaped, byte-bearing `TbsCertificateStruct` or `IssuedCertificate` from the domain, establish the CA/certificate aggregate separation, or prove production PKI-to-KMS integration. No requirement status was promoted by this immutability slice.
