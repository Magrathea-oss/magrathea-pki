# Resume capsule — incident-0003-javaspec-rc4-certificate-profile-generation

- Current commit: `c9f44df8d9b6f75d4cea2621e92e82e4528460c2`
- Current tree: `d488bdc758c92934edf72bdaa6359e0dfe2a3de6`
- Requirements: `ADR-0001`, partial `REQ-X509-PROFILE-INTEGRITY-001/006/007/010`
- Stop: JavaSpec RC4 fixed `BasicConstraints(boolean ca)` but generated incoherent, uncompilable six-field `CertificateProfile` production/support.
- Owner: `JAVASPEC`
- GREEN: not reached.
- Cleanup: all transient source/spec files removed; HEAD/tree unchanged.
- Next permitted action: repair JavaSpec component/accessor reconciliation and generic SpecSupport imports, then restart from the unchanged commit in a new sealed trace; do not add a production workaround.
