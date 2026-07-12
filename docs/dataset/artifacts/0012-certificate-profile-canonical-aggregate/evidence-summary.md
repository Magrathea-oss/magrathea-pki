# Evidence summary — 0012-certificate-profile-canonical-aggregate

- Behavior: CertificateProfile forms a valid-by-construction deterministic six-field aggregate with canonical immutable collections.
- Sealed RAW_EVENT_STREAM: `8b38c39d-32ef-4f4a-be28-8b0f9978951b` (281 events; hash chain valid).
- JavaSpec: `1.0.0-RC4-dev-4a140c9` / `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6` captured before baseline.
- RED then GREEN: selected 1/1; full 11/11; zero pending/stubs.
- Independent detached replay: Java 21 Maven, full JavaSpec, and dry-run passed at `2581714`.
- RL: not emitted; required contemporaneous RL evidence contract is absent.
