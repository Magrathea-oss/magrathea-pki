# Evidence summary — 0014-certificate-profile-identity

- Behavior: CertificateProfile derives an immutable SHA-256 identity from its canonical JSON bytes with the exact lowercase digest and profile ID.
- Sealed RAW_EVENT_STREAM: `ed5b951c-a00b-4347-8fbe-783ce36757b4` (317 events; hash chain valid).
- JavaSpec: `1.0.0-RC4-dev-4a140c9` / `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6` captured before baseline.
- RED then GREEN: selected 1/1; full 13/13; zero pending/stubs.
- Independent detached replay: Java 21 Maven, full JavaSpec, and dry-run passed at `6aae8b1`.
- RL: not emitted; required contemporaneous RL evidence contract is absent.
