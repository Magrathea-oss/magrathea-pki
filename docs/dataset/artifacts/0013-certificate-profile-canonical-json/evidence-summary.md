# Evidence summary — 0013-certificate-profile-canonical-json

- Behavior: CertificateProfile serializes its fixed six-field model as exact deterministic RFC 8785 JCS UTF-8 bytes.
- Sealed RAW_EVENT_STREAM: `698459b1-027f-4e44-81dc-12d534e2daa6` (206 events; hash chain valid).
- JavaSpec: `1.0.0-RC4-dev-4a140c9` / `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6` captured before baseline.
- RED then GREEN: selected 1/1; full 12/12; zero pending/stubs.
- Independent detached replay: Java 21 Maven, full JavaSpec, and dry-run passed at `c5248d4`.
- RL: not emitted; required contemporaneous RL evidence contract is absent.
