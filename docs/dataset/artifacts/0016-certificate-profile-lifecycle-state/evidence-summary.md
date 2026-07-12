# Evidence summary — 0016-certificate-profile-lifecycle-state

- Behavior: CertificateProfileLifecycleState defines exact lowercase wire tokens and exact case-sensitive lookup.
- Sealed RAW_EVENT_STREAM: `cb534e8c-43e3-416a-b9c5-1e375a4b4d86` (236 events; hash chain valid).
- JavaSpec: `1.0.0-RC4-dev-4a140c9` / `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6` captured before baseline.
- RED then GREEN: selected 1/1; full 15/15; zero pending/stubs.
- Independent detached replay: Java 21 Maven, full JavaSpec, and dry-run passed at `8dba146`.
- RL: not emitted; required contemporaneous RL evidence contract is absent.
