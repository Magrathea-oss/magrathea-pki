# Evidence summary — 0017-certificate-profile-registration-event-envelope

- Behavior: A registered certificate profile is represented by one immutable typed lifecycle event envelope with validated payload and metadata.
- Sealed RAW_EVENT_STREAM: `c9df37b7-1254-49f0-bcb7-eb2eaf111465` (392 events; hash chain valid).
- JavaSpec: `1.0.0-RC4-dev-4a140c9` / `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6` captured before baseline.
- RED then GREEN: selected 1/1; full 16/16; zero pending/stubs.
- Independent detached replay: Java 21 Maven, full JavaSpec, and dry-run passed at `6b9bf2f`.
- RL: not emitted; required contemporaneous RL evidence contract is absent.
