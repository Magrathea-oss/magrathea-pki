# Evidence summary — 0015-certificate-profile-integrity-result

- Behavior: Certificate profile IDs compare as a typed immutable integrity result retaining expected and computed IDs.
- Sealed RAW_EVENT_STREAM: `64c82077-252a-4e7e-b618-1e14e202a305` (418 events; hash chain valid).
- JavaSpec: `1.0.0-RC4-dev-4a140c9` / `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6` captured before baseline.
- RED then GREEN: selected 1/1; full 14/14; zero pending/stubs.
- Independent detached replay: Java 21 Maven, full JavaSpec, and dry-run passed at `4e65135`.
- RL: not emitted; required contemporaneous RL evidence contract is absent.
