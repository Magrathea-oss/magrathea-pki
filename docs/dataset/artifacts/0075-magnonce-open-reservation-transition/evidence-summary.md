# Episode 0075 evidence summary

## Behavior

`MagnonceAuthorityStateBasename.reserve(UUID)` performs one successful pure-domain OPEN reservation transition. It delegates exact nonce construction to existing `NonceHighWater` with the authority fixed field, selects the current counter, and returns an immutable result with a defensive nonce and checksum-valid same-authority successor. Ordinary reservations advance to OPEN(n+1); the final reservation advances to CLOSED(2^32).

## JavaSpec RED → GREEN

- Fixed JavaSpec `1.0.0-RC4` JAR SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f` was captured before baseline and authoring.
- The existing subject/specification were unchanged at base hashes. Fresh full support generation established 61/61, then the existing subject baseline passed 1/1 before the semantic edit.
- One specification edit established compilation RED because `reserve(UUID)` and nested `Reservation` were absent. Production was not written or generated; pending stubs remained zero.
- The smallest GREEN production edit delegates to `NonceHighWater.reserve(authority.fixedField())`, validates the changed UUIDv4 token and OPEN state, computes the successor state/counter, and returns a defensive immutable result.
- Selected passed 1/1 with freshly regenerated support; subject passed 2/2; fresh full domain passed 62/62; installed Maven passed 62/62; generation reports contain zero pending stubs.

## Provenance, scope and claims

The sealed RAW_EVENT_STREAM has 301 canonical chained events, 53 exact executed tool triples, and one unexecuted provider-transport tool-call fragment that is preserved but not presented as an action. Commit `a64c51f8bdaec7f0913d854d894da9f130ff5af1` is the direct child of `cc3621f022ad77806c0e1bdc8c3dcb2ce527f196` and changes exactly the two authorized pure-domain production/specification paths. Runtime/metadata registry mismatch, setup failures, transport gap, project agent-contract warnings, minimized broad outputs, and lack of dataset-writer runtime replay remain disclosed.

Episode 0075 belongs to `kms-aes-gcm-vocabulary` with episodes 0063–0074. It is partial domain evidence for cases 04, 05 and 18—not complete acceptance. Filesystem rename/fsync, concurrency, lifecycle closure, CLOSED exhaustion behavior beyond preventing success, application, adapters, providers, persistence, RL, preference and evaluation remain unclaimed. Independent curator review is required.
