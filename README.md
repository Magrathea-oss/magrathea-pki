# Magrathea PKI

Use the checked-in Maven Wrapper to select Maven 3.9.11 and verify its distribution checksum. Java 21 is required.

The JavaSpec CLI defaults to Java 8. Use `--profile java21 --release 21` for
Java 21. For targeted launcher work, place the selected unchanged specification
in a separate spec root and use `--spec-dir` with `--generate --compile`. The
RC5 CLI's whole-KMS-tree generation currently encounters a nested specification
and produces a duplicate class; the full Maven JavaSpec reactor remains the
authoritative check of all domain specifications. Run
`./scripts/verify-javaspec-artifacts` before the semantic reactor to verify
the pinned core, plugin and engine fingerprints.

Magrathea PKI is a BDD-first Java trust-engine project. The October 2026 `features/**` baseline inventory recorded 193 repository-unique requirement IDs across 203 scenario definitions (41 `Scenario Outline`s), expanding to 454 cases. The scenario-definition status counts are 108 `@implemented-and-validated`, 69 `@partial`, 14 `@placeholder`, 8 `@not-implemented`, and 4 `@absent`. By directory: `features/kms` has 7 files / 78 scenario definitions / 265 cases (52 implemented, 20 partial, 6 placeholder), `features/x509` 9 / 89 / 141 (47 implemented, 30 partial, 8 not implemented, 4 placeholder), `features/platform` 2 / 33 / 45 (8 implemented, 19 partial, 2 placeholder, 4 absent), and `features/documentation` 1 / 3 / 3 (1 implemented, 2 placeholder). The serialization-affected signing, policy, lifecycle, and encryption declarations remain `@partial` despite green bounded behavior evidence; placeholders and partial declarations are not complete support. Audited `SIGN_PREHASHED` remains absent.

`python3 scripts/requirement-execution-matrix.py` reconciles the 203 scenario definitions against fresh Surefire execution: 123 scenario definitions have executed evidence in the default reactor, 54 are tag-excluded, and 26 have no runner. Six `@implemented-and-validated` requirement IDs still lack executed evidence (web-interface `001`–`004`, user-manual appendices `001`, product-delivery variants `002` — open defect D-002). Reproducible-baseline and corrective-slice evidence lives in `docs/baselines/`: `BL-PKI-M0-REPRODUCIBLE-BASELINE-20260930-001` (Java 21 and Maven 3.9.16 baseline at `76009204`, defects D-001 through D-012), `BL-PKI-X509-PATHLEN-ZERO-20260930-001` (CA `pathLenConstraint` encoding, D-005 closed), and `BL-PKI-KMS-ACCEPTANCE-RUNNER-EXECUTION-20260930-001` (D-003 and D-004 closed). Key-import responsibility relocation is recorded in `BL-PKI-M2-KMS-KEY-IMPORT-APPLICATION-BOUNDARY-20261020-001`. At the October 2026 baseline the full reactor was green: 63 KMS-domain and 305 X.509-domain JavaSpec tests, 19 architecture rules, 261 executed KMS acceptance pickles, 100 executed X.509 acceptance pickles, 3 web acceptance tests, and 44 declared `@Suite` runners with 0 dormant (21 generated `@partial` validation-mode runners execute only under `-P partial-acceptance`). Latest full-root Maven evidence is recorded in `BL-PKI-M2-X509-CSR-PROTOCOL-DOCUMENT-AND-SAN-BOUNDARY-20261020-001`; earlier evidence is recorded in `BL-PKI-M2-KMS-MAGRAEAD-ENVELOPE-BOUNDARY-20261020-001`; related slice receipts include `BL-PKI-M2-X509-CERTIFICATE-PROFILE-IDENTITY-DIGEST-BOUNDARY-20261020-001`, `BL-PKI-M2-X509-CSR-INPUT-COMMAND-CLEANUP-20261020-001`, `BL-PKI-M2-X509-CSR-SIGNATURE-VALIDATION-BOUNDARY-20261020-001`, the CSR protocol-document/SAN boundary `BL-PKI-M2-X509-CSR-PROTOCOL-DOCUMENT-AND-SAN-BOUNDARY-20261020-001`, and the CA hierarchy fake-behavior stop `BL-PKI-M2-X509-CA-HIERARCHY-FAKE-BEHAVIOR-STOP-20261020-001`.

## KMS key base profiles

The Key Management application admits versioned `kms-key-base-v1` YAML templates for EC P-256 and AES-256 generation. A template declares the algorithm with its parameter set and the permitted usages. The repository ships an [EC P-256 signing template](config/profiles/kms/key-base/ec-p256-signing.yaml) and an [AES-256 encryption and decryption template](config/profiles/kms/key-base/aes-256-encryption.yaml). Each deployment explicitly approves the templates it makes available. The HAL API and Generate Key page select an authorized revision and display its provenance after reopening. Managed KMS and private X.509 profile paths pass the local Milestone 1 acceptance checks. The private X.509 staging assembly also passes its authenticated container acceptance. [Executable requirement](features/kms/key-base-profiles.feature) · [Verification](docs/arc42/appendix-requirements.adoc#_milestone_1_checkpoint_managed_key_base_profiles).

## General server image

The root `Dockerfile` packages the bootstrap application with Java 21 and pinned build and runtime images. Build from the repository root with `docker build --build-arg SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) -t magrathea-pki:local .`. It packages with tests skipped; run the reactor verification separately. The default profile exposes the health endpoint at `/actuator/health`. For an offline build, pre-populate a Maven repository and use a build engine that can mount it at `/root/.m2/repository` with `MAVEN_OFFLINE=true`. The separately documented private PKI staging image has its own qualified build and deployment procedure.

## Private PKI staging

The server image exposes an opt-in `private-pki-staging` profile for a single active instance. Build the image with pinned base images and the populated Maven cache:

```bash
./scripts/build-private-pki-staging "$PWD" /path/to/new-build-directory \
  "$HOME/.m2/repository" localhost/magrathea-pki:staging
```

Mount an existing owner-only (`0700`) state directory and a restricted configuration directory. The state directory holds PKI SQLite data, the KMS custody directory, local key creation evidence and the audit outbox. Keep the same state and authority IDs when replacing the service. Restricted-local private-key custody requires explicit acknowledgement and is scoped to staging.

Set these properties in the mounted `application.properties`:

| Property | Value |
| --- | --- |
| `server.ssl.enabled` | `true` |
| `server.ssl.key-store` | Path to the deployment PKCS#12 TLS identity, such as `file:/staging-config/server.p12` |
| `server.ssl.key-store-type` | `PKCS12` |
| `server.ssl.key-store-password` | TLS keystore password |
| `magrathea.staging.state-directory` | `/staging-state` |
| `magrathea.staging.profile-directory` | `/app/profiles` for the packaged YAML |
| `magrathea.staging.acknowledge-plaintext-custody` | `true` for the restricted staging adapter |
| `magrathea.staging.root-id`, `magrathea.staging.intermediate-id` | Two distinct, stable UUIDs |
| `magrathea.staging.operator-username`, `magrathea.staging.reader-username` | Distinct identities |
| `magrathea.staging.operator-password-hash`, `magrathea.staging.reader-password-hash` | Separate BCrypt hashes with cost 10 through 14 |

Run as an unprivileged user with the host user mapped to the container account:

```bash
podman run --name magrathea-pki-staging --userns=keep-id:uid=10001,gid=10001 \
  --user 10001:10001 --publish 127.0.0.1:8080:8080 \
  --volume /path/to/state:/staging-state --volume /path/to/config:/staging-config:ro \
  localhost/magrathea-pki:staging --spring.profiles.active=private-pki-staging \
  --spring.config.additional-location=file:/staging-config/
```

The operator posts the PKCS#10 document to `/api/staging/v1/certificates` with `Content-Type: application/pkcs10` and HTTP Basic authentication over HTTPS. The first operator enrollment initializes the hierarchy from the deployed YAML profiles. The resulting HAL receipt links to the PEM certificate chain, the revocation operation and the issuer's DER CRL. The operator revokes a certificate by posting JSON such as `{"reason":"KEY_COMPROMISE"}` to the `revoke` link. The reader can retrieve the certificate chain and CRL. This profile issues client authentication certificates from CSRs without requested extensions. The issuer CRL is bounded to 4,096 entries.

Run the authenticated client acceptance against a locally built image:

```bash
./mvnw -o -B --no-transfer-progress -pl trust-engine-x509-acceptance-tests -am \
  -Dtest=StagingJourneyAcceptance -Dsurefire.failIfNoSpecifiedTests=false \
  -Dpki.staging.image=localhost/magrathea-pki:staging test
```

The [staging requirements](features/platform/private-pki-staging.feature) and [roadmap evidence](docs/arc42/appendix-requirements.adoc#_a_9_delivery_roadmap_for_yaml_cryptographic_profiles_and_post_quantum_pki) describe the acceptance scope.

## ML-DSA laboratory pilot

The staging image supports a separate private X.509 hierarchy with pure ML-DSA-65 signatures. Select `magrathea.staging.profile-set=mldsa-65-lab` in the mounted configuration, assign new root and intermediate UUIDs, and use a separate owner-only volume for the pilot. Use the same HTTPS instructions and operator and reader roles as the other staging profile. The client submits an ML-DSA-65-signed PKCS#10 request with an ML-DSA-65 public key. The resulting chain and CRL use the algorithm identifiers from [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html).

The profile set selects the [managed key base](config/profiles/kms/key-base/mldsa-65-signing.yaml), [CSR proof](config/profiles/x509/csr-proof/mldsa-65.yaml), [issuer signature suite](config/profiles/x509/issuer-signing/mldsa-65.yaml) and [certificate profiles](config/profiles/x509/staging/mldsa-65). Key Management uses Bouncy Castle 1.85 on Java 21 and retains the private material in the restricted staging custody adapter. The staged custody journal records the new algorithm token in schema 3. Keep the pilot volume with an ML-DSA-capable runtime.

The application test uses an independent OpenSSL installation with ML-DSA support. The HTTPS acceptance uses a JDK 25 PKIX client. Build the local image with the staging build command and the tag `localhost/magrathea-pki:mldsa-pilot`. With Java 21 and a populated Maven cache, run:

```bash
./mvnw -o -B --no-transfer-progress -pl trust-engine-x509-acceptance-tests -am \
  -Dtest=MlDsaPilotAcceptance -Dsurefire.failIfNoSpecifiedTests=false test
./mvnw -o -B --no-transfer-progress -pl trust-engine-x509-acceptance-tests -am \
  -Dtest=StagingJourneyAcceptance -Dsurefire.failIfNoSpecifiedTests=false \
  -Djvm="$JAVA25/bin/java" -Dpki.staging.profileSet=mldsa-65-lab \
  -Dpki.staging.image=localhost/magrathea-pki:mldsa-pilot test
```

The [executable pilot requirement](features/x509/post-quantum-certification.feature) defines the verified scope. Production custody, provider assurance and client rollout have separate qualification gates.

## Standardized post-quantum suites

The laboratory profiles cover the three pure ML-DSA suites and all twelve pure SLH-DSA suites. For authenticated X.509 staging, select a packaged profile set such as `mldsa-44-lab`, `mldsa-87-lab` or `slhdsa-shake-256f-lab`. The selector is the exact issuer YAML filename stem followed by `-lab`. Each instance uses its own CA IDs and owner-only state volume. The selected files govern the managed key base, CSR proof and certificate and CRL signatures. X.509 carries the identifiers from [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) and [RFC 9909](https://www.rfc-editor.org/rfc/rfc9909.html).

Key Management also supports ML-KEM-512, ML-KEM-768 and ML-KEM-1024 through `ProfiledKemUseCase`. Its composition attaches an admitted [key encapsulation profile](config/profiles/kms/key-encapsulation) to a managed key created from the matching [key base profile](config/profiles/kms/key-base). The caller supplies the approved revision. The boundary checks authorization, key state, intrinsic usage and ciphertext size. The caller closes the ephemeral shared-secret result and clears any exported copy. ML-KEM is a KMS application capability for establishing a shared secret.

Use Java 21 and an OpenSSL version supporting ML-KEM and SLH-DSA. Run the application and interoperability acceptance:

```bash
./mvnw -o -B --no-transfer-progress \
  -pl trust-engine-kms-acceptance-tests,trust-engine-x509-acceptance-tests -am \
  -Dtest=PostQuantumKmsAcceptance,MlDsaPilotAcceptance \
  -Dsurefire.failIfNoSpecifiedTests=false test
```

With the local image built using the staging build command, the authenticated SLH-DSA journey runs with:

```bash
./mvnw -o -B --no-transfer-progress -pl trust-engine-x509-acceptance-tests -am \
  -Dtest=StagingJourneyAcceptance -Dsurefire.failIfNoSpecifiedTests=false \
  -Dpki.staging.profileSet=slhdsa-shake-256f-lab \
  -Dpki.staging.image=localhost/magrathea-pki:pqc-lab test
```

The packaged suites use restricted laboratory custody. Production cryptographic module validation, hybrid protocols and ML-KEM certificate enrollment have separate acceptance scopes.

## Private CA with encrypted software custody

Use the `private-pki-software` Spring profile for the qualified single-node EC P-256 private CA. The server uses the same HTTPS routes and operator and reader roles as staging. Provision a fresh owner-only state volume and supply the stage TLS, identity and stable CA ID settings documented above. Set `magrathea.software.wrapping-key-file` to an external regular file containing exactly 32 random bytes, owned by the runtime user with mode `0400`. Mount the file read-only outside the state volume. Keep the packaged encryption profile and the CA configuration together with the recovery instructions for the deployment.

The software custody backend protects private keys and lifecycle metadata in SQLite. An exact protection profile and the wrapping key authenticate the store before the CA starts. The application stores authenticated issuance and revocation evidence with the corresponding PKI state changes. The deployment policy must permit software custody.

Shut down the active CA cleanly before using the cold snapshot commands. The backup covers PKI state, encrypted keys, key profile evidence and the Key Management audit outbox. The authorized wrapping key, CA configuration, credentials and TLS identity are maintained separately.

```bash
./scripts/private-pki-software-backup backup /path/to/state /path/to/new-backup
./scripts/private-pki-software-backup restore /path/to/backup /path/to/new-restored-state
```

Check that the approved snapshot covers the last externally acknowledged issuance and revocation before opening the restored CA to clients. A snapshot only covers operations it contains. Reconcile later operations, including serial reservations and revocations, before admitting writes to a point-in-time restore.

To rotate the wrapping key, stop the service and run the image's maintenance command with the state volume and the old and new key files mounted. Keep access to historical wrapping keys under the backup retention policy. The database rewrites its envelopes in one transaction. Restart using the new file path after the command succeeds.

```bash
podman run --rm --network=none --userns=keep-id:uid=10001,gid=10001 \
  --user 10001:10001 --volume /path/to/state:/state \
  --volume /path/to/wrapping-keys:/wrapping-keys:ro \
  localhost/magrathea-pki:software-ca rotate-software-wrapping-key \
  /state /wrapping-keys/current.key /wrapping-keys/replacement.key \
  /app/profiles/kms/software-custody/aes-256-gcm-hkdf-sha256.yaml
```

To rotate the issuing CA, keep the root ID and set a new `magrathea.staging.intermediate-id`. Approve the old intermediate ID in `magrathea.software.retained-issuer-ids`. The service retains the old chain and issuer-scoped revocations. It initializes the new intermediate when the next authorized enrollment arrives. The validated profile supports up to 16 explicitly retained issuers.

```bash
./mvnw -o -B --no-transfer-progress \
  -pl trust-engine-x509-acceptance-tests,trust-engine-kms-acceptance-tests -am \
  -Dtest=SoftwareCaRuntimeAcceptance,SoftwareCustodyCucumberTest \
  -Dsurefire.failIfNoSpecifiedTests=false \
  -Dpki.staging.image=localhost/magrathea-pki:software-ca test
```

The [software CA requirements](features/platform/software-ca-production.feature) trace the qualification. The scope is a single active instance on an owner-only local POSIX volume. Deployments with additional hardware assurance requirements follow their own qualification.

## Private CA web console

Open `https://<ca-host>:<port>/pki/` on the private CA server. The console uses the Magrathea Git V9 workspace template with the shared content axis, global bar, breadcrumbs and mobile gutters. It uses the same HTTPS identities and YAML certificate profiles as the API.

- The reader browses issued certificates and downloads the PEM chain and the issuer's signed DER CRL.
- The operator can also submit a PKCS#10 CSR, revoke a certificate and review the authenticated issuance and revocation evidence.
- The browser retains the credentials in memory for the active page. Sign-out or reload returns to the sign-in form.

The server packages the console separately from the shared KMS web UI. The browser uses HAL JSON for the paged certificate and audit views.

After editing console source, regenerate the packaged bundle before building the image.

```bash
npm --prefix web-ui ci
./scripts/package-private-pki-console
./scripts/build-private-pki-staging "$PWD" /path/to/new-build-directory \
  "$HOME/.m2/repository" localhost/magrathea-pki:software-ca-web
```

The [browser scenarios](features/platform/private-ca-web-console.feature) validate the packaged HTTPS console with Chromium and the software CA's EC P-256 profiles. Install Chromium with `npm --prefix web-ui run test:e2e:install` before running them.

```bash
./mvnw -o -B --no-transfer-progress \
  -pl trust-engine-x509-acceptance-tests -am \
  -Dtest=PrivateCaConsoleAcceptance -Dsurefire.failIfNoSpecifiedTests=false \
  -Dpki.staging.image=localhost/magrathea-pki:software-ca-web test
```

## KMS acceptance validation

Run KMS acceptance tests with dependencies rebuilt in the reactor:

```bash
./scripts/verify-kms-acceptance-tests
```

That script runs `mvn -pl trust-engine-kms-acceptance-tests -am test -DskipITs=false`.
Running without `-am` can produce stale `SNAPSHOT` classpath failures in this project.

## Architecture

Magrathea targets two product families: standalone KMS and PKI+KMS. ADR 0015 defines exactly two bounded contexts: Key Management is foundational and upstream; PKI is downstream and contains X.509, SSH, and CVC protocol modules behind a PKI-owned anti-corruption layer. Custody remains provider-neutral: a plaintext filesystem adapter is implemented only for restricted development/bootstrap use, encrypted software custody is validated for the single-node private CA, and generic HSM/TPM devices are accessible only through Key Management. Regulated, public-trust, or qualified CA-key profiles must not use plaintext custody and require applicable validated hardware/module plus operational controls. Initial co-location does not collapse the two C2 boundaries.

The co-located PKI+KMS `server-api` has a single-node X.509 staging assembly on a pinned Temurin base. The broader delivery design covers `server-api`, `server-web`, `client-gui`, and `desktop-gui` variants for each family. Product qualification and the target Alpine server packaging are planned.

- [ARC42 architecture documentation](docs/arc42/index.adoc)
- [C4 System Context, container, component, and deployment model](docs/c4/workspace.dsl)
- [ADR 0006: KMS-root contexts, products, and deployment](docs/adr/0006-separate-kms-and-certificate-contexts-from-product-deployment.md)
- [ADR 0007: KMS custody sequencing by assurance profile](docs/adr/0007-sequence-kms-custody-adapters-by-assurance-profile.md)
- [ADR 0010: terminal provider-neutral KMS key destruction](docs/adr/0010-establish-terminal-provider-neutral-kms-key-destruction.md)
- [ADR 0011: durable audited KMS content signing and exact result replay](docs/adr/0011-establish-durable-audited-kms-content-signing-and-exact-result-replay.md)
- [ADR 0012: provider-neutral configured key policy with durable denial audit](docs/adr/0012-enforce-provider-neutral-configured-key-policy-with-durable-denial-audit.md)
- [ADR 0013: bounded AES-256-GCM with durable nonce allocation](docs/adr/0013-establish-bounded-provider-neutral-aes-256-gcm-encryption-with-durable-nonce-allocation.md)
- [Executable requirements catalogue](docs/arc42/appendix-requirements.adoc)

Accepted ADR 0013 spans 11 declarations / 97 cases. Its current split is 6 declarations / 50 cases `@partial` and 5 / 47 `@implemented-and-validated`. Under `BL-MAGNONCE-RENAME-20260809-002`, **Nonce Authority v1** is the active term and uses `NONCAUTH`, `NONCE-AUTHORITY-*`, and `nonce-authority-*`. The renamed `REQ-KMS-ENCRYPTION-005` path is green at 37/37 scenarios and 1369/1369 steps across three consecutive runs; `REQ-KMS-ENCRYPTION-006` is green at 1/1 and 10/10; the latest full root run includes 63 KMS-domain JavaSpec tests and 261 executed KMS acceptance pickles; and root Java 21 reactor tests are green. Status tags remain unchanged because manual infrastructure serialization still violates the delegation gate. The former domain basename serializers have been removed (see `BL-PKI-M2-KMS-NONCE-STATE-DOMAIN-CLEANUP-20261020-001`); `NonceCodec` and `NonceAuthoritySerializer` remain manual TODO-marked codecs. The MAGRAEAD protocol document and codec have likewise moved behind application `AesGcmEnvelopeCodecPort` and infrastructure `AuditEnvelopeCodecAdapter`; that adapter remains manual and TODO-marked, so D-008 and incident 0009's `SERIALIZATION_DELEGATION_VIOLATION` remain open (see `BL-PKI-M2-KMS-MAGRAEAD-ENVELOPE-BOUNDARY-20261020-001`). Historical RED `1fb4310`, GREEN `c10c404`, and status `b98b824` remain dated lifecycle evidence, not active naming. This restricted-local evidence does not establish production deployment, backup, restore, escrow, physical erasure, memory-forensic zeroization, HSM/FIPS/compliance, hostile-root/rollback resistance, shared/distributed/multi-host operation, exact replay/idempotency, envelope consumption, or valid-envelope anti-replay.

Current implementation boundary: the byte-identical X.509 extraction places pure domain, application, infrastructure, and acceptance validation in `trust-engine-x509-domain`, `trust-engine-x509-application`, `trust-engine-x509-infrastructure`, and `trust-engine-x509-acceptance-tests`; the old broad bootstrap and empty layer modules were removed. CertificateProfile v1 retains the domain `CertificateProfileId` grammar; canonical JSON production and SHA-256 content-identity derivation are delegated through application ports to X.509 infrastructure. The slice also includes application use cases, bounded SnakeYAML Engine admission, integrity comparison, and mismatch audit-event creation. Lifecycle registration creates a structured envelope through an application use case with injected event-ID and `Clock` ports; it does not persist, publish, or integrate with Git. All five taxonomy requirements now validate the separated role vocabularies and governed cross-taxonomy rejection boundary.

KMS domain validation is GREEN at 98/98 tests. `REQ-KMS-KEY-LIFECYCLE-001` implements actual EC P-256 generation through provider-neutral application contracts and the ADR 0007 restricted `PlainFileKeyStoreAdapter`. `KeyClientAccessUseCase` lists latest committed usable keys and reads complete metadata by opaque `KeyHandle`; durable disable preserves `DISABLED` across restart. Restricted custody `001` through `012` validates hardened persistence, restart identity, and a separate durable local `KEY_CREATED` outbox.

Signing `001` through `007` passes 9/9 executable cases and 102/102 steps. Provider-neutral `signContent`/`verifyContent` accept original bytes; selected `SHA_256_WITH_ECDSA` applies SHA-256 exactly once inside KMS/JCA before ECDSA, preserves DER ECDSA-Sig-Value, returns completed `VALID`/`INVALID` verification, and enforces typed usage/lifecycle denials before provider invocation. Separate provider-neutral `signPrehashed` accepts exactly 32 bytes asserted by the caller to be SHA-256; KMS validates algorithm and shape but cannot prove digest provenance, while JCA infrastructure uses no-digest `NONEwithECDSA` to prevent double hashing and returns the same DER boundary format. These names define input/trust-boundary contracts, not direct EC processing of arbitrary content. A 31-byte digest is rejected with typed `InvalidDigestLengthException` and exact message `SHA-256 digest must be exactly 32 bytes, but was 31` before provider access. Prehashed lifecycle/usage denial branches are not separately acceptance-validated. Broader malformed-signature/input coverage, audited `signPrehashed`, PKCS #11/HSM signing, external API/authentication, deployed e2e, production, and compliance support remain absent.

ADR 0011 audited `signContent` has green restricted-local behavior evidence across `REQ-KMS-KEY-AUDIT-002` and `006` through `017` (13 declarations / 28 unique cases), but all 13 declarations remain `@partial` because signing-result v1 serialization is noncompliant. Under ADR 0012, policy `001` is partial for the same reason; policy `002`/`005` plus audit `004` remain implemented at the restricted-local audited `SIGN_CONTENT` policy boundary. `PolicyEnforcedAuditedSignContentUseCase` preserves strict authorization -> lifecycle -> intrinsic `SIGN` usage -> configured policy -> provider precedence; one immutable snapshot is read through `ActivePolicySnapshotPort`; deterministic evaluation implements explicit allow, deny precedence, and fail-closed no-match; and unavailable or invalid snapshots return distinct failures without denial evidence or ADR 0011 effects. `PolicyEvaluationId` reconciles durable denial evidence before new admission: exact replay returns the original denial without snapshot, clock, append, journal, or provider work; conflicting reuse fails closed; and commit failure withholds `KEY_POLICY_DENIED`. Exact committed ADR 0011 terminal replay bypasses current policy, while the pre-existing `AuditedSignContentUseCase` entry point remains an explicit legacy policy-neutral compatibility path. The trusted snapshot port is read-only and provides no policy administration, persistence, provenance, authentication, authorization, distribution, signing, rollout, or dynamic reload. `AuditedSignContentUseCase` and `RecoverAuditedSigningUseCase` coordinate immutable encrypted primary/recovery reservation and result slots, signing audit slots, an external key-provider port with test-only key supply, one OS process lock, recovery/replay, and strict release gating. The order is reservation -> durable `KEY_SIGNING_INTENT` -> provider at most once -> durable exact terminal result -> durable terminal audit -> response release. Exact retry replays without provider invocation; committed intent without a complete result becomes domain `OUTCOME_UNCERTAIN`, exposed as `SIGNING_OUTCOME_UNCERTAIN`, and is never re-signed. The generalized audit runner passes 29/29 scenarios and 483/483 steps; process-lock `012` passes 1/1 and 21/21, and initial-request-time `017` passes 1/1 and 19/19, stated without double-counting overlapping physical runners. The first unreleased v1 layout has no migration claim.

The implemented admission protocol durably commits the key and its recovery-index record as `PENDING_AUDIT`, commits the matching `KEY_CREATED` outbox record, appends and forces the same handle's transition to `ENABLED`, and only then releases success. Domain behavior gives `PENDING_AUDIT`, `ENABLED`, and `DISABLED` stable identities, permits cryptographic use only for `ENABLED`, allows only audit-backed `PENDING_AUDIT` to `ENABLED` completion, and allows operator disable only from `ENABLED`, while preserving every other metadata field. Recovery replays the append-only index to the latest complete state for each handle. Audit or activation persistence failure leaves the key durably `PENDING_AUDIT`; ordinary-list visibility, direct reads, and cryptographic use are denied. Internal reconciliation reports exact matching-event existence without changing custody or outbox bytes. Crash validation covers before outbox commit, after outbox commit but before activation, and a torn activation frame; restart recovers `PENDING_AUDIT` and the expected event presence without automatic activation, quarantine, deletion, disposition, or repair.

`REQ-KMS-KEY-LIFECYCLE-007` and `REQ-KMS-PLAINTEXT-CUSTODY-013` through `016` implement and validate the ADR 0010 restricted terminal logical-destruction capability. `DestroyKeyUseCase` durably records metadata-preserving `DESTROYING` with a stable `DestructionOperationId`, irreversibly closes and drains in-process per-handle use admission, invokes restricted provider destruction, commits a permanent `DESTROYED` tombstone, appends exactly one local `KEY_DESTROYED`, and releases success only afterward. Authorized recovery completes or recognizes the same operation across five crash windows from pre-unlink through post-audit response loss. Durable non-secret tombstone data reconstructs the exact original result for the same caller, handle, and operation identity; typed conflicts reject mismatched bindings, while a fresh operation requires fresh authorization before the destroyed handle is rejected.

Restricted plaintext deletion validates the expected configured-owner regular path without following links, closes adapter-controlled capabilities, unlinks the final PKCS#8 path, fsyncs its directory, and wipes temporary PKCS#8 bytes without creating a new `PrivateKey` capability. `DestructionAssuranceReport` reports only achieved logical destruction, final-path unlink, and directory fsync. It explicitly disclaims NIST SP 800-88 clear/purge/destroy/cryptographic erase, NIST SP 800-57 removal of all traces, FIPS 140-3 validated zeroization, ETSI conformity, forensic irrecoverability, and removal from journals, remapped or overprovisioned cells, snapshots, replicas, backups, escrow, swap, crash dumps, or process memory; operator guidance points to separate media-sanitization and managed-copy disposition policies without claiming those processes exist.

`REQ-KMS-KEY-AUDIT-001` separately validates the durable creation-evidence contract through the real `GenerateKeyUseCase`, restricted custody and outbox adapters, fixed clock, and delegate-first durability observations. Exactly one non-secret `KEY_CREATED` is bound to the returned opaque handle and trusted caller input `certificate-service`; `occurredAt` equals metadata `createdAt`; durable `PENDING_AUDIT` key/index precede the event; durable `ENABLED` and success follow it; and fresh reopen yields the exact event and byte-identical raw outbox. This observes but does not replace the separate generation, lifecycle, or custody contracts.

`REQ-KMS-KEY-AUDIT-005` narrowly validates mediated destruction-event append through `InternalKeyAuditPublisher` -> `KeyDestructionAuditPort` -> `RestrictedLocalKeyAuditOutboxAdapter`: a committed stable identity with different content returns typed `AUDIT_EVENT_IDENTITY_CONFLICT` before append positioning, write, or force; identical replay is a no-op; and the original event and bytes survive reopen.

Policy-denial audit `004` uses local format 2: an 8-byte header and a 16-MiB maximum with one immutable 8576-byte primary/recovery event-and-marker extent per `PolicyEvaluationId`. It validates forced allocation/event/marker ordering, exact replay, conflicts, failed-force recovery, torn-frame preservation, complete corruption rejection, capacity refusal, strict UTF-8, and owner-only no-follow filesystem and locking boundaries. It is local-only, not WORM, and not resistant to a privileged actor's coordinated mutation, deletion, replacement, truncation, or rollback.

**Unresolved high-priority security-relevant PKI technical debt — status: `actionable`:** Trusted caller input is not authentication. There is no deployed API/e2e path or production/external journal-key provider. Production encryption/HMAC-key custody, HSM-backed protection, rotation, backup, recovery, revocation, and historical-key availability are undefined. Neither local store is WORM; external anchoring and immutable archive delivery/acknowledgement, retention/legal hold/export/compliance evidence, coordinated rollback detection, and protection against privileged mutation or journal-key theft remain absent. Cross-host ownership and provider idempotency/result lookup are unresolved, `signPrehashed` has no audited protocol, and the remaining hardening matrix is open. Policy `003` HSM constraints and `004` approval/quorum remain placeholders. ADRs 0011/0012, AES-GCM, local locks, immutable local extents, and append-only APIs do not imply production, WORM, non-repudiation, hostile-rollback resistance, certification, regulatory conformity, or compliance assurance.

Cross-process destruction draining, actual sanitization and managed-copy lifecycle execution, API/server behavior and authentication adapters, audited prehashed signing, external immutable/WORM audit evidence, and HSM/TPM custody remain absent. Generation likewise has no idempotent request/result replay after a durable `ENABLED` commit. No production approval or certification is claimed. Independent JDK 21 promotion completed for the cited slices. The focused runners pass policy `001` at 1 scenario/21 hook-inclusive steps, policy `002` at 8/112, policy `005` at 7/147, audit `004` at 71/889, and custody `017` at 18/522. The custody runner's current `RestrictedPlaintextTypedCustodyMaterialCucumberTest` name matches aggregate Surefire inclusion. Earlier aggregate figures predate custody `017` promotion and remain historical rather than current execution totals. The host-default JDK 25 with older JaCoCo instrumentation remains tooling debt; verification and coverage use the Java 21 target baseline.
