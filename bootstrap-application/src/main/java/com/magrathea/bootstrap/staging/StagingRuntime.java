package com.magrathea.bootstrap.staging;

import com.magrathea.trustengine.api.adapter.PrivatePkiStagingRoutes.Operations;
import com.magrathea.trustengine.application.kms.custody.KeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.infrastructure.kms.custody.encrypted.EncryptedSoftwareKeyStoreAdapter;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyFromBaseProfileUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GeneratedAsymmetricKey;
import com.magrathea.trustengine.application.kms.lifecycle.KeyClientAccessUseCase;
import com.magrathea.trustengine.application.kms.signing.SignContentUseCase;
import com.magrathea.trustengine.application.x509.ca.authority.ProvisionPrivateAuthorityUseCase;
import com.magrathea.trustengine.application.x509.ca.authority.ProvisionPrivateAuthorityUseCase.Command;
import com.magrathea.trustengine.application.x509.certificate.csr.ValidateCsrUseCase;
import com.magrathea.trustengine.application.x509.certificate.enrollment.EnrollPrivateCertificateUseCase;
import com.magrathea.trustengine.application.x509.certificate.enrollment.PrivateCertificateLifecycle;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateSigningCoordinator;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningPolicyPort.Decision;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningPolicyPort.Operation;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.StrictUtf8KeyHandleAdmissionAdapter;
import com.magrathea.trustengine.infrastructure.kms.profile.SqliteKeyBaseProfileEvidenceStore;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.x509.acl.kms.KmsCaSubjectPublicKeyAdapter;
import com.magrathea.trustengine.infrastructure.x509.acl.kms.KmsIssuerContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.x509.certificate.csr.JcaCsrParserAdapter;
import com.magrathea.trustengine.infrastructure.x509.certificate.csr.JcaCsrValidatorAdapter;
import com.magrathea.trustengine.infrastructure.x509.certificate.csr.JcaSubjectPublicKeyProfileReader;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.BouncyCastleCertificateDerEncoder;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.BouncyCastleTbsDerEncoder;
import com.magrathea.trustengine.infrastructure.x509.certificate.revocation.BouncyCastleCrlDocumentEncoderAdapter;
import com.magrathea.trustengine.infrastructure.x509.persistence.sqlite.SqliteCertificateSerialNumbers;
import com.magrathea.trustengine.infrastructure.x509.persistence.sqlite.SqlitePkiDatabase;
import com.magrathea.trustengine.infrastructure.x509.persistence.sqlite.SqlitePrivateCaConsoleQueries;
import com.magrathea.trustengine.application.x509.console.PrivateCaConsoleQueries;
import com.magrathea.trustengine.infrastructure.x509.persistence.sqlite.SqlitePrivateAuthorities;
import com.magrathea.trustengine.infrastructure.x509.persistence.sqlite.SqlitePrivateCertificates;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;
import org.springframework.core.env.Environment;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;

/** Composes one staged hierarchy from the deployed YAML and the two bounded-context stores. */
final class StagingRuntime {
    private static final String BOOTSTRAP_ACTOR = "private-pki-staging";
    private static final int MAX_CRL_ENTRIES = 4096;

    private final StagingProfiles profiles;
    private final Scheduler worker;
    private final Clock clock = Clock.systemUTC();
    private final CaId rootId;
    private final CaId intermediateId;
    private final List<CaId> retainedIssuerIds;
    private final DeploymentPolicyId policy;
    private final SqlitePrivateAuthorities authorities;
    private final SqlitePrivateCertificates certificates;
    private final PrivateCaConsoleQueries consoleQueries;
    private final SqliteCertificateSerialNumbers serials;
    private final GenerateKeyFromBaseProfileUseCase generator;
    private final KmsCaSubjectPublicKeyAdapter publicKeys;
    private final KmsIssuerContentSigningAdapter signer;

    StagingRuntime(Path state, StagingProfiles profiles, Environment config, Scheduler worker,
            EncryptedSoftwareKeyStoreAdapter encryptedCustody) throws IOException {
        this.profiles = profiles;
        this.worker = worker;
        rootId = CaId.fromString(config.getRequiredProperty("magrathea.staging.root-id"));
        intermediateId = CaId.fromString(config.getRequiredProperty("magrathea.staging.intermediate-id"));
        if (rootId.equals(intermediateId)) throw new IllegalArgumentException("Staging root and issuer must have distinct IDs");
        retainedIssuerIds = encryptedCustody == null ? List.of() : retainedIssuerIds(
                config.getProperty("magrathea.software.retained-issuer-ids", ""));
        String policyDocument = String.join("\n", BOOTSTRAP_ACTOR, rootId.id().toString(),
                intermediateId.id().toString(), profiles.issuerRevision, Operation.CERTIFICATE_ISSUANCE.name(),
                Operation.CRL_SIGNING.name());
        if (!retainedIssuerIds.isEmpty()) {
            policyDocument = policyDocument + "\n" + retainedIssuerIds.stream().map(id -> id.id().toString())
                    .sorted().collect(Collectors.joining("\n"));
        }
        policy = new DeploymentPolicyId("deployment-policy-v1-sha256-"
                + StagingProfiles.digest(policyDocument.getBytes(StandardCharsets.UTF_8)));

        var database = new SqlitePkiDatabase(state);
        authorities = new SqlitePrivateAuthorities(database, worker);
        certificates = new SqlitePrivateCertificates(database, worker);
        consoleQueries = new SqlitePrivateCaConsoleQueries(database, worker);
        serials = new SqliteCertificateSerialNumbers(database, worker);
        var custody = encryptedCustody == null ? plaintextCustody(state, config)
                : new Custody(encryptedCustody, encryptedCustody, new JcaContentSigningAdapter(encryptedCustody::loadSigningKey));
        var audit = new RestrictedLocalKeyAuditOutboxAdapter(state.resolve("audit"));
        generator = new GenerateKeyFromBaseProfileUseCase(profiles.keyCatalog,
                (actor, profile) -> BOOTSTRAP_ACTOR.equals(actor) && profiles.keyRevision.equals(profile.revision()),
                new SqliteKeyBaseProfileEvidenceStore(state), new GenerateKeyUseCase(custody.generation(), audit, clock));
        var handles = new StrictUtf8KeyHandleAdmissionAdapter();
        publicKeys = new KmsCaSubjectPublicKeyAdapter(handles, new KeyClientAccessUseCase(custody.recovery()), worker);
        signer = new KmsIssuerContentSigningAdapter(handles,
                new SignContentUseCase(custody.recovery(), custody.signing()), worker);
    }

    private static Custody plaintextCustody(Path state, Environment config) {
        var custody = PlainFileKeyStoreAdapter.selected(new PlainFileKeyStoreConfiguration(state.resolve("custody"),
                config.getProperty("magrathea.staging.acknowledge-plaintext-custody", Boolean.class, false),
                PlaintextPrivateKeyCustodyConstraint.PERMITTED, ProcessHandle.current().info().user().orElseThrow()));
        return new Custody(custody, custody, new JcaContentSigningAdapter(custody));
    }

    private record Custody(KeyCustodyPort generation, RecoverableKeyCustodyPort recovery, JcaContentSigningAdapter signing) {}

    PrivateCaConsoleQueries consoleQueries() {
        return consoleQueries;
    }

    Mono<Operations> initialize() {
        return retainedKeys().flatMap(retained ->
                        findKey(rootId).switchIfEmpty(createKey("Staging root"))
                                .flatMap(root -> findKey(intermediateId).switchIfEmpty(createKey("Staging issuer"))
                                        .flatMap(issuer -> assemble(root, Optional.of(issuer), retained, true))))
                .cache(ignored -> Duration.ofMillis(Long.MAX_VALUE), ignored -> Duration.ZERO, () -> Duration.ZERO);
    }

    Mono<Operations> existing() {
        var current = findKey(intermediateId).map(Optional::of);
        if (!retainedIssuerIds.isEmpty()) current = current.defaultIfEmpty(Optional.empty());
        var existing = Mono.zip(findKey(rootId), current, retainedKeys())
                .flatMap(keys -> assemble(keys.getT1(), keys.getT2(), keys.getT3(), false));
        // During rotation the current issuer can be absent until the first operator enrollment.
        return retainedIssuerIds.isEmpty()
                ? existing.cache(ignored -> Duration.ofMillis(Long.MAX_VALUE), ignored -> Duration.ZERO, () -> Duration.ZERO)
                : existing;
    }

    private List<CaId> retainedIssuerIds(String configured) {
        if (configured.isBlank()) return List.of();
        String[] parts = configured.split(",", -1);
        if (parts.length > 16) throw new IllegalArgumentException("At most 16 retained issuers are supported");
        var ids = Arrays.stream(parts).map(String::strip).map(CaId::fromString).toList();
        if (ids.contains(rootId) || ids.contains(intermediateId) || ids.stream().distinct().count() != ids.size()) {
            throw new IllegalArgumentException("Retained issuers must be distinct from the root and the current issuer");
        }
        return ids;
    }

    private Mono<List<SigningKeyReference>> retainedKeys() {
        return Flux.fromIterable(retainedIssuerIds)
                .concatMap(id -> authorities.find(id)
                        .filter(authority -> rootId.equals(authority.authority().parentCaId()))
                        .switchIfEmpty(Mono.error(() -> new IllegalStateException("Retained issuer is absent from the private CA")))
                        .map(authority -> authority.signingKey()))
                .collectList();
    }

    private Mono<SigningKeyReference> findKey(CaId id) {
        return authorities.find(id).map(authority -> authority.signingKey());
    }

    private Mono<SigningKeyReference> createKey(String label) {
        return Mono.fromCallable(() -> {
            var generated = generator.generate(BOOTSTRAP_ACTOR, profiles.keyRevision, label);
            if (!(generated.key() instanceof GeneratedAsymmetricKey key)) {
                throw new IllegalStateException("Staging CA profile must generate an asymmetric key");
            }
            return new SigningKeyReference(key.keyHandle().token());
        }).subscribeOn(worker);
    }

    private Mono<Operations> assemble(SigningKeyReference root, Optional<SigningKeyReference> issuer,
            List<SigningKeyReference> retained, boolean provision) {
        var crlKeys = new HashSet<>(retained);
        issuer.ifPresent(crlKeys::add);
        var signingKeys = new HashSet<>(crlKeys);
        signingKeys.add(root);
        var selection = new SelectIssuerSigningProfileUseCase(profiles.issuerCatalog(signingKeys),
                (key, operation, profile, instant) -> Mono.just(new Decision(policy,
                        profiles.issuerRevision.equals(profile.revision()) && switch (operation) {
                            case CERTIFICATE_ISSUANCE -> root.equals(key) || issuer.filter(key::equals).isPresent();
                            case CRL_SIGNING -> crlKeys.contains(key);
                            case OCSP_RESPONSE -> false;
                        })), clock);
        var encoding = new BouncyCastleCertificateDerEncoder();
        var signing = new CertificateSigningCoordinator(new BouncyCastleTbsDerEncoder(), signer, selection, serials);
        var enrollment = new EnrollPrivateCertificateUseCase(authorities, certificates, profiles.certificates,
                new JcaCsrParserAdapter(), new ValidateCsrUseCase(profiles.csrProof, new JcaCsrValidatorAdapter()),
                new JcaSubjectPublicKeyProfileReader(), signing, encoding, clock, worker);
        var lifecycle = new PrivateCertificateLifecycle(authorities, certificates, selection,
                new BouncyCastleCrlDocumentEncoderAdapter(worker), signer, clock, MAX_CRL_ENTRIES);
        var operations = new Operations(enrollment, lifecycle, intermediateId, profiles.leaf);
        if (!provision) return Mono.just(operations);

        var provisioning = new ProvisionPrivateAuthorityUseCase(authorities, profiles.certificates,
                publicKeys, signing, encoding, clock);
        return command(rootId, Optional.empty(), profiles.root, root).flatMap(provisioning::provision)
                .then(command(intermediateId, Optional.of(rootId), profiles.intermediate, issuer.orElseThrow())
                        .flatMap(provisioning::provision))
                .thenReturn(operations);
    }

    private Mono<Command> command(CaId id, Optional<CaId> parent, CertificateProfileId profile,
            SigningKeyReference signingKey) {
        return profiles.certificates.findById(profile).map(document ->
                new Command(id, parent, document.subjectTemplate().value(), profile, signingKey));
    }
}
