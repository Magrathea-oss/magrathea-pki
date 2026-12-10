package com.magrathea.trustengine.apiadapter.x509.certificate.revocation;

import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.lifecycle.DisableKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyFromBaseProfileUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GeneratedAsymmetricKey;
import com.magrathea.trustengine.application.kms.signing.SignContentUseCase;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlSigningIssuerPort;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlSigningIssuerPort.Issuer;
import com.magrathea.trustengine.application.x509.certificate.revocation.GenerateCrlUseCase;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.StrictUtf8KeyHandleAdmissionAdapter;
import com.magrathea.trustengine.infrastructure.kms.profile.SnakeYamlKeyBaseProfileCatalog;
import com.magrathea.trustengine.infrastructure.kms.profile.SqliteKeyBaseProfileEvidenceStore;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.x509.acl.kms.KmsIssuerContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.x509.certificate.revocation.BouncyCastleCrlDocumentEncoderAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.revocation.CrlService;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;

final class ManagedRevocationKeys implements AutoCloseable {
    private final Path scratch = Files.createTempDirectory("managed-crl-keys-");
    private final Scheduler worker = Schedulers.newBoundedElastic(2, 16, "managed-crl-keys");
    private final Map<CaId, Issuer> issuers;
    private final GenerateKeyFromBaseProfileUseCase generation;
    private final DisableKeyUseCase disableKey;
    private final KmsIssuerContentSigningAdapter signer;
    private final AtomicInteger providerCalls = new AtomicInteger();

    ManagedRevocationKeys() throws Exception {
        var custody = PlainFileKeyStoreAdapter.selected(new PlainFileKeyStoreConfiguration(scratch.resolve("custody"),
                true, PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow()));
        var audit = new RestrictedLocalKeyAuditOutboxAdapter(scratch.resolve("audit"));
        var evidence = new SqliteKeyBaseProfileEvidenceStore(scratch);
        byte[] yaml = Files.readAllBytes(Path.of("../config/profiles/kms/key-base/ec-p256-signing.yaml"));
        var catalog = new SnakeYamlKeyBaseProfileCatalog(List.of(yaml));
        generation = new GenerateKeyFromBaseProfileUseCase(catalog, (caller, profile) -> true, evidence,
                new GenerateKeyUseCase(custody, audit, Clock.systemUTC()));
        issuers = Map.of(RevocationCucumberConfiguration.ROOT_CA_ID,
                generate(RevocationCucumberConfiguration.ROOT_CA_ISSUER),
                RevocationCucumberConfiguration.INTERMEDIATE_CA_ID,
                generate(RevocationCucumberConfiguration.INTERMEDIATE_CA_ISSUER));
        disableKey = new DisableKeyUseCase(custody, custody);
        var provider = new JcaContentSigningAdapter(custody);
        var signing = new SignContentUseCase(custody, (handle, algorithm, content) -> {
            providerCalls.incrementAndGet();
            return provider.signContent(handle, algorithm, content);
        });
        signer = new KmsIssuerContentSigningAdapter(new StrictUtf8KeyHandleAdmissionAdapter(), signing, worker);
    }

    Issuer generate(String subject) {
        String caller = "crl-profile-acceptance";
        var profile = generation.availableTo(caller).getFirst();
        var key = (GeneratedAsymmetricKey) generation.generate(caller, profile.revision(), subject).key();
        return new Issuer(subject, new SigningKeyReference(key.keyHandle().token()), key.subjectPublicKeyInfo());
    }

    Issuer issuer(CaId caId) {
        return issuers.get(caId);
    }

    PublicKey publicKey(CaId caId) throws Exception {
        return publicKey(issuer(caId));
    }

    PublicKey publicKey(Issuer identity) throws Exception {
        return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(identity.subjectPublicKeyInfo()));
    }

    KmsIssuerContentSigningAdapter signer() {
        return signer;
    }

    Scheduler worker() {
        return worker;
    }

    void disable(CaId caId) {
        disableKey.disable(new KeyHandle(issuer(caId).signingKey().value()));
    }

    int providerCalls() {
        return providerCalls.get();
    }

    GenerateCrlUseCase useCase(CrlService service, SelectIssuerSigningProfileUseCase profiles, Clock clock) {
        return useCase(service, profiles, clock, caId -> Mono.justOrEmpty(issuers.get(caId)));
    }

    GenerateCrlUseCase useCase(CrlService service, SelectIssuerSigningProfileUseCase profiles, Clock clock,
            CrlSigningIssuerPort issuerLookup) {
        return new GenerateCrlUseCase(service, issuerLookup, profiles,
                new BouncyCastleCrlDocumentEncoderAdapter(worker), signer, clock);
    }

    @Override
    public void close() throws Exception {
        worker.dispose();
        try (var files = Files.walk(scratch)) {
            for (var file : files.sorted(Comparator.reverseOrder()).toList()) Files.delete(file);
        }
    }
}
