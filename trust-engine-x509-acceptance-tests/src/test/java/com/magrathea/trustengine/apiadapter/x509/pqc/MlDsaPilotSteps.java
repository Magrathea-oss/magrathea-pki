package com.magrathea.trustengine.apiadapter.x509.pqc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyFromBaseProfileUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GeneratedAsymmetricKey;
import com.magrathea.trustengine.application.kms.lifecycle.KeyClientAccessUseCase;
import com.magrathea.trustengine.application.kms.signing.SignContentUseCase;
import com.magrathea.trustengine.application.x509.ca.authority.ProvisionPrivateAuthorityUseCase;
import com.magrathea.trustengine.application.x509.ca.authority.ProvisionPrivateAuthorityUseCase.Command;
import com.magrathea.trustengine.application.x509.ca.authority.RegisteredAuthority;
import com.magrathea.trustengine.application.x509.certificate.csr.ValidateCsrUseCase;
import com.magrathea.trustengine.application.x509.certificate.enrollment.EnrollPrivateCertificateUseCase;
import com.magrathea.trustengine.application.x509.certificate.enrollment.PrivateCertificateException;
import com.magrathea.trustengine.application.x509.certificate.enrollment.PrivateCertificateLifecycle;
import com.magrathea.trustengine.application.x509.certificate.enrollment.RegisteredCertificate;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateSigningCoordinator;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningPolicyPort.Decision;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileException;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlDocument;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlError;
import com.magrathea.trustengine.application.x509.certificate.revocation.GenerateCrlResult;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.StrictUtf8KeyHandleAdmissionAdapter;
import com.magrathea.trustengine.infrastructure.kms.profile.SnakeYamlKeyBaseProfileCatalog;
import com.magrathea.trustengine.infrastructure.kms.profile.SqliteKeyBaseProfileEvidenceStore;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.x509.acl.kms.KmsCaSubjectPublicKeyAdapter;
import com.magrathea.trustengine.infrastructure.x509.acl.kms.KmsIssuerContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.x509.certificate.csr.JcaCsrParserAdapter;
import com.magrathea.trustengine.infrastructure.x509.certificate.csr.JcaCsrValidatorAdapter;
import com.magrathea.trustengine.infrastructure.x509.certificate.csr.JcaSubjectPublicKeyProfileReader;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.BouncyCastleCertificateDerEncoder;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.BouncyCastleTbsDerEncoder;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.profile.SnakeYamlCsrProofProfiles;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.profile.SnakeYamlIssuerSigningProfileCatalog;
import com.magrathea.trustengine.infrastructure.x509.certificate.revocation.BouncyCastleCrlDocumentEncoderAdapter;
import com.magrathea.trustengine.infrastructure.x509.persistence.sqlite.SqliteCertificateSerialNumbers;
import com.magrathea.trustengine.infrastructure.x509.persistence.sqlite.SqlitePkiDatabase;
import com.magrathea.trustengine.infrastructure.x509.persistence.sqlite.SqlitePrivateAuthorities;
import com.magrathea.trustengine.infrastructure.x509.persistence.sqlite.SqlitePrivateCertificates;
import com.magrathea.trustengine.infrastructure.x509.profile.JacksonCertificateProfileEncoder;
import com.magrathea.trustengine.infrastructure.x509.profile.Sha256CertificateProfileIdentityAdapter;
import com.magrathea.trustengine.infrastructure.x509.profile.SnakeYamlCertificateProfileAdmissionAdapter;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.pkcs.CertificationRequest;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.CertificateList;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;

public final class MlDsaPilotSteps {
    private static final Path PROFILES = Path.of("../config/profiles");
    private static final Duration TIMEOUT = Duration.ofSeconds(15);
    private static final CaId ROOT = new CaId(UUID.fromString("6b6838bc-a213-4bcb-a75f-ede60444b67c"));
    private static final CaId ISSUER = new CaId(UUID.fromString("adc27b09-3f9f-45bf-94fb-5ecebd7e813d"));
    private static final CaId OTHER = new CaId(UUID.fromString("7b6f299c-4a2e-4916-a8f7-b9657c8f49ad"));
    private final AtomicInteger providerCalls = new AtomicInteger();
    private final Clock clock = Clock.systemUTC();

    private Path state;
    private Scheduler worker;
    private byte[] issuerYaml;
    private String selectedSuite;
    private String profileFile;
    private String certificateDirectory;
    private String issuerRevision;
    private String proofRevision;
    private boolean retired;
    private RegisteredAuthority issuer;
    private CertificateProfileId leafProfile;
    private EnrollPrivateCertificateUseCase enrollment;
    private PrivateCertificateLifecycle certificates;
    private SqlitePrivateCertificates certificateState;
    private RegisteredCertificate leaf;
    private CrlDocument initial;
    private CrlDocument updated;
    private int callsBeforeAttempt;

    @Given("an admitted YAML profile selects an available ML-DSA parameter set for the issuing CA")
    public void admitIssuerSuite() throws Exception {
        admitAnotherSuite("ML-DSA-65");
    }

    @Given("a shipped YAML profile selects {} for the issuing CA")
    public void admitAnotherSuite(String suite) throws Exception {
        selectedSuite = suite;
        profileFile = suite.toLowerCase(Locale.ROOT).replace("ml-dsa", "mldsa").replace("slh-dsa", "slhdsa");
        certificateDirectory = suite.equals("ML-DSA-65") ? "mldsa-65" : "post-quantum";
        issuerYaml = profile("x509/issuer-signing/" + profileFile + ".yaml");
        var reference = new SigningKeyReference("catalog-admission");
        var admitted = new SnakeYamlIssuerSigningProfileCatalog(Map.of(reference, issuerYaml))
                .findFor(reference).block(TIMEOUT);
        issuerRevision = digest(issuerYaml);
        assertNotNull(admitted);
        assertEquals(issuerRevision, admitted.revision());
        assertEquals(suite, admitted.suite().wireToken());
    }

    @Given("the issuing CA uses a compatible managed key")
    public void provisionHierarchy() throws Exception {
        state = Files.createTempDirectory("pki-mldsa-pilot-");
        worker = Schedulers.newBoundedElastic(2, 8, "mldsa-pilot-custody");
        var configuration = new PlainFileKeyStoreConfiguration(state.resolve("custody"), true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED, ProcessHandle.current().info().user().orElseThrow());
        var custody = PlainFileKeyStoreAdapter.selected(configuration);
        var keyEvidence = new SqliteKeyBaseProfileEvidenceStore(state);
        byte[] mlDsaKeyYaml = profile("kms/key-base/" + profileFile + "-signing.yaml");
        String keyToken = selectedSuite.replace('-', '_').toUpperCase(Locale.ROOT);
        byte[] ecKeyYaml = profile("kms/key-base/ec-p256-signing.yaml");
        var keyProfiles = new SnakeYamlKeyBaseProfileCatalog(List.of(mlDsaKeyYaml, ecKeyYaml));
        var generator = new GenerateKeyFromBaseProfileUseCase(keyProfiles, (actor, selected) -> "operator".equals(actor),
                keyEvidence, new GenerateKeyUseCase(custody,
                        new RestrictedLocalKeyAuditOutboxAdapter(state.resolve("audit")), clock));
        var mlDsaProfile = generator.availableTo("operator").stream()
                .filter(p -> p.algorithm().wireToken().equals(keyToken)).findFirst().orElseThrow();
        var ecProfile = generator.availableTo("operator").stream()
                .filter(p -> p.algorithm() == KmsKeyAlgorithm.EC_P256).findFirst().orElseThrow();
        var rootKey = assertInstanceOf(GeneratedAsymmetricKey.class,
                generator.generate("operator", mlDsaProfile.revision(), "Pilot root").key());
        var issuerKey = assertInstanceOf(GeneratedAsymmetricKey.class,
                generator.generate("operator", mlDsaProfile.revision(), "Pilot issuer").key());
        var ecKey = assertInstanceOf(GeneratedAsymmetricKey.class,
                generator.generate("operator", ecProfile.revision(), "Classical issuer").key());

        var recoveredCustody = PlainFileKeyStoreAdapter.selected(configuration);
        assertEquals(KeyLifecycleState.ENABLED, recoveredCustody.recoverCommitted(issuerKey.keyHandle()).metadata().state());
        assertArrayEquals(issuerKey.subjectPublicKeyInfo(),
                recoveredCustody.recoverCommitted(issuerKey.keyHandle()).subjectPublicKeyInfo());
        assertArrayEquals(ecKey.subjectPublicKeyInfo(), recoveredCustody.recoverCommitted(ecKey.keyHandle()).subjectPublicKeyInfo());
        assertEquals(digest(mlDsaKeyYaml),
                new SqliteKeyBaseProfileEvidenceStore(state).revisionOf(issuerKey.keyHandle()).orElseThrow().value());

        var database = new SqlitePkiDatabase(state);
        var authorities = new SqlitePrivateAuthorities(database, worker);
        certificateState = new SqlitePrivateCertificates(database, worker);
        var profiles = new SnakeYamlCertificateProfileAdmissionAdapter(
                new JacksonCertificateProfileEncoder(), new Sha256CertificateProfileIdentityAdapter());
        var rootProfile = admitCertificateProfile(profiles, "x509/staging/" + certificateDirectory + "/root-ca.yaml");
        var intermediateProfile = admitCertificateProfile(profiles, "x509/staging/" + certificateDirectory + "/intermediate-ca.yaml");
        var classicalProfile = admitCertificateProfile(profiles, "x509/staging/intermediate-ca.yaml");
        leafProfile = admitCertificateProfile(profiles, "x509/staging/" + certificateDirectory + "/client-authentication.yaml");

        var rootRef = new SigningKeyReference(rootKey.keyHandle().token());
        var issuerRef = new SigningKeyReference(issuerKey.keyHandle().token());
        var ecRef = new SigningKeyReference(ecKey.keyHandle().token());
        var catalog = new SnakeYamlIssuerSigningProfileCatalog(
                Map.of(rootRef, issuerYaml, issuerRef, issuerYaml, ecRef, issuerYaml));
        var selection = new SelectIssuerSigningProfileUseCase(catalog, (key, operation, profile, when) ->
                Mono.just(new Decision(new DeploymentPolicyId("deployment-policy-v1-sha256-" + "7".repeat(64)),
                        !retired && issuerRevision.equals(profile.revision()))), clock);
        var handles = new StrictUtf8KeyHandleAdmissionAdapter();
        var realSigner = new JcaContentSigningAdapter(recoveredCustody);
        var signer = new KmsIssuerContentSigningAdapter(handles, new SignContentUseCase(recoveredCustody,
                (key, algorithm, content) -> {
                    providerCalls.incrementAndGet();
                    return realSigner.signContent(key, algorithm, content);
                }), worker);
        var publicKeys = new KmsCaSubjectPublicKeyAdapter(handles, new KeyClientAccessUseCase(recoveredCustody), worker);
        var encoding = new BouncyCastleCertificateDerEncoder();
        var signing = new CertificateSigningCoordinator(new BouncyCastleTbsDerEncoder(), signer, selection,
                new SqliteCertificateSerialNumbers(database, worker));
        var provision = new ProvisionPrivateAuthorityUseCase(authorities, profiles, publicKeys, signing, encoding, clock);
        provision.provision(new Command(ROOT, Optional.empty(), "CN=ML-DSA Pilot Root", rootProfile, rootRef)).block(TIMEOUT);
        issuer = provision.provision(new Command(ISSUER, Optional.of(ROOT), "CN=ML-DSA Pilot Issuer",
                intermediateProfile, issuerRef)).block(TIMEOUT);
        assertNotNull(issuer);
        provision.provision(new Command(OTHER, Optional.of(ROOT), "CN=Classical Issuer", classicalProfile, ecRef)).block(TIMEOUT);

        var csrYaml = profile("x509/csr-proof/" + profileFile + ".yaml");
        proofRevision = digest(csrYaml);
        var validator = new ValidateCsrUseCase(new SnakeYamlCsrProofProfiles(Optional.of(csrYaml)), new JcaCsrValidatorAdapter());
        enrollment = new EnrollPrivateCertificateUseCase(authorities, certificateState, profiles,
                new JcaCsrParserAdapter(), validator, new JcaSubjectPublicKeyProfileReader(), signing, encoding, clock, worker);
        certificates = new PrivateCertificateLifecycle(authorities, certificateState, selection,
                new BouncyCastleCrlDocumentEncoderAdapter(worker), signer, clock, 100);
    }

    @When("an authorized operator issues a certificate from a valid CSR")
    public void issue() throws Exception {
        leaf = enrollment.enroll(ISSUER, leafProfile, csr()).block(TIMEOUT);
        assertNotNull(leaf);
        assertEquals(proofRevision, leaf.csrProofRevision());

        var chain = certificates.chain(leaf.id()).block(TIMEOUT);
        assertNotNull(chain);
        assertEquals(3, chain.size());
        for (int i = 0; i < chain.size(); i++) {
            pem(List.of("leaf.pem", "issuer.pem", "root.pem").get(i), new X509CertificateHolder(chain.get(i)));
        }
        initial = crl();
        pem("initial.pem", new X509CRLHolder(initial.derBytes()));
    }

    @Then("an independent client accepts the certificate chain and verifies the current CRL signature")
    public void initialChain() throws Exception {
        var path = openssl("verify", "-check_ss_sig", "-crl_check", "-CAfile", "root.pem",
                "-untrusted", "issuer.pem", "-CRLfile", "initial.pem", "leaf.pem");
        assertEquals(0, path.exit(), path.output());
        var signature = openssl("crl", "-in", "initial.pem", "-verify", "-noout", "-CAfile", "issuer.pem");
        assertEquals(0, signature.exit(), signature.output());
        assertTrue(signature.output().contains("verify OK"), signature.output());
    }

    @When("an authorized operator revokes the certificate and publishes an updated CRL")
    public void revoke() throws Exception {
        assertNotNull(certificates.revoke(leaf.id(), RevocationReason.KEY_COMPROMISE).block(TIMEOUT));
        updated = crl();
        pem("revoked.pem", new X509CRLHolder(updated.derBytes()));
    }

    @Then("the independent client rejects the certificate as revoked using that CRL")
    public void rejectedByOpenSsl() throws Exception {
        var result = openssl("verify", "-crl_check", "-CAfile", "root.pem",
                "-untrusted", "issuer.pem", "-CRLfile", "revoked.pem", "leaf.pem");
        assertTrue(result.exit() != 0 && result.output().contains("certificate revoked"), result.output());
    }

    @Then("the updated CRL identifies the revoked certificate by its serial number")
    public void revokedSerial() throws Exception {
        var restored = new X509CRLHolder(updated.derBytes());
        assertNotNull(restored.getRevokedCertificate(leaf.id().serial()));
        assertEquals(1, restored.getRevokedCertificates().size());
    }

    @Then("the certificate and both CRLs carry the expected ML-DSA algorithm identifiers with absent parameters")
    @Then("the certificate and both CRLs carry the selected suite identifiers with absent parameters")
    public void derIdentifiers() throws Exception {
        for (byte[] encoded : certificates.chain(leaf.id()).block(TIMEOUT)) {
            var cert = Certificate.getInstance(encoded);
            identifier(cert.getSignatureAlgorithm());
            identifier(cert.getTBSCertificate().getSignature());
            identifier(cert.getSubjectPublicKeyInfo().getAlgorithm());
        }
        for (var crl : List.of(initial, updated)) {
            var signed = CertificateList.getInstance(crl.derBytes());
            identifier(signed.getSignatureAlgorithm());
            identifier(signed.getTBSCertList().getSignature());
        }
    }

    @Then("issuance and revocation evidence identify the exact profile revision and managed issuer key")
    public void evidence() {
        var restored = certificateState.find(leaf.id()).block(TIMEOUT);
        assertNotNull(restored);
        assertEquals(issuerRevision, restored.signingSelection().profile().revision());
        assertEquals(issuer.authority().id(), restored.id().issuer());
        for (var document : List.of(initial, updated)) {
            assertEquals(issuerRevision, document.signingSelection().profile().revision());
            assertEquals(issuer.signingKey(), document.issuerSigningKey());
        }
    }

    @When("the operator attempts {} with {}")
    public void attempt(String operation, String condition) throws Exception {
        callsBeforeAttempt = providerCalls.get();
        retired = condition.equals("a retired issuer profile");
        CaId requestedIssuer = condition.equals("a managed key of another suite") ? OTHER : ISSUER;
        if (operation.equals("CRL signing")) {
            var result = assertInstanceOf(GenerateCrlResult.Failure.class, certificates.crl(requestedIssuer).block(TIMEOUT));
            var reason = assertInstanceOf(CrlError.ProfileRejected.class, result.error());
            assertEquals(retired ? IssuerSigningProfileException.Reason.PROFILE_DENIED
                    : IssuerSigningProfileException.Reason.INCOMPATIBLE_KEY, reason.reason());
        } else if (condition.equals("a corrupted CSR proof") || condition.equals("another ML-DSA parameter set")
                || condition.equals("explicit CSR signature parameters")) {
            byte[] csr = switch (condition) {
                case "a corrupted CSR proof" -> corruptedCsr();
                case "another ML-DSA parameter set" -> csr("ML-DSA-44");
                default -> csrWithExplicitParameters();
            };
            var failure = assertThrows(PrivateCertificateException.class,
                    () -> enrollment.enroll(requestedIssuer, leafProfile, csr).block(TIMEOUT));
            assertEquals(PrivateCertificateException.Reason.CSR_REJECTED, failure.reason());
        } else {
            var validCsr = csr();
            var failure = assertThrows(IssuerSigningProfileException.class,
                    () -> enrollment.enroll(requestedIssuer, leafProfile, validCsr).block(TIMEOUT));
            assertEquals(retired ? IssuerSigningProfileException.Reason.PROFILE_DENIED
                    : IssuerSigningProfileException.Reason.INCOMPATIBLE_KEY, failure.reason());
        }
    }

    @Then("PKI refuses the operation before using the managed signing provider")
    public void noProviderUse() {
        assertEquals(callsBeforeAttempt, providerCalls.get());
    }

    private CrlDocument crl() {
        return assertInstanceOf(GenerateCrlResult.Success.class, certificates.crl(ISSUER).block(TIMEOUT)).document();
    }

    private static CertificateProfileId admitCertificateProfile(SnakeYamlCertificateProfileAdmissionAdapter adapter,
            String path) throws Exception {
        byte[] yaml = profile(path);
        String id = adapter.admit(yaml).profileId().orElseThrow();
        adapter.addFromYaml(yaml);
        return new CertificateProfileId(id);
    }

    private static byte[] profile(String file) throws Exception {
        return Files.readAllBytes(PROFILES.resolve(file));
    }

    private static String digest(byte[] yaml) throws Exception {
        return "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(yaml));
    }

    private byte[] csr() throws Exception {
        return csr(selectedSuite);
    }

    private byte[] corruptedCsr() throws Exception {
        byte[] csr = csr();
        csr[csr.length - 1] ^= 1;
        return csr;
    }

    private byte[] csrWithExplicitParameters() throws Exception {
        var request = new PKCS10CertificationRequest(csr()).toASN1Structure();
        var algorithm = new AlgorithmIdentifier(request.getSignatureAlgorithm().getAlgorithm(), DERNull.INSTANCE);
        return new CertificationRequest(request.getCertificationRequestInfo(), algorithm, request.getSignature()).getEncoded();
    }

    private static byte[] csr(String suite) throws Exception {
        var provider = new BouncyCastleProvider();
        var pair = KeyPairGenerator.getInstance(suite, provider).generateKeyPair();
        var subject = new X500Principal("CN=ML-DSA Pilot Client");
        return new JcaPKCS10CertificationRequestBuilder(subject, pair.getPublic())
                .build(new JcaContentSignerBuilder(suite).setProvider(provider).build(pair.getPrivate())).getEncoded();
    }

    private void pem(String name, Object artifact) throws Exception {
        try (var writer = new JcaPEMWriter(Files.newBufferedWriter(state.resolve(name)))) {
            writer.writeObject(artifact);
        }
    }

    private ProcessResult openssl(String... args) throws Exception {
        var command = new ArrayList<String>();
        command.add(System.getProperty("pki.mldsa.openssl", "openssl"));
        command.addAll(List.of(args));
        var log = state.resolve(args[0] + ".log");
        var process = new ProcessBuilder(command).directory(state.toFile()).redirectErrorStream(true)
                .redirectOutput(log.toFile()).start();
        if (!process.waitFor(20, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new AssertionError("OpenSSL did not terminate");
        }
        return new ProcessResult(process.exitValue(), Files.readString(log));
    }

    private void identifier(AlgorithmIdentifier identifier) {
        var suites = List.of("ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
                "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
                "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
                "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f");
        int suite = suites.indexOf(selectedSuite);
        assertTrue(suite >= 0);
        int arc = suite < 3 ? 17 + suite : 20 + suite - 3;
        assertEquals("2.16.840.1.101.3.4.3." + arc, identifier.getAlgorithm().getId());
        assertNull(identifier.getParameters());
    }

    @After
    public void cleanup() throws Exception {
        if (worker != null) worker.dispose();
        if (state == null) return;
        try (var files = Files.walk(state)) {
            for (var file : files.sorted(Comparator.reverseOrder()).toList()) Files.delete(file);
        }
    }

    private record ProcessResult(int exit, String output) {}
}
