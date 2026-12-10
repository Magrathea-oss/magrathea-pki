package com.magrathea.trustengine.apiadapter.x509.issuerprofile;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.magrathea.trustengine.application.x509.certificate.csr.ValidateCsrUseCase;
import com.magrathea.trustengine.application.x509.certificate.enrollment.EnrollPrivateCertificateUseCase;
import com.magrathea.trustengine.application.x509.certificate.enrollment.PrivateCertificateException;
import com.magrathea.trustengine.application.x509.certificate.enrollment.PrivateCertificateLifecycle;
import com.magrathea.trustengine.application.x509.certificate.enrollment.RegisteredCertificate;
import com.magrathea.trustengine.application.x509.certificate.revocation.GenerateCrlResult;
import com.magrathea.trustengine.infrastructure.x509.certificate.csr.JcaCsrParserAdapter;
import com.magrathea.trustengine.infrastructure.x509.certificate.csr.JcaCsrValidatorAdapter;
import com.magrathea.trustengine.infrastructure.x509.certificate.csr.JcaSubjectPublicKeyProfileReader;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.profile.SnakeYamlCsrProofProfiles;
import com.magrathea.trustengine.infrastructure.x509.certificate.revocation.BouncyCastleCrlDocumentEncoderAdapter;
import com.magrathea.trustengine.infrastructure.x509.persistence.sqlite.SqlitePrivateCertificates;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationRecord;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import com.magrathea.trustengine.application.x509.ca.authority.PrivateAuthorityException;
import com.magrathea.trustengine.application.x509.ca.authority.ProvisionPrivateAuthorityUseCase;
import com.magrathea.trustengine.application.x509.ca.authority.ProvisionPrivateAuthorityUseCase.Command;
import com.magrathea.trustengine.application.x509.ca.authority.RegisteredAuthority;
import com.magrathea.trustengine.infrastructure.x509.persistence.sqlite.SqlitePrivateAuthorities;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.ca.authority.CaStatus;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GeneratedAsymmetricKey;
import com.magrathea.trustengine.application.kms.signing.SignContentUseCase;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuanceCommand;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateSerialAllocationException;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuanceUseCase;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateSigningCoordinator;
import com.magrathea.trustengine.application.x509.certificate.issuance.IssuedCertificateWithDer;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileException;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningPolicyPort;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.StrictUtf8KeyHandleAdmissionAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.x509.acl.kms.KmsIssuerContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.BouncyCastleCertificateDerEncoder;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.BouncyCastleTbsDerEncoder;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.profile.SnakeYamlIssuerSigningProfileCatalog;
import com.magrathea.trustengine.infrastructure.x509.persistence.sqlite.SqliteCertificateSerialNumbers;
import com.magrathea.trustengine.infrastructure.x509.persistence.sqlite.SqlitePkiDatabase;
import com.magrathea.trustengine.infrastructure.x509.profile.JacksonCertificateProfileEncoder;
import com.magrathea.trustengine.infrastructure.x509.profile.Sha256CertificateProfileIdentityAdapter;
import com.magrathea.trustengine.infrastructure.x509.profile.SnakeYamlCertificateProfileAdmissionAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.cert.CRLReason;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import reactor.core.publisher.Mono;
import reactor.core.publisher.Flux;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;

public final class IssuerProfileSteps {
    private static final String SUBJECT = "CN=Issuer Profile Test CA";
    private static final Instant NOT_BEFORE = Instant.parse("2026-10-01T00:00:00Z");
    private static final Instant NOT_AFTER = Instant.parse("2026-10-02T00:00:00Z");
    private static final String SCHEMA = "schemaVersion: x509-issuer-signing-v1\n";
    private static final byte[] CERTIFICATE_PROFILE = """
            subjectTemplate: CN=Issuer Profile Test CA
            publicKeyAlgorithms: [EC_P256]
            validityDays: 1
            keyUsages: [keyCertSign]
            basicConstraints:
              ca: true
            """.getBytes(StandardCharsets.UTF_8);

    private final AtomicInteger providerCalls = new AtomicInteger();
    private Path scratch;
    private Scheduler custodyWorker;
    private SignContentUseCase signing;
    private PlainFileKeyStoreAdapter custody;
    private GeneratedAsymmetricKey key;
    private byte[] issuerYaml;
    private String issuerRevision;
    private String policyCondition = "active for the selected profile";
    private byte[] knownIssuerRsaSpki;
    private RuntimeException failure;
    private IssuerSigningProfileException.Reason expectedRefusal;
    private IssuedCertificateWithDer issued;
    private IssuedCertificateWithDer firstIssued;

    @Given("a usable managed CA key has no admitted YAML issuer profile")
    public void anIssuerWithoutProfile() throws Exception {
        prepareManagedKey();
        expectedRefusal = IssuerSigningProfileException.Reason.MISSING_PROFILE;
    }

    @Given("an issuing CA with a compatible managed key is configured from the YAML profile:")
    public void configuredIssuer(String yaml) throws Exception {
        prepareManagedKey();
        issuerYaml = yaml.getBytes(StandardCharsets.UTF_8);
        issuerRevision = "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(issuerYaml));
    }

    @Given("a CA's YAML profile has {}")
    public void invalidIssuer(String selection) throws Exception {
        prepareManagedKey();
        String contents = switch (selection) {
            case "no issuer signature suite" -> {
                expectedRefusal = IssuerSigningProfileException.Reason.MISSING_SUITE;
                yield "";
            }
            case "an unknown issuer signature suite" -> {
                expectedRefusal = IssuerSigningProfileException.Reason.UNKNOWN_SUITE;
                yield "signatureSuite: SHA-512-with-ECDSA\n";
            }
            case "a duplicate issuer signature suite" -> {
                expectedRefusal = IssuerSigningProfileException.Reason.INVALID_YAML;
                yield "signatureSuite: SHA-256-with-ECDSA\nsignatureSuite: SHA-256-with-ECDSA\n";
            }
            case "a nested issuer signature suite" -> {
                expectedRefusal = IssuerSigningProfileException.Reason.INVALID_YAML;
                yield "signatureSuite:\n  name: SHA-256-with-ECDSA\n";
            }
            default -> throw new AssertionError("Unexpected scenario input: " + selection);
        };
        issuerYaml = (SCHEMA + contents).getBytes(StandardCharsets.UTF_8);
    }

    @Given("^the issuer's deployment policy is (.*)$")
    public void deploymentPolicy(String condition) {
        this.policyCondition = condition;
    }

    @Given("Key Management reports an RSA issuer signing key instead of an EC key")
    public void incompatibleIssuer() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        knownIssuerRsaSpki = generator.generateKeyPair().getPublic().getEncoded();
        var keyMetadata = new KeyMetadata(KmsKeyAlgorithm.RSA_2048, Set.of(KmsKeyUsage.SIGN),
                "incompatible issuer", KeyLifecycleState.ENABLED, KeyOrigin.GENERATED, NOT_BEFORE);
        var incompatible = new RecoveredCustodiedKey(key.keyHandle(), knownIssuerRsaSpki, keyMetadata);
        signing = new SignContentUseCase(new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle handle) {
                assertEquals(incompatible.keyHandle(), handle);
                return incompatible;
            }

            @Override
            public List<RecoveredCustodiedKey> recoverAllCommitted() {
                return List.of(incompatible);
            }
        }, (handle, algorithm, content) -> {
            providerCalls.incrementAndGet();
            throw new AssertionError("Incompatible issuer reached the signing provider");
        });
    }

    @Then("^PKI rejects the issuer signing selection with (.*)$")
    public void policyRefusal(String reason) {
        assertNull(issued, () -> "Issuance succeeded with deployment policy " + policyCondition);
        var rejection = assertInstanceOf(IssuerSigningProfileException.class, failure);
        assertEquals(reason, rejection.reason().name());
    }

    @When("the operator requests a self-issued CA certificate")
    @When("the operator issues a certificate under that profile")
    @When("an operator requests issuance under that profile")
    public void issue() throws Exception {
        try {
            issued = issuance().block(Duration.ofSeconds(10));
        } catch (RuntimeException exception) {
            failure = exception;
        }
    }

    private Mono<IssuedCertificateWithDer> issuance() throws Exception {
        var certificateProfiles = new SnakeYamlCertificateProfileAdmissionAdapter(
                new JacksonCertificateProfileEncoder(), new Sha256CertificateProfileIdentityAdapter());
        var profileId = certificateProfiles.admit(CERTIFICATE_PROFILE).profileId().orElseThrow();
        certificateProfiles.addFromYaml(CERTIFICATE_PROFILE);
        var keyReference = new SigningKeyReference(key.keyHandle().token());
        var command = new CertificateIssuanceCommand(new CertificateProfileId(profileId), keyReference,
                SUBJECT, NOT_BEFORE, NOT_AFTER, knownIssuerRsaSpki == null ? key.subjectPublicKeyInfo() : knownIssuerRsaSpki, true);
        Map<SigningKeyReference, byte[]> yaml = issuerYaml == null ? Map.of() : Map.of(keyReference, issuerYaml);
        var catalog = new SnakeYamlIssuerSigningProfileCatalog(yaml);
        var adapter = new KmsIssuerContentSigningAdapter(new StrictUtf8KeyHandleAdmissionAdapter(), signing,
                custodyWorker);
        var selection = new SelectIssuerSigningProfileUseCase(catalog,
                (reference, operation, candidate, instant) -> {
                    assertEquals(keyReference, reference);
                    assertEquals(IssuerSigningPolicyPort.Operation.CERTIFICATE_ISSUANCE, operation);
                    assertEquals(IssuerSigningProfileFixtures.EVALUATION_TIME, instant);
                    return switch (policyCondition) {
                        case "unavailable" -> Mono.empty();
                        case "unreadable" -> Mono.error(new IllegalStateException("Policy evidence could not be read"));
                        case "active for the selected profile", "active for a different profile revision" -> {
                            String approvedRevision = "active for the selected profile".equals(policyCondition)
                                    ? issuerRevision : "sha256:" + "0".repeat(64);
                            yield Mono.just(new IssuerSigningPolicyPort.Decision(IssuerSigningProfileFixtures.POLICY_ID,
                                    approvedRevision.equals(candidate.revision())));
                        }
                        default -> throw new AssertionError(policyCondition);
                    };
                }, IssuerSigningProfileFixtures.CLOCK);
        var coordinator = new CertificateSigningCoordinator(new BouncyCastleTbsDerEncoder(), adapter, selection,
                new SqliteCertificateSerialNumbers(new SqlitePkiDatabase(scratch), custodyWorker));
        return new CertificateIssuanceUseCase(certificateProfiles, coordinator,
                new BouncyCastleCertificateDerEncoder()).issue(command);
    }

    @When("PKI reopens its state and issues another certificate under the same issuer")
    public void issueAfterReopening() throws Exception {
        assertNull(failure);
        firstIssued = issued;
        issue();
    }

    @When("two independent issuer applications issue certificates concurrently against the same PKI state")
    public void issueConcurrently() throws Exception {
        var certificates = Flux.merge(issuance(), issuance()).collectList().block(Duration.ofSeconds(10));
        assertEquals(2, certificates.size());
        firstIssued = certificates.getFirst();
        issued = certificates.getLast();
    }

    @Given("PKI has reserved its last available serial")
    public void exhaustSerials() throws Exception {
        var database = new SqlitePkiDatabase(scratch);
        new SqliteCertificateSerialNumbers(database, custodyWorker).reserve().block(Duration.ofSeconds(10));
        try (var connection = database.connect(); var command = connection.createStatement()) {
            assertEquals(1, command.executeUpdate("UPDATE certificate_serial_sequence SET last_reserved = 9223372036854775807"));
        }
    }

    @Then("PKI refuses the serial reservation before calling the signing provider")
    public void assertExhaustedSerials() {
        assertInstanceOf(CertificateSerialAllocationException.class, failure);
        providerNotCalled();
    }

    @Then("both certificates verify with the issuer key and have distinct positive serial numbers")
    public void verifyDistinctSerials() throws Exception {
        assertNull(failure);
        var first = decode(firstIssued);
        var second = decode(issued);
        first.verify(first.getPublicKey());
        second.verify(first.getPublicKey());
        assertTrue(first.getSerialNumber().signum() > 0);
        assertTrue(second.getSerialNumber().signum() > 0);
        assertNotEquals(first.getSerialNumber(), second.getSerialNumber());
    }

    private static X509Certificate decode(IssuedCertificateWithDer result) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(result.certificateDer()));
    }

    private final CaId rootId = CaId.fromString("60b72fb6-0638-4e16-91f9-ab559cb88b36");
    private final CaId intermediateId = CaId.fromString("382640ef-6d3e-4e43-801b-f9b9350dbfdc");
    private SqlitePrivateAuthorities stagingAuthorities;
    private SqlitePrivateCertificates stagingCertificates;
    private EnrollPrivateCertificateUseCase enrollment;
    private PrivateCertificateLifecycle lifecycle;
    private RegisteredCertificate enrolled;
    private CertificateProfileId enrolledProfile;
    private String proofRevision;
    private SnakeYamlCertificateProfileAdmissionAdapter stagingProfiles;
    private CertificateId enrolledId;
    private RevocationRecord revokedLeaf;
    private ProvisionPrivateAuthorityUseCase provision;
    private RegisteredAuthority registeredRoot;
    private RegisteredAuthority registeredIntermediate;
    private RegisteredAuthority recoveredRoot;
    private RegisteredAuthority recoveredIntermediate;
    private Command rootCommand;
    private Command intermediateCommand;
    private GeneratedAsymmetricKey intermediateKey;

    @When("the operator provisions a root and one intermediate in the PKI state")
    public void stageAuthorities() throws Exception {
        var audit = new RestrictedLocalKeyAuditOutboxAdapter(scratch.resolve("audit"));
        intermediateKey = assertInstanceOf(GeneratedAsymmetricKey.class, new GenerateKeyUseCase(custody, audit, Clock.systemUTC())
                .generate(new GenerateKeyCommand("pki-issuer-profile-test", KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN), "intermediate-signing-key")));
        reopenAuthorities();
        registeredRoot = provision.provision(rootCommand).block(Duration.ofSeconds(10));
        registeredIntermediate = provision.provision(intermediateCommand).block(Duration.ofSeconds(10));
        assertEquals(2, providerCalls.get());
    }

    @When("the application reopens the PKI state")
    public void reopenAuthorities() throws Exception {
        var database = new SqlitePkiDatabase(scratch);
        stagingAuthorities = new SqlitePrivateAuthorities(database, custodyWorker);
        stagingCertificates = new SqlitePrivateCertificates(database, custodyWorker);
        stagingProfiles = new SnakeYamlCertificateProfileAdmissionAdapter(
                new JacksonCertificateProfileEncoder(), new Sha256CertificateProfileIdentityAdapter());
        var rootDocument = ("""
                subjectTemplate: CN=Issuer Profile Test CA
                publicKeyAlgorithms: [EC_P256]
                validityDays: 180
                keyUsages: [keyCertSign, cRLSign]
                basicConstraints:
                  ca: true
                  pathLength: 1
                """).getBytes(StandardCharsets.UTF_8);
        var childDocument = new String(rootDocument, StandardCharsets.UTF_8)
                .replace(SUBJECT, "CN=Staging Intermediate").replace("pathLength: 1", "pathLength: 0")
                .getBytes(StandardCharsets.UTF_8);
        var rootProfile = new CertificateProfileId(stagingProfiles.admit(rootDocument).profileId().orElseThrow());
        var childProfile = new CertificateProfileId(stagingProfiles.admit(childDocument).profileId().orElseThrow());
        stagingProfiles.addFromYaml(rootDocument);
        stagingProfiles.addFromYaml(childDocument);
        var rootRef = new SigningKeyReference(key.keyHandle().token());
        var childRef = new SigningKeyReference(intermediateKey.keyHandle().token());
        rootCommand = new Command(rootId, Optional.empty(), SUBJECT, rootProfile, rootRef);
        intermediateCommand = new Command(intermediateId, Optional.of(rootId), "CN=Staging Intermediate",
                childProfile, childRef);
        var catalog = new SnakeYamlIssuerSigningProfileCatalog(Map.of(rootRef, issuerYaml, childRef, issuerYaml));
        var selection = new SelectIssuerSigningProfileUseCase(catalog, (ref, operation, profile, instant) ->
                Mono.just(new IssuerSigningPolicyPort.Decision(IssuerSigningProfileFixtures.POLICY_ID,
                        issuerRevision.equals(profile.revision()))), IssuerSigningProfileFixtures.CLOCK);
        var signer = new KmsIssuerContentSigningAdapter(new StrictUtf8KeyHandleAdmissionAdapter(), signing, custodyWorker);
        var stagingCoordinator = new CertificateSigningCoordinator(new BouncyCastleTbsDerEncoder(), signer, selection,
                new SqliteCertificateSerialNumbers(database, custodyWorker));
        var publicKeys = Map.of(rootRef, key.subjectPublicKeyInfo(), childRef, intermediateKey.subjectPublicKeyInfo());
        provision = new ProvisionPrivateAuthorityUseCase(stagingAuthorities, stagingProfiles,
                ref -> Mono.justOrEmpty(publicKeys.get(ref)), stagingCoordinator, new BouncyCastleCertificateDerEncoder(),
                IssuerSigningProfileFixtures.CLOCK);
        byte[] proofYaml = Files.readAllBytes(Path.of("../config/profiles/x509/csr-proof/ecdsa-sha256.yaml"));
        var proofs = new SnakeYamlCsrProofProfiles(Optional.of(proofYaml));
        proofRevision = proofs.selected().orElseThrow().revision();
        enrolledProfile = new CertificateProfileId(stagingProfiles.admit(leafProfile()).profileId().orElseThrow());
        stagingProfiles.addFromYaml(leafProfile());
        enrollment = new EnrollPrivateCertificateUseCase(stagingAuthorities, stagingCertificates, stagingProfiles,
                new JcaCsrParserAdapter(), new ValidateCsrUseCase(proofs, new JcaCsrValidatorAdapter()),
                new JcaSubjectPublicKeyProfileReader(), stagingCoordinator, new BouncyCastleCertificateDerEncoder(),
                IssuerSigningProfileFixtures.CLOCK, custodyWorker);
        lifecycle = new PrivateCertificateLifecycle(stagingAuthorities, stagingCertificates, selection,
                new BouncyCastleCrlDocumentEncoderAdapter(custodyWorker), signer, IssuerSigningProfileFixtures.CLOCK, 100);
    }

    @Then("PKI recovers the same authority identities, certificates and signing references")
    public void recoverAuthorityFacts() {
        recoveredRoot = stagingAuthorities.find(rootId).block(Duration.ofSeconds(10));
        recoveredIntermediate = stagingAuthorities.find(intermediateId).block(Duration.ofSeconds(10));
        assertAuthority(registeredRoot, recoveredRoot);
        assertAuthority(registeredIntermediate, recoveredIntermediate);
        assertEquals(rootId, recoveredIntermediate.authority().parentCaId());
        assertEquals(rootId, recoveredIntermediate.certificateId().issuer());
        assertNotEquals(recoveredRoot.certificateId(), recoveredIntermediate.certificateId());
    }

    @Then("the intermediate certificate verifies against the recovered root")
    public void verifyRecoveredIntermediate() throws Exception {
        var certificates = CertificateFactory.getInstance("X.509");
        var root = (X509Certificate) certificates.generateCertificate(new ByteArrayInputStream(recoveredRoot.certificateDer()));
        var child = (X509Certificate) certificates.generateCertificate(
                new ByteArrayInputStream(recoveredIntermediate.certificateDer()));
        root.verify(root.getPublicKey());
        child.verify(root.getPublicKey());
        assertArrayEquals(intermediateKey.subjectPublicKeyInfo(), child.getPublicKey().getEncoded());
        assertEquals(0, child.getBasicConstraints());
    }

    @Then("repeated provisioning returns the exact certificates without signing again")
    public void repeatProvisioning() {
        assertAuthority(registeredRoot, provision.provision(rootCommand).block(Duration.ofSeconds(10)));
        assertAuthority(registeredIntermediate, provision.provision(intermediateCommand).block(Duration.ofSeconds(10)));
        assertEquals(2, providerCalls.get());
    }

    @Then("a changed enrollment cannot replace the registered CA identity")
    public void refuseAuthorityReplacement() {
        var changed = new Command(rootId, Optional.empty(), "CN=Different root", rootCommand.profile(),
                rootCommand.signingKey());
        var refused = assertThrows(PrivateAuthorityException.class,
                () -> provision.provision(changed).block(Duration.ofSeconds(10)));
        assertEquals(PrivateAuthorityException.Reason.CONFLICT, refused.reason());
        assertAuthority(registeredRoot, stagingAuthorities.find(rootId).block(Duration.ofSeconds(10)));
        assertEquals(2, providerCalls.get());
    }

    @When("the operator enrolls a PKCS#10 CSR under the intermediate")
    public void enrollLeaf() throws Exception {
        enrolled = enrollment.enroll(intermediateId, enrolledProfile, newCsr(256)).block(Duration.ofSeconds(10));
        assertNotNull(enrolled);
        enrolledId = enrolled.id();
        assertEquals(intermediateId, enrolledId.issuer());
        assertEquals(proofRevision, enrolled.csrProofRevision());
        assertEquals(3, providerCalls.get());
    }

    @When("the operator submits a CSR with a modified proof and a CSR with a different curve")
    public void rejectUnadmittedCsr() throws Exception {
        byte[] tampered = newCsr(256);
        tampered[tampered.length - 1] ^= 1;
        for (byte[] csr : List.of(tampered, newCsr(384))) {
            var refusal = assertThrows(PrivateCertificateException.class,
                    () -> enrollment.enroll(intermediateId, enrolledProfile, csr).block(Duration.ofSeconds(10)));
            assertEquals(PrivateCertificateException.Reason.CSR_REJECTED, refusal.reason());
        }
        assertEquals(2, providerCalls.get());
    }

    private static byte[] leafProfile() {
        return """
                subjectTemplate: CN=Staging Client
                publicKeyAlgorithms: [EC_P256]
                validityDays: 2
                keyUsages: [digitalSignature]
                extendedKeyUsages: [clientAuth]
                basicConstraints:
                  ca: false
                """.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] newCsr(int keySize) throws Exception {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(keySize);
        var keyPair = generator.generateKeyPair();
        var request = new JcaPKCS10CertificationRequestBuilder(new X500Principal("CN=Staging Client"), keyPair.getPublic());
        return request.build(new JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.getPrivate())).getEncoded();
    }

    @When("the operator revokes the enrolled certificate for key compromise")
    public void revokeLeaf() {
        revokedLeaf = lifecycle.revoke(enrolledId, RevocationReason.KEY_COMPROMISE).block(Duration.ofSeconds(10));
        assertNotNull(revokedLeaf);
    }

    @Then("PKI recovers a valid chain and a signed CRL containing the enrolled certificate")
    public void recoverLeafAndRevocation() throws Exception {
        var restored = stagingCertificates.find(enrolledId).block(Duration.ofSeconds(10));
        assertNotNull(restored);
        assertEquals(enrolled.id(), restored.id());
        assertEquals(enrolled.certificateProfile(), restored.certificateProfile());
        assertEquals(enrolled.csrProofRevision(), restored.csrProofRevision());
        assertEquals(enrolled.signingSelection(), restored.signingSelection());
        assertArrayEquals(enrolled.certificateDer(), restored.certificateDer());

        var chain = lifecycle.chain(enrolledId).block(Duration.ofSeconds(10));
        assertNotNull(chain);
        assertEquals(3, chain.size());
        var factory = CertificateFactory.getInstance("X.509");
        var leaf = (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(chain.get(0)));
        var issuer = (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(chain.get(1)));
        var root = (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(chain.get(2)));
        var parameters = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
        parameters.setDate(Date.from(IssuerSigningProfileFixtures.EVALUATION_TIME));
        parameters.setRevocationEnabled(false);
        CertPathValidator.getInstance("PKIX").validate(factory.generateCertPath(List.of(leaf, issuer)), parameters);
        assertEquals(enrolledId.serial(), leaf.getSerialNumber());
        assertEquals(List.of("1.3.6.1.5.5.7.3.2"), leaf.getExtendedKeyUsage());

        var result = assertInstanceOf(GenerateCrlResult.Success.class,
                lifecycle.crl(intermediateId).block(Duration.ofSeconds(10)));
        var crl = (X509CRL) factory.generateCRL(new ByteArrayInputStream(result.document().derBytes()));
        crl.verify(issuer.getPublicKey());
        assertEquals(issuer.getSubjectX500Principal(), crl.getIssuerX500Principal());
        var entry = crl.getRevokedCertificate(leaf);
        assertNotNull(entry);
        assertEquals(CRLReason.KEY_COMPROMISE, entry.getRevocationReason());
        assertEquals(revokedLeaf.revocationDate(), entry.getRevocationDate().toInstant());
        assertEquals(revokedLeaf, lifecycle.revoke(enrolledId, RevocationReason.KEY_COMPROMISE)
                .block(Duration.ofSeconds(10)));
        assertEquals(revokedLeaf, stagingCertificates.revoke(new RevocationRecord(enrolledId,
                revokedLeaf.revocationDate().plusSeconds(120), RevocationReason.KEY_COMPROMISE))
                .block(Duration.ofSeconds(10)));
        var refusal = assertThrows(PrivateCertificateException.class, () -> lifecycle
                .revoke(enrolledId, RevocationReason.SUPERSEDED).block(Duration.ofSeconds(10)));
        assertEquals(PrivateCertificateException.Reason.CONFLICT, refusal.reason());
        assertEquals(4, providerCalls.get());
    }

    private static void assertAuthority(RegisteredAuthority expected, RegisteredAuthority actual) {
        assertNotNull(actual);
        assertEquals(expected.authority().id(), actual.authority().id());
        assertEquals(CaStatus.ACTIVE, actual.authority().status());
        assertEquals(expected.signingKey(), actual.signingKey());
        assertEquals(expected.certificateId(), actual.certificateId());
        assertEquals(expected.signingSelection(), actual.signingSelection());
        assertArrayEquals(expected.certificateDer(), actual.certificateDer());
    }

    @Then("issuance rejects the missing YAML issuer profile")
    @Then("the operation is rejected with a reason identifying the invalid selection")
    public void profileRejected() {
        assertNull(issued);
        var rejection = assertInstanceOf(IssuerSigningProfileException.class, failure);
        assertEquals(expectedRefusal, rejection.reason());
    }

    @Then("the signing provider has not been called")
    @Then("no signing provider is invoked and no certificate is issued")
    public void providerNotCalled() {
        assertEquals(0, providerCalls.get());
        assertNull(issued);
    }

    @Then("the certificate carries the algorithm identifier and parameters selected by the profile")
    public void suiteEncoded() throws Exception {
        assertNull(failure, () -> String.valueOf(failure));
        assertNotNull(issued);
        var holder = new X509CertificateHolder(issued.certificateDer());
        assertEquals(X9ObjectIdentifiers.ecdsa_with_SHA256, holder.getSignatureAlgorithm().getAlgorithm());
        assertNull(holder.getSignatureAlgorithm().getParameters());
        assertEquals(holder.getSignatureAlgorithm(), holder.toASN1Structure().getTBSCertificate().getSignature());
    }

    @Then("the certificate signature verifies against the actual issuing CA public key")
    public void verifySignature() throws Exception {
        var certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(issued.certificateDer()));
        assertArrayEquals(key.subjectPublicKeyInfo(), certificate.getPublicKey().getEncoded());
        certificate.verify(certificate.getPublicKey());
        assertEquals(1, providerCalls.get());
    }

    @Then("the issuance evidence identifies the exact profile used")
    public void issuedWithExactProfile() throws Exception {
        String expected = "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(issuerYaml));
        assertEquals(expected, issued.issuerSigningProfile().revision());
        assertEquals(key.keyHandle().token(), issued.certificate().caKeyReference().value());
    }

    @Then("the issuance receipt identifies the active deployment policy and evaluation time")
    public void issuedUnderExactPolicy() {
        assertEquals(IssuerSigningProfileFixtures.POLICY_ID, issued.issuerSigningSelection().policyId());
        assertEquals(IssuerSigningProfileFixtures.EVALUATION_TIME, issued.issuerSigningSelection().evaluatedAt());
    }

    private void prepareManagedKey() throws Exception {
        scratch = Files.createTempDirectory("issuer-profile-");
        custodyWorker = Schedulers.newBoundedElastic(2, 8, "issuer-profile-custody");
        custody = PlainFileKeyStoreAdapter.selected(new PlainFileKeyStoreConfiguration(scratch.resolve("custody"),
                true, PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow()));
        var audit = new RestrictedLocalKeyAuditOutboxAdapter(scratch.resolve("audit"));
        key = assertInstanceOf(GeneratedAsymmetricKey.class, new GenerateKeyUseCase(custody, audit, Clock.systemUTC())
                .generate(new GenerateKeyCommand("pki-issuer-profile-test", KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN), "issuer-profile-key")));
        var provider = new JcaContentSigningAdapter(custody);
        signing = new SignContentUseCase(custody, (handle, algorithm, content) -> {
            providerCalls.incrementAndGet();
            return provider.signContent(handle, algorithm, content);
        });
    }

    @After
    public void cleanup() throws Exception {
        if (custodyWorker != null) custodyWorker.dispose();
        if (scratch != null) {
            try (var files = Files.walk(scratch)) {
                for (var file : files.sorted(Comparator.reverseOrder()).toList()) Files.delete(file);
            }
        }
    }
}
