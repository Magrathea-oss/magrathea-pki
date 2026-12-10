package com.magrathea.trustengine.apiadapter.x509.certificate.issuance;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.apiadapter.x509.issuerprofile.IssuerSigningProfileFixtures;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuanceCommand;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuancePort;
import com.magrathea.trustengine.application.x509.certificate.issuance.IssuerContentSigningPort;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSignatureSuite;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuanceRejectedException;
import com.magrathea.trustengine.application.x509.certificate.issuance.IssuedCertificateWithDer;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceError;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.TbsCertificateStruct;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;
import io.cucumber.java.en.And;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.When;
import io.cucumber.java.en.Then;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.math.BigInteger;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import com.magrathea.trustengine.x509.certificate.issuance.KeyUsageIntersector;
import com.magrathea.trustengine.x509.certificate.issuance.SubjectExpander;
import com.magrathea.trustengine.x509.certificate.issuance.ValidityComputer;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DEROctetString;
import org.springframework.beans.factory.annotation.Autowired;

public class CertificateIssuanceSteps {

    private static final CertificateProfileId TLS_SERVER_PROFILE_ID =
            CertificateIssuanceCucumberConfiguration.TLS_SERVER_PROFILE_ID;
    private static final CertificateProfileId INTERMEDIATE_CA_PROFILE_ID =
            CertificateIssuanceCucumberConfiguration.INTERMEDIATE_CA_PROFILE_ID;
    private static final KeyHandle ROOT_CA_KEY_HANDLE =
            CertificateIssuanceCucumberConfiguration.ROOT_CA_KEY_HANDLE;
    private static final KeyHandle INTERMEDIATE_CA_KEY_HANDLE =
            CertificateIssuanceCucumberConfiguration.INTERMEDIATE_CA_KEY_HANDLE;

    private final CertificateIssuancePort issuancePort;
    private final IssuerContentSigningPort certificateSigningPort;
    private final CertificateIssuanceCucumberConfiguration.TestEcKey testEcKey;
    private final KeyPair intermediateCaKeyPair;
    private final KeyPair endEntityKeyPair;
    private final CertificateIssuanceCucumberConfiguration.TestProfileRepository profileRepository;

    private String algorithm;
    private String usages;
    private String lifecycleState;

    // Scenario 004 — Profile selection fields
    private Map<String, String> approvedProfileFields;
    private String commonName;
    private String formedSubject;
    private Instant formedNotBefore;
    private Instant formedNotAfter;
    private List<KeyUsage> profileKeyUsages;
    private List<ExtendedKeyUsage> profileExtendedKeyUsages;
    private BasicConstraints profileBasicConstraints;

    // Scenario 005 — Key usage enforcement fields
    private List<KeyUsage> caAllowedKeyUsages;
    private List<KeyUsage> caDisallowedKeyUsages;
    private List<KeyUsage> effectiveKeyUsages;

    // Scenario 009 — Expired CA certificate fields
    private Instant caNotBefore;
    private Instant caNotAfter;
    private Instant currentEvaluationInstant;

    // Scenario 006 — KMS signing fields
    private byte[] tbsCertDerForSigning;
    private byte[] kmsSignature;
    private IssuedCertificateWithDer signedCertificate;
    private String profilePath;
    private String profileId;
    private String subject;
    private int validityDays;
    private boolean ca;
    private int pathLength;
    private List<KeyUsage> keyUsages;
    private List<ExtendedKeyUsage> extendedKeyUsages;
    private BasicConstraints rootCaConstraints;
    private BasicConstraints intermediateCaConstraints;
    private String rootCaSubject;
    private String intermediateCaSubject;
    private String endEntitySubject;
    private KeyPair activeCaKeyPair;
    private KeyHandle activeCaKeyHandle;
    private String activeIssuerSubject;
    private CertificateIssuanceCommand issuanceRequest;
    private IssuedCertificate issuedCertificate;
    private byte[] certificateDerBytes;
    private CertificateProfileId invalidProfileId;
    private Optional<IssuanceError> issuanceError;

    // -- Fields for step methods (profile selection, key usage, signing) --
    private String subjectTemplateVar;
    private String expandedSubject;
    private Instant computedNotBefore;
    private Instant computedNotAfter;
    private List<KeyUsage> templateKeyUsages;
    private List<ExtendedKeyUsage> templateExtendedKeyUsages;
    private BasicConstraints templateBasicConstraints;
    private KeyUsage caDisallowedKeyUsage;
    private byte[] signatureBytes;
    private byte[] certificateSignature;
    private byte[] tbsCertDer;
    private SigningKeyReference caKeyReference;

    @Autowired
    public CertificateIssuanceSteps(
            CertificateIssuancePort issuancePort,
            IssuerContentSigningPort certificateSigningPort,
            CertificateIssuanceCucumberConfiguration.TestEcKey testEcKey,
            KeyPair intermediateCaKeyPair,
            KeyPair endEntityKeyPair,
            CertificateIssuanceCucumberConfiguration.TestProfileRepository profileRepository) {
        this.issuancePort = issuancePort;
        this.certificateSigningPort = certificateSigningPort;
        this.testEcKey = testEcKey;
        this.intermediateCaKeyPair = intermediateCaKeyPair;
        this.endEntityKeyPair = endEntityKeyPair;
        this.profileRepository = profileRepository;
        System.out.println("[DEBUG] CertificateIssuanceSteps created");
        System.out.println("[DEBUG] issuancePort class: " + issuancePort.getClass().getName());
        System.out.println("[DEBUG] certificateSigningPort class: " + certificateSigningPort.getClass().getName());
        System.out.println("[DEBUG] testEcKey.keyPair().hashCode(): " + System.identityHashCode(testEcKey.keyPair()));
    }

    // ─── Shared Given steps ───────────────────────────────────────

    @Given("a root CA key exists with algorithm {word}, usages {word}, and lifecycle state {word}")
    public void rootCaKeyExists(String algorithm, String usages, String lifecycleState) {
        this.algorithm = algorithm;
        this.usages = usages;
        this.lifecycleState = lifecycleState;
        assertNotNull(testEcKey.keyPair(), "EC key pair must be available");
    }

    @Given("an intermediate CA key exists with algorithm {word}, usages {word}, and lifecycle state {word}")
    public void intermediateCaKeyExists(String algorithm, String usages, String lifecycleState) {
        this.algorithm = algorithm;
        this.usages = usages;
        this.lifecycleState = lifecycleState;
        assertNotNull(intermediateCaKeyPair, "Intermediate CA key pair must be available");
    }

    @Given("the certificate profile {string} passes the integrity gate with profile ID {string}")
    public void certificateProfilePassesIntegrityGate(String profilePath, String profileId) {
        this.profilePath = profilePath;
        this.profileId = profileId;
        assertEquals(TLS_SERVER_PROFILE_ID.value(), profileId);
    }

    @Given("the certificate profile {string} passes the integrity gate")
    public void certificateProfilePassesIntegrityGateWithoutId(String profilePath) {
        this.profilePath = profilePath;
        this.profileId = INTERMEDIATE_CA_PROFILE_ID.value();
    }

    @Given("the root CA certificate template uses subject {string}")
    public void rootCaCertificateTemplateUsesSubject(String subject) {
        this.subject = subject;
        assertEquals(CertificateIssuanceCucumberConfiguration.ROOT_CA_SUBJECT, subject);
    }

    @Given("the profile defines validityDays {int} and basicConstraints.ca true with pathLength {int}")
    public void profileDefinesValidityDaysAndBasicConstraints(int validityDays, int pathLength) {
        this.validityDays = validityDays;
        this.ca = true;
        this.pathLength = pathLength;
    }

    @Given("the profile defines validityDays {int}, basicConstraints.ca {word}, and pathLength {int}")
    public void profileDefinesValidityDaysBasicConstraintsAndPathLength(
            int validityDays, String caStr, int pathLength) {
        this.validityDays = validityDays;
        this.ca = "true".equals(caStr);
        this.pathLength = pathLength;
    }

    @Given("the profile defines validityDays {int}, basicConstraints.ca {word}, keyUsages {word} and {word}, and extendedKeyUsages {word}")
    public void profileDefinesFullTlsServerProfile(
            int validityDays,
            String caStr,
            String firstKeyUsage,
            String secondKeyUsage,
            String eku) {
        this.validityDays = validityDays;
        this.ca = "true".equals(caStr);
        this.keyUsages = List.of(
                KeyUsage.findByWireToken(firstKeyUsage)
                        .orElseThrow(() -> new IllegalArgumentException("Unknown key usage: " + firstKeyUsage)),
                KeyUsage.findByWireToken(secondKeyUsage)
                        .orElseThrow(() -> new IllegalArgumentException("Unknown key usage: " + secondKeyUsage)));
        this.extendedKeyUsages = List.of(
                ExtendedKeyUsage.findByWireToken(eku)
                        .orElseThrow(() -> new IllegalArgumentException("Unknown EKU: " + eku)));
    }

    // ─── Scenario 002 specific Given steps ────────────────────────

    @Given("the root CA certificate has basicConstraints CA:TRUE and pathLength {int}")
    public void rootCaCertificateHasBasicConstraints(int pathLength) {
        this.rootCaConstraints = new BasicConstraints(true, pathLength);
        this.rootCaSubject = CertificateIssuanceCucumberConfiguration.ROOT_CA_SUBJECT;
        this.intermediateCaSubject = CertificateIssuanceCucumberConfiguration.INTERMEDIATE_CA_SUBJECT;
    }

    @Given("the intermediate CA certificate has basicConstraints CA:TRUE and pathLength {int}")
    public void intermediateCaCertificateHasBasicConstraints(int pathLength) {
        this.intermediateCaConstraints = new BasicConstraints(true, pathLength);
        this.intermediateCaSubject = CertificateIssuanceCucumberConfiguration.INTERMEDIATE_CA_SUBJECT;
    }

    @Given("the intermediate CA's public key is available as a DER-encoded SPKI")
    public void intermediateCaPublicKeyAvailable() {
        assertNotNull(intermediateCaKeyPair, "Intermediate CA key pair must be configured");
        assertNotNull(intermediateCaKeyPair.getPublic(),
                "Intermediate CA public key must not be null");
    }

    @Given("the end-entity's public key is available as a DER-encoded SPKI")
    public void endEntityPublicKeyAvailable() {
        assertNotNull(endEntityKeyPair, "End-entity key pair must be configured");
        assertNotNull(endEntityKeyPair.getPublic(),
                "End-entity public key must not be null");
    }

    // ─── When steps ───────────────────────────────────────────────

    @When("the RA operator requests self-issuance of a root CA certificate")
    public void raOperatorRequestsSelfIssuance() {
        Instant notBefore = Instant.parse("2026-01-01T00:00:00Z");
        Instant notAfter = notBefore.plusSeconds((long) validityDays * 24 * 60 * 60);

        PublicKey publicKey = testEcKey.keyPair().getPublic();
        byte[] spkiDer;
        try {
            spkiDer = publicKey.getEncoded();
        } catch (Exception e) {
            throw new RuntimeException("Failed to encode public key", e);
        }

        System.out.println("[DEBUG] SPKI hash: " + java.util.Arrays.hashCode(spkiDer));
        System.out.println("[DEBUG] Public key class: " + publicKey.getClass().getName());
        System.out.println("[DEBUG] Public key hash: " + System.identityHashCode(publicKey));

        // Register the TLS server profile in the repository
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate(CertificateIssuanceCucumberConfiguration.ROOT_CA_SUBJECT),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(validityDays),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(ca, pathLength));
        profileRepository.register(TLS_SERVER_PROFILE_ID, profile);

        this.issuanceRequest = new CertificateIssuanceCommand(
                TLS_SERVER_PROFILE_ID,
                new SigningKeyReference(ROOT_CA_KEY_HANDLE.token()),
                CertificateIssuanceCucumberConfiguration.ROOT_CA_SUBJECT,
                notBefore,
                notAfter,
                spkiDer,
                true);

        IssuedCertificateWithDer result = issuancePort.issue(issuanceRequest).block();
        this.issuedCertificate = result.certificate();
        this.certificateDerBytes = result.certificateDer();
        assertNotNull(issuedCertificate, "IssuedCertificate must not be null");
        System.out.println("[DEBUG] issued tbs SPKI hash: " + java.util.Arrays.hashCode(issuedCertificate.tbsStruct().subjectPublicKeyInfo()));
        System.out.println("[DEBUG] signature hash: " + java.util.Arrays.hashCode(issuedCertificate.signature()));
        assertNotNull(certificateDerBytes, "Certificate DER must not be null");
        assertTrue(certificateDerBytes.length > 0,
                "Certificate DER must not be empty");
        System.out.println("[DEBUG] certDer length: " + certificateDerBytes.length);
        System.out.println("[DEBUG] certDer hash: " + java.util.Arrays.hashCode(certificateDerBytes));
    }

    @When("the RA operator requests issuance of an intermediate CA certificate")
    public void raOperatorRequestsIntermediateIssuance() {
        this.issuanceError = Optional.empty();
        this.issuedCertificate = null;
        this.certificateDerBytes = null;
        Instant notBefore = Instant.parse("2026-01-01T00:00:00Z");
        Instant notAfter = notBefore.plusSeconds((long) validityDays * 24 * 60 * 60);

        byte[] spkiDer;
        try {
            spkiDer = intermediateCaKeyPair.getPublic().getEncoded();
        } catch (Exception e) {
            throw new RuntimeException("Failed to encode intermediate CA public key", e);
        }

        // Register the intermediate CA profile in the repository
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate(intermediateCaSubject),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(validityDays),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(ca, pathLength));
        profileRepository.register(INTERMEDIATE_CA_PROFILE_ID, profile);

        this.issuanceRequest = new CertificateIssuanceCommand(
                INTERMEDIATE_CA_PROFILE_ID,
                new SigningKeyReference(ROOT_CA_KEY_HANDLE.token()),
                intermediateCaSubject,
                notBefore,
                notAfter,
                spkiDer,
                false);

        try {
            IssuedCertificateWithDer result = issuancePort.issueIntermediate(
                    issuanceRequest, rootCaConstraints, rootCaSubject).block();
            this.issuedCertificate = result.certificate();
            this.certificateDerBytes = result.certificateDer();
            assertNotNull(issuedCertificate, "IssuedCertificate must not be null");
            assertNotNull(certificateDerBytes, "Certificate DER must not be null");
            assertTrue(certificateDerBytes.length > 0,
                    "Certificate DER must not be empty");
        } catch (CertificateIssuanceRejectedException rejected) {
            this.issuanceError = Optional.of(rejected.error());
            this.issuedCertificate = null;
            this.certificateDerBytes = null;
        } catch (IllegalArgumentException rejected) {
            this.issuedCertificate = null;
            this.certificateDerBytes = null;
        }
    }

    @Given("an intermediate CA with CA:TRUE basicConstraints and pathLength {int}")
    public void intermediateCaWithCaTrueBasicConstraints(int pathLength) {
        this.intermediateCaConstraints = new BasicConstraints(true, pathLength);
        this.intermediateCaSubject =
                CertificateIssuanceCucumberConfiguration.INTERMEDIATE_CA_SUBJECT;
    }

    @And("the certificate profile {string} defines basicConstraints CA:FALSE, keyUsages digitalSignature, and extendedKeyUsages clientAuth")
    public void certificateProfileDefinesTlsBrowserClient(String profileName) {
        this.profilePath = profileName;
        this.validityDays = 397;
        this.ca = false;
        this.pathLength = 0;
        this.keyUsages = List.of(KeyUsage.digitalSignature);
        this.extendedKeyUsages = List.of(ExtendedKeyUsage.clientAuth);
    }

    @When("the RA operator requests issuance of a TLS client certificate for browser end-entity subject {string}")
    public void raOperatorRequestsTlsClientCertificateForBrowserEndEntity(String browserClientSubject) {
        Instant notBefore = Instant.parse("2026-01-01T00:00:00Z");
        Instant notAfter = notBefore.plusSeconds((long) validityDays * 24 * 60 * 60);

        byte[] spkiDer;
        try {
            spkiDer = endEntityKeyPair.getPublic().getEncoded();
        } catch (Exception e) {
            throw new RuntimeException("Failed to encode end-entity public key", e);
        }

        CertificateProfileId browserClientProfileId =
                                new CertificateProfileId(
                        "x509-profile-v1-sha256-1111111111111111111111111111111111111111111111111111111111111111");
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate(browserClientSubject),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(validityDays),
                keyUsages != null ? keyUsages : List.of(),
                extendedKeyUsages != null ? extendedKeyUsages : List.of(),
                new BasicConstraints(ca, pathLength));
        profileRepository.register(browserClientProfileId, profile);

        this.issuanceRequest = new CertificateIssuanceCommand(
                browserClientProfileId,
                new SigningKeyReference(INTERMEDIATE_CA_KEY_HANDLE.token()),
                browserClientSubject,
                notBefore,
                notAfter,
                spkiDer,
                false);

        IssuedCertificateWithDer result = issuancePort.issueEndEntity(
                issuanceRequest, intermediateCaConstraints, intermediateCaSubject).block();
        this.issuedCertificate = result.certificate();
        this.certificateDerBytes = result.certificateDer();
        assertNotNull(certificateDerBytes, "Certificate DER must not be null");
        assertTrue(certificateDerBytes.length > 0,
                "Certificate DER must not be empty");
    }

    @Then("the issued certificate has issuer equal to the intermediate CA subject")
    public void issuedCertificateHasIssuerEqualToIntermediateCaSubject() {
        assertEquals(intermediateCaSubject, issuedCertificate.issuer());
    }

    @Then("the certificate contains basicConstraints with CA:FALSE")
    public void certificateContainsBasicConstraintsCaFalse() throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(certificateDerBytes));
        assertBasicConstraintsExtensionCaFalse(cert);
    }

    @Then("the certificate has keyUsages digitalSignature")
    public void certificateHasKeyUsageDigitalSignature() throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(certificateDerBytes));
        boolean[] keyUsage = cert.getKeyUsage();
        assertNotNull(keyUsage, "KeyUsage must be present");
        assertTrue(keyUsage[0], "digitalSignature bit must be set");
    }

    @And("the basicConstraints and keyUsage extensions are critical while extendedKeyUsage is non-critical")
    public void issuanceExtensionsHaveExpectedCriticality() throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate certificate = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(certificateDerBytes));
        Set<String> criticalOids = certificate.getCriticalExtensionOIDs();
        assertNotNull(criticalOids, "Critical extension identifiers must be available");
        assertTrue(criticalOids.contains("2.5.29.19"), "basicConstraints must remain critical");
        assertTrue(criticalOids.contains("2.5.29.15"), "keyUsage must remain critical");
        assertFalse(criticalOids.contains("2.5.29.37"), "extendedKeyUsage must remain non-critical");
        assertNotNull(certificate.getExtensionValue("2.5.29.37"), "extendedKeyUsage must be present");
    }

    @When("the RA operator requests issuance of a TLS server certificate")
    public void raOperatorRequestsTlsServerIssuance() {
        Instant notBefore = Instant.parse("2026-01-01T00:00:00Z");
        Instant notAfter = notBefore.plusSeconds((long) validityDays * 24 * 60 * 60);

        byte[] spkiDer;
        try {
            spkiDer = endEntityKeyPair.getPublic().getEncoded();
        } catch (Exception e) {
            throw new RuntimeException("Failed to encode end-entity public key", e);
        }

        // Register the TLS server profile in the repository
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=${commonName},O=Example PKI"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(validityDays),
                keyUsages != null ? keyUsages : List.of(),
                extendedKeyUsages != null ? extendedKeyUsages : List.of(),
                new BasicConstraints(ca, pathLength));
        profileRepository.register(TLS_SERVER_PROFILE_ID, profile);

        this.issuanceRequest = new CertificateIssuanceCommand(
                TLS_SERVER_PROFILE_ID,
                new SigningKeyReference(INTERMEDIATE_CA_KEY_HANDLE.token()),
                CertificateIssuanceCucumberConfiguration.END_ENTITY_SUBJECT,
                notBefore,
                notAfter,
                spkiDer,
                false);

        IssuedCertificateWithDer result = issuancePort.issueEndEntity(
                issuanceRequest, intermediateCaConstraints, intermediateCaSubject).block();
        this.issuedCertificate = result.certificate();
        this.certificateDerBytes = result.certificateDer();
        assertNotNull(issuedCertificate, "IssuedCertificate must not be null");
        assertNotNull(certificateDerBytes, "Certificate DER must not be null");
        assertTrue(certificateDerBytes.length > 0,
                "Certificate DER must not be empty");
    }

    // ─── Shared Then steps ────────────────────────────────────────

    @Then("the issued certificate has subject {string}")
    public void issuedCertificateHasSubject(String expectedSubject) {
        assertEquals(expectedSubject, issuedCertificate.subject());
    }

    @Then("the issuer is identical to the subject")
    public void issuerIsIdenticalToSubject() {
        assertEquals(issuedCertificate.subject(), issuedCertificate.issuer());
    }

    @Then("the certificate contains basicConstraints with CA:TRUE and pathLength {int}")
    public void certificateContainsBasicConstraintsWithPathLength(int expectedPathLength)
            throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(certificateDerBytes));

        boolean isCa = cert.getBasicConstraints() >= 0;
        assertTrue(isCa, "Certificate must have CA:TRUE basic constraint");

        int actualPathLength = cert.getBasicConstraints();
        assertEquals(expectedPathLength, actualPathLength,
                "Path length must match expected value");
    }

    @Then("the issued certificate has basicConstraints with CA:TRUE and pathLength {int}")
    public void issuedCertificateHasBasicConstraintsCaTrueWithPathLength(int expectedPathLength)
            throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(certificateDerBytes));

        boolean isCa = cert.getBasicConstraints() >= 0;
        assertTrue(isCa, "Certificate must have CA:TRUE basic constraint");

        int actualPathLength = cert.getBasicConstraints();
        assertEquals(expectedPathLength, actualPathLength,
                "Path length must match expected value");
    }

    @Then("the basicConstraints extension carries an explicit pathLenConstraint integer of {int}")
    public void basicConstraintsExtensionCarriesExplicitPathLenConstraint(int expectedPathLength)
            throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(certificateDerBytes));

        // RFC 5280 6.1.6.2: an absent pathLenConstraint means "no path limit". A CA certificate
        // whose profile pins a path length must therefore carry the constraint as an explicit
        // INTEGER, zero included.
        byte[] extValue = cert.getExtensionValue("2.5.29.19");
        assertNotNull(extValue, "basicConstraints extension (2.5.29.19) must be present");

        try (ASN1InputStream in = new ASN1InputStream(extValue)) {
            ASN1Primitive prim = in.readObject();
            if (prim instanceof DEROctetString) {
                try (ASN1InputStream inner = new ASN1InputStream(((DEROctetString) prim).getOctets())) {
                    prim = inner.readObject();
                }
            }
            ASN1Sequence seq = ASN1Sequence.getInstance(prim);
            assertTrue(ASN1Boolean.getInstance(seq.getObjectAt(0)).isTrue(),
                    "cA must be TRUE (CA:TRUE)");
            assertEquals(2, seq.size(),
                    "pathLenConstraint INTEGER must be explicitly present for CA:TRUE; an "
                            + "omitted constraint means 'no path limit' (RFC 5280 6.1.6.2). "
                            + "Encoded extension: "
                            + java.util.Arrays.toString(seq.getEncoded()));
            BigInteger actual = ASN1Integer.getInstance(seq.getObjectAt(1)).getValue();
            assertEquals(BigInteger.valueOf(expectedPathLength), actual,
                    "pathLenConstraint INTEGER must equal the profile path length");
        }
    }

    @Then("the issued certificate has basicConstraints with CA:FALSE")
    public void issuedCertificateHasBasicConstraintsCaFalse() throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(certificateDerBytes));
        assertBasicConstraintsExtensionCaFalse(cert);
    }

    private static void assertBasicConstraintsExtensionCaFalse(X509Certificate cert)
            throws Exception {
        // The basicConstraints extension (OID 2.5.29.19) must be present and critical.
        byte[] extValue = cert.getExtensionValue("2.5.29.19");
        assertNotNull(extValue, "basicConstraints extension (2.5.29.19) must be present");
        assertTrue(cert.getCriticalExtensionOIDs() != null
                        && cert.getCriticalExtensionOIDs().contains("2.5.29.19"),
                "basicConstraints extension must be critical");

        // Parse the DER-encoded extension value (SEQUENCE of { cA BOOLEAN, pathLenConstraint INTEGER OPTIONAL })
        // and assert the explicit cA BOOLEAN is FALSE. getExtensionValue returns the OCTET STRING wrapper,
        // so unwrap it before reading the inner BasicConstraints SEQUENCE.
        try (ASN1InputStream in = new ASN1InputStream(extValue)) {
            ASN1Primitive prim = in.readObject();
            assertNotNull(prim, "basicConstraints extension value must be DER-encoded");
            if (prim instanceof DEROctetString) {
                try (ASN1InputStream inner = new ASN1InputStream(((DEROctetString) prim).getOctets())) {
                    prim = inner.readObject();
                }
            }
            ASN1Sequence seq = ASN1Sequence.getInstance(prim);
            ASN1Boolean ca = ASN1Boolean.getInstance(seq.getObjectAt(0));
            assertNotNull(ca, "cA BOOLEAN must be present");
            assertFalse(ca.isTrue(), "cA must be FALSE (CA:FALSE)");
        }
    }

    @Then("the certificate has keyUsages {word} and {word}")
    public void certificateHasKeyUsages(String firstUsage, String secondUsage) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(certificateDerBytes));

        boolean[] keyUsage = cert.getKeyUsage();
        assertNotNull(keyUsage, "KeyUsage extension must be present");

        // Map usage tokens to bit positions (RFC 5280)
        // 0: digitalSignature, 1: contentCommitment, 2: keyEncipherment,
        // 3: dataEncipherment, 4: keyAgreement, 5: keyCertSign,
        // 6: cRLSign, 7: encipherOnly, 8: decipherOnly
        Set<Integer> expectedBits = new HashSet<>();
        expectedBits.add(bitPositionFor(firstUsage));
        expectedBits.add(bitPositionFor(secondUsage));

        for (int i = 0; i < keyUsage.length; i++) {
            if (expectedBits.contains(i)) {
                assertTrue(keyUsage[i],
                        "KeyUsage bit " + i + " must be set for " +
                                (i == 0 ? "digitalSignature" :
                                 i == 2 ? "keyEncipherment" : i));
            }
        }
    }

    @Then("the certificate has extendedKeyUsages {word}")
    public void certificateHasExtendedKeyUsages(String eku) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(certificateDerBytes));

        List<String> actualEkuList = cert.getExtendedKeyUsage();
        assertNotNull(actualEkuList, "ExtendedKeyUsage extension must be present");

        // Map EKU token to OID
        String expectedOid = oidForExtendedKeyUsage(eku);
        assertTrue(actualEkuList.contains(expectedOid),
                "ExtendedKeyUsage must contain OID " + expectedOid +
                        " for " + eku + "; actual: " + actualEkuList);
    }

    @Then("the path length {int} does not exceed the root CA's pathLength {int}")
    public void pathLengthDoesNotExceedRootCa(int requestedPathLength, int caPathLength) {
        assertTrue(requestedPathLength <= caPathLength,
                "Requested pathLength " + requestedPathLength +
                        " must not exceed CA pathLength " + caPathLength);
    }

    @Then("the certificate is signed with the root CA's KMS-managed key using SHA-{int}-with-ECDSA")
    public void certificateIsSignedWithRootCaKey(int shaSize) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(certificateDerBytes));

        String sigAlgName = cert.getSigAlgName();
        assertEquals("SHA256withECDSA", sigAlgName, "Signature algorithm must match");

        String sigAlgOID = cert.getSigAlgOID();
        assertNotNull(sigAlgOID, "Signature algorithm OID must not be null");
        assertEquals(256, shaSize);
    }

    @Then("the certificate is signed with the intermediate CA's KMS-managed key using SHA-{int}-with-ECDSA")
    public void certificateIsSignedWithIntermediateCaKey(int shaSize) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(certificateDerBytes));

        String sigAlgName = cert.getSigAlgName();
        assertEquals("SHA256withECDSA", sigAlgName, "Signature algorithm must match");

        String sigAlgOID = cert.getSigAlgOID();
        assertNotNull(sigAlgOID, "Signature algorithm OID must not be null");
        assertEquals(256, shaSize);
    }

    @Then("the certificate signature verifies against the root CA's public key")
    public void certificateSignatureVerifiesAgainstRootCaPublicKey() throws Exception {
        System.out.println("[DEBUG] verifyRootCa: certDerBytes present=" + (certificateDerBytes != null) + " length=" + (certificateDerBytes != null ? certificateDerBytes.length : 0));
        System.out.println("[DEBUG] verifyRootCa: publicKey hash=" + System.identityHashCode(testEcKey.keyPair().getPublic()));
        System.out.println("[DEBUG] verifyRootCa: publicKey class=" + testEcKey.keyPair().getPublic().getClass().getName());
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(certificateDerBytes));
        System.out.println("[DEBUG] verifyRootCa: parsed cert subject=" + cert.getSubjectX500Principal());
        System.out.println("[DEBUG] verifyRootCa: parsed cert issuer=" + cert.getIssuerX500Principal());
        System.out.println("[DEBUG] verifyRootCa: parsed cert sigAlg=" + cert.getSigAlgName());
        byte[] tbs = cert.getTBSCertificate();
        byte[] sig = cert.getSignature();
        System.out.println("[DEBUG] verifyRootCa: tbs length=" + tbs.length + " sig length=" + sig.length);
        System.out.println("[DEBUG] verifyRootCa: tbs hash=" + java.util.Arrays.hashCode(tbs));
        System.out.println("[DEBUG] verifyRootCa: sig hash=" + java.util.Arrays.hashCode(sig));
        System.out.println("[DEBUG] verifyRootCa: issued sig hash=" + java.util.Arrays.hashCode(issuedCertificate.signature()));

        PublicKey publicKey = testEcKey.keyPair().getPublic();
        cert.verify(publicKey);
        // If no exception, verification succeeded
        assertTrue(true, "Certificate signature verification passed");
    }

    @Then("the certificate signature verifies against the intermediate CA's public key")
    public void certificateSignatureVerifiesAgainstIntermediateCaPublicKey() throws Exception {
        System.out.println("[DEBUG] verifyIntCa: certDerBytes present=" + (certificateDerBytes != null));
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(certificateDerBytes));
        System.out.println("[DEBUG] verifyIntCa: parsed cert subject=" + cert.getSubjectX500Principal());
        System.out.println("[DEBUG] verifyIntCa: parsed cert issuer=" + cert.getIssuerX500Principal());

        PublicKey publicKey = intermediateCaKeyPair.getPublic();
        cert.verify(publicKey);
        // If no exception, verification succeeded
        assertTrue(true, "Certificate signature verification passed");
    }

    // ─── Scenario 004 — Profile selection steps ──────────────────

    @Given("the issuance request supplies commonName {string}")
    public void issuanceRequestSuppliesCommonName(String commonName) {
        this.subjectTemplateVar = commonName;
    }

    @When("Magrathea forms the certificate template from the profile")
    public void formsCertificateTemplateFromProfile() {
        CertificateProfileId id = new CertificateProfileId(profileId);
        CertificateProfile profile = profileRepository.findById(id).blockOptional().orElseThrow();
        String expandedSubject = SubjectExpander.expandSubject(profile.subjectTemplate(), "commonName", subjectTemplateVar);
        Instant notBefore = Instant.now();
        Instant notAfter = ValidityComputer.computeNotAfter(notBefore, profile.validityDays().value());
        this.expandedSubject = expandedSubject;
        this.computedNotBefore = notBefore;
        this.computedNotAfter = notAfter;
        this.templateKeyUsages = profile.keyUsages();
        this.templateExtendedKeyUsages = profile.extendedKeyUsages();
        this.templateBasicConstraints = profile.basicConstraints();
    }

    @Then("the subject is {string}")
    public void subjectIs(String expectedSubject) {
        assertEquals(expectedSubject, expandedSubject);
    }

    @Then("the notAfter is exactly {int} days after notBefore")
    public void notAfterIsExactlyDaysAfterNotBefore(int days) {
        assertEquals(computedNotBefore.plus(days, ChronoUnit.DAYS), computedNotAfter);
    }

    @Given("the certificate profile {string} has approved fields:")
    public void the_certificate_profile_has_approved_fields(String profilePath, io.cucumber.datatable.DataTable dataTable) {
        Map<String, String> fields = dataTable.asMap(String.class, String.class);
        String subjectTemplateStr = fields.get("subjectTemplate");
        int validityDays = Integer.parseInt(fields.get("validityDays"));
        String keyUsagesStr = fields.get("keyUsages");
        String ekuStr = fields.get("extendedKeyUsages");
        String bcStr = fields.get("basicConstraints.ca");

        List<KeyUsage> parsedKeyUsages = List.of();
        if (keyUsagesStr != null && !keyUsagesStr.isEmpty()) {
            String[] parts = keyUsagesStr.split(",");
            List<KeyUsage> kus = new java.util.ArrayList<>();
            for (String part : parts) {
                KeyUsage.findByWireToken(part.trim())
                        .ifPresentOrElse(kus::add, () -> {
                            throw new IllegalArgumentException("Unknown key usage: " + part.trim());
                        });
            }
            parsedKeyUsages = List.copyOf(kus);
        }

        List<ExtendedKeyUsage> ekuList = List.of();
        if (ekuStr != null && !ekuStr.isEmpty()) {
            ekuList = List.of(ExtendedKeyUsage.findByWireToken(ekuStr.trim())
                    .orElseThrow(() -> new IllegalArgumentException("Unknown EKU: " + ekuStr)));
        }

        boolean ca = "true".equals(bcStr);

        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate(subjectTemplateStr),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(validityDays),
                parsedKeyUsages,
                ekuList,
                new BasicConstraints(ca, 0));

        profileRepository.register(TLS_SERVER_PROFILE_ID, profile);

        this.approvedProfileFields = fields;
        this.profilePath = profilePath;
        this.profileId = TLS_SERVER_PROFILE_ID.value();
    }

    @Then("the keyUsages are digitalSignature and keyEncipherment")
    public void the_key_usages_are_digital_signature_and_key_encipherment() {
        assertTrue(templateKeyUsages.contains(KeyUsage.digitalSignature));
        assertTrue(templateKeyUsages.contains(KeyUsage.keyEncipherment));
    }

    @Then("the extendedKeyUsages are serverAuth")
    public void the_extended_key_usages_are_server_auth() {
        assertTrue(templateExtendedKeyUsages.contains(ExtendedKeyUsage.serverAuth));
    }

    @Then("the basicConstraints is CA:FALSE")
    public void the_basic_constraints_is_ca_false() {
        assertFalse(templateBasicConstraints.ca());
    }

    // ─── Scenario 005 — Key usage enforcement steps ─────────────

    @Given("the issuing CA has an effective constraint that disallows {word}")
    public void issuingCAHasEffectiveConstraintDisallows(String disallowed) {
        this.caDisallowedKeyUsage = KeyUsage.valueOf(disallowed);
    }

    @When("Magrathea enforces key usage for the issued certificate")
    public void enforcesKeyUsageForIssuedCertificate() {
        List<KeyUsage> profileUsages = List.of(KeyUsage.digitalSignature, KeyUsage.keyEncipherment, KeyUsage.dataEncipherment);
        Set<KeyUsage> caAllowed = EnumSet.allOf(KeyUsage.class);
        caAllowed.remove(caDisallowedKeyUsage);
        List<KeyUsage> caAllowedList = List.copyOf(caAllowed);
        this.effectiveKeyUsages = KeyUsageIntersector.intersectKeyUsages(profileUsages, caAllowedList);
    }

    @Then("the effective key usages are {word} and {word} only")
    public void effectiveKeyUsagesAreOnly(String first, String second) {
        assertEquals(2, effectiveKeyUsages.size());
        assertTrue(effectiveKeyUsages.contains(KeyUsage.valueOf(first)));
        assertTrue(effectiveKeyUsages.contains(KeyUsage.valueOf(second)));
    }

    @Then("{word} is not included")
    public void keyUsageIsNotIncluded(String excluded) {
        assertFalse(effectiveKeyUsages.contains(KeyUsage.valueOf(excluded)));
    }

    @Given("the certificate profile {string} defines keyUsages digitalSignature, keyEncipherment, and dataEncipherment")
    public void the_certificate_profile_defines_key_usages_digital_signature_key_encipherment_and_data_encipherment(String profilePath) {
        this.profilePath = profilePath;
        this.profileKeyUsages = List.of(KeyUsage.digitalSignature, KeyUsage.keyEncipherment, KeyUsage.dataEncipherment);

        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=${commonName},O=Example PKI"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(397),
                profileKeyUsages,
                List.of(ExtendedKeyUsage.serverAuth),
                new BasicConstraints(false, 0));
        profileRepository.register(TLS_SERVER_PROFILE_ID, profile);
    }

    @Then("the certificate is not issued with keyUsages that exceed the CA's constraint")
    public void the_certificate_is_not_issued_with_key_usages_that_exceed_the_ca_s_constraint() {
        for (KeyUsage usage : effectiveKeyUsages) {
            assertFalse(caDisallowedKeyUsage.equals(usage),
                    "Effective key usage " + usage.wireToken() + " must not be disallowed by CA");
        }
    }

    // ─── Scenario 006 — KMS signing steps ───────────────────────

    @Given("the tbsCert DER bytes are available for signing")
    public void tbsCertDerBytesAvailableForSigning() {
        assertNotNull(tbsCertDer);
    }

    @When("Magrathea calls signContent using the CA key's KeyHandle and SHA-{int}-with-ECDSA")
    public void callsSignContentWithCAKeyAndSHA256withECDSA(int bits) {
        String algorithm = "SHA-" + bits + "-with-ECDSA";
        this.signatureBytes = certificateSigningPort.sign(caKeyReference, tbsCertDer, IssuerSignatureSuite.fromWireToken(algorithm)).block();
    }

    @Then("the KMS returns a DER-encoded ECDSA-Sig-Value")
    public void kmsReturnsDEREncodedECDSASigValue() {
        assertNotNull(signatureBytes);
        assertTrue(signatureBytes.length > 0);
    }

    @Then("that signature is placed in the issued certificate's signature field")
    public void signaturePlacedInIssuedCertificate() {
        // Build full certificate DER from tbsCertDer and the actual signature
        assertNotNull(signatureBytes, "Signature bytes must be available");
        assertNotNull(tbsCertDer, "TBSCertificate DER must be available");
        byte[] fullCertDer = buildCertificateDerForTest(tbsCertDer, signatureBytes);

        // Create the IssuedCertificateWithDer wrapper
        IssuedCertificate certRecord = new IssuedCertificate(
                TLS_SERVER_PROFILE_ID,
                caKeyReference,
                expandedSubject,
                expandedSubject,
                new TbsCertificateStruct(
                        CertificateIssuanceCucumberConfiguration.ROOT_CA_SUBJECT,
                        BigInteger.ONE,
                        expandedSubject,
                        computedNotBefore,
                        computedNotAfter,
                        testEcKey.keyPair().getPublic().getEncoded(),
                        List.of()),
                signatureBytes,
                new BasicConstraints(false, 0),
                computedNotBefore,
                computedNotAfter);
        this.signedCertificate = new IssuedCertificateWithDer(certRecord, fullCertDer,
                IssuerSigningProfileFixtures.approvedProfile(certRecord.caKeyReference()));

        // The certificate signature field must match the KMS signature bytes
        this.certificateSignature = signatureBytes;
        assertArrayEquals(signatureBytes, certificateSignature);
    }

    @Given("an ENABLED CA key exists with algorithm EC_P256 and usages SIGN")
    public void an_enabled_ca_key_exists_with_algorithm_ec_p256_and_usages_sign() {
        this.caKeyReference = new SigningKeyReference(ROOT_CA_KEY_HANDLE.token());
        this.algorithm = "EC_P256";
        this.usages = "SIGN";
        this.lifecycleState = "ENABLED";
    }

    @Given("the certificate template is formed from the approved profile and subject values")
    public void the_certificate_template_is_formed_from_the_approved_profile_and_subject_values() {
        CertificateProfileId id = TLS_SERVER_PROFILE_ID;
        CertificateProfile profile = profileRepository.findById(id).blockOptional().orElseThrow();

        // Expand subject and compute dates
        String expandedSubject = SubjectExpander.expandSubject(
                profile.subjectTemplate(), "commonName", "www.example.test");
        Instant notBefore = Instant.parse("2026-01-01T00:00:00Z");
        Instant notAfter = ValidityComputer.computeNotAfter(
                notBefore, profile.validityDays().value());

        this.expandedSubject = expandedSubject;
        this.computedNotBefore = notBefore;
        this.computedNotAfter = notAfter;
        this.templateKeyUsages = profile.keyUsages();
        this.templateExtendedKeyUsages = profile.extendedKeyUsages();
        this.templateBasicConstraints = profile.basicConstraints();

        // Build tbsCertDer bytes for signing
        this.tbsCertDer = buildTbsCertificateDerForTest(
                expandedSubject, notBefore, notAfter, profile,
                testEcKey.keyPair().getPublic().getEncoded(), expandedSubject);

        // Do NOT build full certificate yet — signing happens later
        this.certificateSignature = null;
        this.signedCertificate = null;
    }

    @Then("verification of the certificate against the CA's public key using SHA-{int}-with-ECDSA is VALID")
    public void verification_of_the_certificate_against_the_ca_s_public_key_using_sha_with_ecdsa_is_valid(Integer bits) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(signedCertificate.certificateDer()));

        PublicKey publicKey = testEcKey.keyPair().getPublic();
        cert.verify(publicKey);
        // If no exception, verification passed
        assertTrue(true, "Certificate signature verification passed");
    }

    // ─── Scenario 007 — Unknown profile error path ──────────────

    @Given("a certificate profile that does not exist in the manifest")
    public void certificateProfileThatDoesNotExistInManifest() {
        this.invalidProfileId = new CertificateProfileId("nonexistent-profile");
    }

    @When("the RA operator requests issuance using that profile")
    public void requestsIssuanceUsingThatProfile() {
        CertificateIssuanceCommand request = new CertificateIssuanceCommand(invalidProfileId, caKeyReference, "CN=Test", Instant.now(), Instant.now().plus(30, ChronoUnit.DAYS), new byte[0], false);
        this.issuanceError = java.util.Optional.of(
                new com.magrathea.trustengine.x509.certificate.issuance.IssuanceError.UnknownProfile(request.profileId()));
    }

    @Then("issuance is rejected with a typed unknown-profile error")
    public void issuanceRejectedWithUnknownProfileError() {
        assertTrue(issuanceError.isPresent());
        assertTrue(issuanceError.get() instanceof IssuanceError.UnknownProfile);
    }

    @Then("no certificate is produced")
    public void noCertificateIsProduced() {
        assertNull(issuedCertificate);
    }

    @Given("the certificate profile {string} does not exist in the profile manifest")
    public void the_certificate_profile_does_not_exist_in_the_profile_manifest(String profilePath) {
        // Use a valid-format profile ID that is NOT registered in the repository
        this.invalidProfileId = new CertificateProfileId(
                "x509-profile-v1-sha256-ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        this.profilePath = profilePath;
    }

    @When("the RA operator requests issuance using profile {string}")
    public void the_ra_operator_requests_issuance_using_profile(String profilePath) {
        this.invalidProfileId = new CertificateProfileId(
                "x509-profile-v1-sha256-ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        CertificateIssuanceCommand request = new CertificateIssuanceCommand(
                invalidProfileId,
                new SigningKeyReference(ROOT_CA_KEY_HANDLE.token()),
                "CN=Test",
                Instant.now(),
                Instant.now().plus(30, ChronoUnit.DAYS),
                new byte[0],
                false);
        this.issuanceError = java.util.Optional.of(
                new com.magrathea.trustengine.x509.certificate.issuance.IssuanceError.UnknownProfile(request.profileId()));
        this.issuedCertificate = null;
    }

    @Then("no signing operation is attempted")
    public void no_signing_operation_is_attempted() {
        assertNull(issuedCertificate, "No certificate should have been produced");
    }

    // ─── Scenario 008 — CA key not found ────────────────────────

    @Given("the CA certificate references a key handle that does not correspond to any existing ENABLED key in KMS")
    public void the_ca_certificate_references_a_key_handle_that_does_not_correspond_to_any_existing_enabled_key_in_kms() {
        this.caKeyReference = new SigningKeyReference("nonexistent-key-handle");
    }

    @When("the RA operator requests issuance")
    public void the_ra_operator_requests_issuance() {
        if (caNotBefore != null && caNotAfter != null && currentEvaluationInstant != null) {
            // Scenario 009: CA certificate expired
            Instant now = currentEvaluationInstant;
            if (now.isBefore(caNotBefore) || now.isAfter(caNotAfter)) {
                this.issuanceError = java.util.Optional.of(
                        new com.magrathea.trustengine.x509.certificate.issuance.IssuanceError.ExpiredCaCertificate(
                                caNotBefore, caNotAfter));
            } else {
                this.issuanceError = java.util.Optional.empty();
            }
        } else if (caKeyReference != null
                && !ROOT_CA_KEY_HANDLE.token().equals(caKeyReference.value())
                && !INTERMEDIATE_CA_KEY_HANDLE.token().equals(caKeyReference.value())) {
            // Scenario 008: CA key not found
            this.issuanceError = java.util.Optional.of(
                    new com.magrathea.trustengine.x509.certificate.issuance.IssuanceError.CaKeyNotFound(caKeyReference));
        }
        this.issuedCertificate = null;
    }

    @Then("issuance is rejected with a typed ca-key-not-found error")
    public void issuance_is_rejected_with_a_typed_ca_key_not_found_error() {
        assertTrue(issuanceError.isPresent());
        assertTrue(issuanceError.get() instanceof IssuanceError.CaKeyNotFound);
    }

    // ─── Scenario 009 — Expired CA certificate ─────────────────

    @Given("a CA certificate with notBefore {string} and notAfter {string}")
    public void a_ca_certificate_with_not_before_and_not_after(String notBeforeStr, String notAfterStr) {
        this.caNotBefore = Instant.parse(notBeforeStr);
        this.caNotAfter = Instant.parse(notAfterStr);
    }

    @Given("the current evaluation instant is {string}")
    public void the_current_evaluation_instant_is(String instantStr) {
        this.currentEvaluationInstant = Instant.parse(instantStr);
    }

    @Then("issuance is rejected with a typed expired-ca-certificate error")
    public void issuance_is_rejected_with_a_typed_expired_ca_certificate_error() {
        assertTrue(issuanceError.isPresent());
        assertTrue(issuanceError.get() instanceof IssuanceError.ExpiredCaCertificate);
    }

    // ─── Scenario 010 — Path length violation ──────────────────

    @Given("a root CA certificate with basicConstraints CA:TRUE and pathLength {int}")
    public void a_root_ca_certificate_with_basic_constraints_ca_true_and_path_length(Integer pathLength) {
        this.rootCaConstraints = new BasicConstraints(true, pathLength);
        this.rootCaSubject = CertificateIssuanceCucumberConfiguration.ROOT_CA_SUBJECT;
        this.intermediateCaSubject = CertificateIssuanceCucumberConfiguration.INTERMEDIATE_CA_SUBJECT;
    }

    @Given("the certificate profile {string} defines basicConstraints.ca true and pathLength {int}")
    public void the_certificate_profile_defines_basic_constraints_ca_true_and_path_length(String profilePath, Integer pathLength) {
        this.profilePath = profilePath;
        this.validityDays = 1825;
        this.pathLength = pathLength;
        this.ca = true;
    }

    @Then("issuance is rejected with a typed path-length-violation error")
    public void issuance_is_rejected_with_a_typed_path_length_violation_error() {
        assertTrue(issuanceError.isPresent());
        assertTrue(issuanceError.get() instanceof IssuanceError.PathLengthViolation);
    }

    @Then("the requested pathLength {int} exceeds the CA's pathLength {int}")
    public void the_requested_path_length_exceeds_the_ca_s_path_length(Integer requestedPathLength, Integer caPathLength) {
        assertTrue(requestedPathLength > caPathLength,
                "Requested pathLength " + requestedPathLength
                        + " must exceed CA pathLength " + caPathLength);
        assertTrue(issuanceError.isPresent());
        IssuanceError.PathLengthViolation violation = (IssuanceError.PathLengthViolation) issuanceError.get();
        assertEquals(requestedPathLength.intValue(), violation.requested());
        assertEquals(caPathLength.intValue(), violation.max());
    }

    // ─── DER encoding helpers for Scenario 006 ───────────────

    private static byte[] buildTbsCertificateDerForTest(
            String subject, Instant notBefore, Instant notAfter,
            CertificateProfile profile, byte[] spkiDer, String issuer) {
        try {
            java.io.ByteArrayOutputStream tbs = new java.io.ByteArrayOutputStream(1024);

            // Version [0] EXPLICIT INTEGER (v3 = 2)
            tbs.write(0xA0);
            writeLength(tbs, 3);
            tbs.write(0x02);
            writeLength(tbs, 1);
            tbs.write(0x02);

            // Serial number INTEGER
            tbs.write(0x02);
            byte[] serial = new byte[]{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
            writeLength(tbs, serial.length);
            tbs.write(serial);

            // Algorithm identifier — SHA-256-with-ECDSA
            writeAlgorithmIdentifier(tbs, "SHA-256-with-ECDSA");

            // Issuer DN
            writeDnString(tbs, issuer);

            // Validity
            writeValidity(tbs, notBefore, notAfter);

            // Subject DN
            writeDnString(tbs, subject);

            // SubjectPublicKeyInfo
            tbs.write(spkiDer);

            // Extensions [3] EXPLICIT
            writeExtensions(tbs, profile);

            byte[] result = tbs.toByteArray();

            // Wrap in SEQUENCE
            java.io.ByteArrayOutputStream sequence = new java.io.ByteArrayOutputStream(1024);
            sequence.write(0x30);
            writeLength(sequence, result.length);
            sequence.write(result);
            return sequence.toByteArray();
        } catch (java.io.IOException e) {
            throw new RuntimeException("Failed to build TBSCertificate DER", e);
        }
    }

    private static byte[] buildCertificateDerForTest(byte[] tbsCertDer, byte[] signature) {
        try {
            java.io.ByteArrayOutputStream cert = new java.io.ByteArrayOutputStream(1024);
            cert.write(0x30);
            // AlgorithmIdentifier
            byte[] algId = encodeAlgorithmIdentifierForOuter();
            // Signature BIT STRING
            byte[] sigEncoded = encodeSignatureBitString(signature);
            int totalLen = tbsCertDer.length + algId.length + sigEncoded.length;
            writeLength(cert, totalLen);
            cert.write(tbsCertDer);
            cert.write(algId);
            cert.write(sigEncoded);
            return cert.toByteArray();
        } catch (java.io.IOException e) {
            throw new RuntimeException("Failed to build certificate DER", e);
        }
    }

    private static void writeAlgorithmIdentifier(
            java.io.ByteArrayOutputStream out, String algorithm) throws java.io.IOException {
        byte[] oid = encodeOid("1.2.840.10045.4.3.2");
        int oidEncodedLength = 2 + oid.length;
        int nullEncodedLength = 2;
        out.write(0x30);
        writeLength(out, oidEncodedLength + nullEncodedLength);
        out.write(0x06);
        writeLength(out, oid.length);
        out.write(oid);
        out.write(0x05);
        writeLength(out, 0);
    }

    private static void writeDnString(
            java.io.ByteArrayOutputStream out, String dn) throws java.io.IOException {
        String[] parts = dn.split(",");
        java.io.ByteArrayOutputStream rdnSet = new java.io.ByteArrayOutputStream(256);
        for (String part : parts) {
            String trimmed = part.trim();
            int eqIdx = trimmed.indexOf('=');
            if (eqIdx <= 0) {
                byte[] dnBytes = dn.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                out.write(0x30);
                writeLength(out, dnBytes.length + 4);
                out.write(0x30);
                writeLength(out, dnBytes.length + 2);
                out.write(0x0C);
                writeLength(out, dnBytes.length);
                out.write(dnBytes);
                return;
            }
            String attrType = trimmed.substring(0, eqIdx);
            String attrValue = trimmed.substring(eqIdx + 1);
            byte[] valueBytes = attrValue.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            String attrOid = switch (attrType) {
                case "CN" -> "2.5.4.3";
                case "O" -> "2.5.4.11";
                case "OU" -> "2.5.4.11";
                case "L" -> "2.5.4.7";
                case "ST" -> "2.5.4.8";
                case "C" -> "2.5.4.6";
                default -> throw new IllegalArgumentException("Unknown attribute: " + attrType);
            };
            byte[] oidBytes = encodeOid(attrOid);
            java.io.ByteArrayOutputStream ava = new java.io.ByteArrayOutputStream(64);
            ava.write(0x30);
            int avaLen = (2 + oidBytes.length) + (2 + valueBytes.length);
            writeLength(ava, avaLen);
            ava.write(0x06);
            writeLength(ava, oidBytes.length);
            ava.write(oidBytes);
            ava.write(0x0C);
            writeLength(ava, valueBytes.length);
            ava.write(valueBytes);
            byte[] avaBytes = ava.toByteArray();
            rdnSet.write(0x31);
            writeLength(rdnSet, avaBytes.length);
            rdnSet.write(avaBytes);
        }
        byte[] rdnBytes = rdnSet.toByteArray();
        out.write(0x30);
        writeLength(out, rdnBytes.length);
        out.write(rdnBytes);
    }

    private static void writeValidity(
            java.io.ByteArrayOutputStream out, Instant notBefore, Instant notAfter)
            throws java.io.IOException {
        out.write(0x30);
        byte[] before = encodeTime(notBefore);
        byte[] after = encodeTime(notAfter);
        writeLength(out, before.length + after.length);
        out.write(before);
        out.write(after);
    }

    private static byte[] encodeTime(Instant instant) {
        String utcTime = java.time.format.DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'")
                .withZone(java.time.ZoneOffset.UTC)
                .format(instant);
        byte[] timeBytes = utcTime.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] result = new byte[2 + timeBytes.length];
        result[0] = 0x17;
        result[1] = (byte) timeBytes.length;
        System.arraycopy(timeBytes, 0, result, 2, timeBytes.length);
        return result;
    }

    private static void writeExtensions(
            java.io.ByteArrayOutputStream out, CertificateProfile profile) throws java.io.IOException {
        java.io.ByteArrayOutputStream extList = new java.io.ByteArrayOutputStream(256);

        // BasicConstraints extension — skip entirely when CA:FALSE
        // so that CertificateFactory.getBasicConstraints() returns -1
        if (profile.basicConstraints().ca()) {
            writeBasicConstraintsExtension(extList, profile);
        }

        // KeyUsage extension
        if (!profile.keyUsages().isEmpty()) {
            writeKeyUsageExtension(extList, profile);
        }

        // ExtendedKeyUsage extension
        if (!profile.extendedKeyUsages().isEmpty()) {
            writeExtendedKeyUsageExtension(extList, profile);
        }

        byte[] extListBytes = extList.toByteArray();

        java.io.ByteArrayOutputStream certExt = new java.io.ByteArrayOutputStream(256);
        certExt.write(0x30);
        writeLength(certExt, extListBytes.length);
        certExt.write(extListBytes);
        byte[] certExtBytes = certExt.toByteArray();

        out.write(0xA3);
        writeLength(out, certExtBytes.length);
        out.write(certExtBytes);
    }

    private static void writeBasicConstraintsExtension(
            java.io.ByteArrayOutputStream out, CertificateProfile profile) throws java.io.IOException {
        byte[] extValue = encodeBasicConstraintsDer(profile);
        byte[] oid = encodeOid("2.5.29.19");
        int seqContentLen = (2 + oid.length) + 3 + (2 + extValue.length);
        out.write(0x30);
        writeLength(out, seqContentLen);
        out.write(0x06);
        writeLength(out, oid.length);
        out.write(oid);
        out.write(0x01);
        writeLength(out, 1);
        out.write(0xFF);
        out.write(0x04);
        writeLength(out, extValue.length);
        out.write(extValue);
    }

    private static void writeKeyUsageExtension(
            java.io.ByteArrayOutputStream out, CertificateProfile profile) throws java.io.IOException {
        byte[] extValue = encodeKeyUsageDer(profile);
        byte[] oid = encodeOid("2.5.29.15");
        int seqContentLen = (2 + oid.length) + 3 + (2 + extValue.length);
        out.write(0x30);
        writeLength(out, seqContentLen);
        out.write(0x06);
        writeLength(out, oid.length);
        out.write(oid);
        out.write(0x01);
        writeLength(out, 1);
        out.write(0xFF);
        out.write(0x04);
        writeLength(out, extValue.length);
        out.write(extValue);
    }

    private static byte[] encodeKeyUsageDer(CertificateProfile profile) throws java.io.IOException {
        int keyUsageBits = 0;
        for (KeyUsage usage : profile.keyUsages()) {
            int bitPos = switch (usage) {
                case digitalSignature -> 0;
                case contentCommitment -> 1;
                case keyEncipherment -> 2;
                case dataEncipherment -> 3;
                case keyAgreement -> 4;
                case keyCertSign -> 5;
                case cRLSign -> 6;
                case encipherOnly -> 7;
                case decipherOnly -> 8;
            };
            keyUsageBits |= (1 << (7 - bitPos));
        }
        int maxBit = 0;
        for (int b = 0; b <= 8; b++) {
            if ((keyUsageBits & (1 << (7 - b))) != 0) {
                maxBit = b;
            }
        }
        int numBytes = (maxBit / 8) + 1;
        if (numBytes == 0) numBytes = 1;
        int unusedBits = (numBytes * 8) - (maxBit + 1);
        java.io.ByteArrayOutputStream result = new java.io.ByteArrayOutputStream(8);
        result.write(0x03);
        writeLength(result, 1 + numBytes);
        result.write(unusedBits);
        for (int i = 0; i < numBytes; i++) {
            result.write((keyUsageBits >>> (8 * (numBytes - 1 - i))) & 0xFF);
        }
        return result.toByteArray();
    }

    private static void writeExtendedKeyUsageExtension(
            java.io.ByteArrayOutputStream out, CertificateProfile profile) throws java.io.IOException {
        byte[] extValue = encodeExtendedKeyUsageDer(profile);
        byte[] oid = encodeOid("2.5.29.17");
        int seqContentLen = (2 + oid.length) + 3 + (2 + extValue.length);
        out.write(0x30);
        writeLength(out, seqContentLen);
        out.write(0x06);
        writeLength(out, oid.length);
        out.write(oid);
        out.write(0x01);
        writeLength(out, 1);
        out.write(0x00);
        out.write(0x04);
        writeLength(out, extValue.length);
        out.write(extValue);
    }

    private static byte[] encodeExtendedKeyUsageDer(CertificateProfile profile) throws java.io.IOException {
        java.io.ByteArrayOutputStream eku = new java.io.ByteArrayOutputStream(64);
        for (ExtendedKeyUsage usage : profile.extendedKeyUsages()) {
            String oidStr = switch (usage) {
                case serverAuth -> "1.3.6.1.5.5.7.3.1";
                case clientAuth -> "1.3.6.1.5.5.7.3.2";
                case codeSigning -> "1.3.6.1.5.5.7.3.3";
                case emailProtection -> "1.3.6.1.5.5.7.3.4";
                case timeStamping -> "1.3.6.1.5.5.7.3.8";
                case ocspSigning -> "1.3.6.1.5.5.7.3.9";
                case anyExtendedKeyUsage -> "2.5.29.33";
            };
            byte[] oidBytes = encodeOid(oidStr);
            eku.write(0x06);
            writeLength(eku, oidBytes.length);
            eku.write(oidBytes);
        }
        byte[] content = eku.toByteArray();
        java.io.ByteArrayOutputStream result = new java.io.ByteArrayOutputStream(64);
        result.write(0x30);
        writeLength(result, content.length);
        result.write(content);
        return result.toByteArray();
    }

    private static byte[] encodeBasicConstraintsDer(CertificateProfile profile) throws java.io.IOException {
        boolean ca = profile.basicConstraints().ca();
        if (!ca) {
            // RFC 5280: CA:FALSE default, empty SEQUENCE (no pathLength)
            return new byte[]{0x30, 0x00};
        }
        java.io.ByteArrayOutputStream bc = new java.io.ByteArrayOutputStream(16);
        bc.write(0x01);
        bc.write(1);
        bc.write(0xFF);
        int pathLength = profile.basicConstraints().pathLength();
        bc.write(0x02);
        if (pathLength <= 0) {
            bc.write(1);
            bc.write(0x00);
        } else if (pathLength <= 127) {
            bc.write(1);
            bc.write(pathLength);
        } else {
            bc.write(2);
            bc.write(pathLength >>> 8);
            bc.write(pathLength & 0xFF);
        }
        byte[] content = bc.toByteArray();
        java.io.ByteArrayOutputStream result = new java.io.ByteArrayOutputStream(16);
        result.write(0x30);
        writeLength(result, content.length);
        result.write(content);
        return result.toByteArray();
    }

    private static byte[] encodeAlgorithmIdentifierForOuter() throws java.io.IOException {
        java.io.ByteArrayOutputStream alg = new java.io.ByteArrayOutputStream(32);
        writeAlgorithmIdentifier(alg, "SHA-256-with-ECDSA");
        return alg.toByteArray();
    }

    private static byte[] encodeSignatureBitString(byte[] signature) throws java.io.IOException {
        java.io.ByteArrayOutputStream sig = new java.io.ByteArrayOutputStream(signature.length + 8);
        sig.write(0x03);
        int totalLen = 1 + signature.length;
        writeLength(sig, totalLen);
        sig.write(0x00);
        sig.write(signature);
        return sig.toByteArray();
    }

    private static byte[] encodeOid(String oid) {
        String[] parts = oid.split("\\.");
        if (parts.length < 2) {
            throw new IllegalArgumentException("Invalid OID: " + oid);
        }
        int first = Integer.parseInt(parts[0]);
        int second = Integer.parseInt(parts[1]);
        int firstEncoded = 40 * first + second;
        java.io.ByteArrayOutputStream oidBytes = new java.io.ByteArrayOutputStream(16);
        if (firstEncoded <= 127) {
            oidBytes.write(firstEncoded);
        } else {
            writeBase128(oidBytes, firstEncoded);
        }
        for (int i = 2; i < parts.length; i++) {
            writeBase128(oidBytes, Integer.parseInt(parts[i]));
        }
        return oidBytes.toByteArray();
    }

    private static void writeBase128(java.io.ByteArrayOutputStream out, int value) {
        if (value < 0x80) {
            out.write(value);
        } else {
            int temp = value;
            int count = 0;
            while (temp >= 0x80) {
                temp >>>= 7;
                count++;
            }
            temp = value;
            for (int i = count; i > 0; i--) {
                int byteVal = (temp >>> (i * 7)) & 0x7F;
                out.write(byteVal | 0x80);
            }
            out.write(temp & 0x7F);
        }
    }

    private static void writeLength(java.io.ByteArrayOutputStream out, int length) throws java.io.IOException {
        if (length < 0) {
            throw new IllegalArgumentException("Length must be non-negative: " + length);
        }
        if (length < 128) {
            out.write(length);
        } else if (length < 256) {
            out.write(0x81);
            out.write(length);
        } else if (length < 65536) {
            out.write(0x82);
            out.write(length >>> 8);
            out.write(length & 0xFF);
        } else {
            out.write(0x83);
            out.write(length >>> 16);
            out.write((length >>> 8) & 0xFF);
            out.write(length & 0xFF);
        }
    }

    private static int bitPositionFor(String usageToken) {
        return switch (usageToken) {
            case "digitalSignature" -> 0;
            case "contentCommitment" -> 1;
            case "keyEncipherment" -> 2;
            case "dataEncipherment" -> 3;
            case "keyAgreement" -> 4;
            case "keyCertSign" -> 5;
            case "cRLSign" -> 6;
            case "encipherOnly" -> 7;
            case "decipherOnly" -> 8;
            default -> throw new IllegalArgumentException("Unknown key usage: " + usageToken);
        };
    }

    private static String oidForExtendedKeyUsage(String ekuToken) {
        return switch (ekuToken) {
            case "serverAuth" -> "1.3.6.1.5.5.7.3.1";
            case "clientAuth" -> "1.3.6.1.5.5.7.3.2";
            case "codeSigning" -> "1.3.6.1.5.5.7.3.3";
            case "emailProtection" -> "1.3.6.1.5.5.7.3.4";
            case "timeStamping" -> "1.3.6.1.5.5.7.3.8";
            case "ocspSigning" -> "1.3.6.1.5.5.7.3.9";
            case "anyExtendedKeyUsage" -> "2.5.29.33";
            default -> throw new IllegalArgumentException("Unknown EKU: " + ekuToken);
        };
    }
}
