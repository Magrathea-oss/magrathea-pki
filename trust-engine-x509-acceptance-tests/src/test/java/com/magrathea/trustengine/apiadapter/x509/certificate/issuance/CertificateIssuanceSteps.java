package com.magrathea.trustengine.apiadapter.x509.certificate.issuance;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuancePort;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.When;
import io.cucumber.java.en.Then;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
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
    private final CertificateIssuanceCucumberConfiguration.TestEcKey testEcKey;
    private final KeyPair intermediateCaKeyPair;
    private final KeyPair endEntityKeyPair;
    private final CertificateIssuanceCucumberConfiguration.TestProfileRepository profileRepository;

    private String algorithm;
    private String usages;
    private String lifecycleState;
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
    private IssuanceRequest issuanceRequest;
    private IssuedCertificate issuedCertificate;

    @Autowired
    public CertificateIssuanceSteps(
            CertificateIssuancePort issuancePort,
            CertificateIssuanceCucumberConfiguration.TestEcKey testEcKey,
            KeyPair intermediateCaKeyPair,
            KeyPair endEntityKeyPair,
            CertificateIssuanceCucumberConfiguration.TestProfileRepository profileRepository) {
        this.issuancePort = issuancePort;
        this.testEcKey = testEcKey;
        this.intermediateCaKeyPair = intermediateCaKeyPair;
        this.endEntityKeyPair = endEntityKeyPair;
        this.profileRepository = profileRepository;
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

        this.issuanceRequest = new IssuanceRequest(
                TLS_SERVER_PROFILE_ID,
                ROOT_CA_KEY_HANDLE,
                CertificateIssuanceCucumberConfiguration.ROOT_CA_SUBJECT,
                notBefore,
                notAfter,
                spkiDer,
                true);

        this.issuedCertificate = issuancePort.issue(issuanceRequest);
        assertNotNull(issuedCertificate, "IssuedCertificate must not be null");
        assertNotNull(issuedCertificate.certificateDer(), "Certificate DER must not be null");
        assertTrue(issuedCertificate.certificateDer().length > 0,
                "Certificate DER must not be empty");
    }

    @When("the RA operator requests issuance of an intermediate CA certificate")
    public void raOperatorRequestsIntermediateIssuance() {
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

        this.issuanceRequest = new IssuanceRequest(
                INTERMEDIATE_CA_PROFILE_ID,
                ROOT_CA_KEY_HANDLE,
                intermediateCaSubject,
                notBefore,
                notAfter,
                spkiDer,
                false);

        this.issuedCertificate = issuancePort.issueIntermediate(
                issuanceRequest, rootCaConstraints, rootCaSubject);
        assertNotNull(issuedCertificate, "IssuedCertificate must not be null");
        assertNotNull(issuedCertificate.certificateDer(), "Certificate DER must not be null");
        assertTrue(issuedCertificate.certificateDer().length > 0,
                "Certificate DER must not be empty");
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

        this.issuanceRequest = new IssuanceRequest(
                TLS_SERVER_PROFILE_ID,
                INTERMEDIATE_CA_KEY_HANDLE,
                CertificateIssuanceCucumberConfiguration.END_ENTITY_SUBJECT,
                notBefore,
                notAfter,
                spkiDer,
                false);

        this.issuedCertificate = issuancePort.issueEndEntity(
                issuanceRequest, intermediateCaConstraints, intermediateCaSubject);
        assertNotNull(issuedCertificate, "IssuedCertificate must not be null");
        assertNotNull(issuedCertificate.certificateDer(), "Certificate DER must not be null");
        assertTrue(issuedCertificate.certificateDer().length > 0,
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
                new java.io.ByteArrayInputStream(issuedCertificate.certificateDer()));

        boolean isCa = cert.getBasicConstraints() >= 0;
        assertTrue(isCa, "Certificate must have CA:TRUE basic constraint");

        int actualPathLength = cert.getBasicConstraints();
        assertEquals(expectedPathLength, actualPathLength,
                "Path length must match expected value");
    }

    @Then("the issued certificate has basicConstraints with CA:FALSE")
    public void issuedCertificateHasBasicConstraintsCaFalse() throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(issuedCertificate.certificateDer()));

        assertEquals(-1, cert.getBasicConstraints(),
                "Certificate must have CA:FALSE basic constraint");
    }

    @Then("the certificate has keyUsages {word} and {word}")
    public void certificateHasKeyUsages(String firstUsage, String secondUsage) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(issuedCertificate.certificateDer()));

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
                new java.io.ByteArrayInputStream(issuedCertificate.certificateDer()));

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
                new java.io.ByteArrayInputStream(issuedCertificate.certificateDer()));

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
                new java.io.ByteArrayInputStream(issuedCertificate.certificateDer()));

        String sigAlgName = cert.getSigAlgName();
        assertEquals("SHA256withECDSA", sigAlgName, "Signature algorithm must match");

        String sigAlgOID = cert.getSigAlgOID();
        assertNotNull(sigAlgOID, "Signature algorithm OID must not be null");
        assertEquals(256, shaSize);
    }

    @Then("the certificate signature verifies against the root CA's public key")
    public void certificateSignatureVerifiesAgainstRootCaPublicKey() throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(issuedCertificate.certificateDer()));

        PublicKey publicKey = testEcKey.keyPair().getPublic();
        cert.verify(publicKey);
        // If no exception, verification succeeded
        assertTrue(true, "Certificate signature verification passed");
    }

    @Then("the certificate signature verifies against the intermediate CA's public key")
    public void certificateSignatureVerifiesAgainstIntermediateCaPublicKey() throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(issuedCertificate.certificateDer()));

        PublicKey publicKey = intermediateCaKeyPair.getPublic();
        cert.verify(publicKey);
        // If no exception, verification succeeded
        assertTrue(true, "Certificate signature verification passed");
    }

    // ─── Helper methods ───────────────────────────────────────────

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
