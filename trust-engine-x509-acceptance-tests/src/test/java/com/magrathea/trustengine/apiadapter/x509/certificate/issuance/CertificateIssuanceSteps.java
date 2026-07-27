package com.magrathea.trustengine.apiadapter.x509.certificate.issuance;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuancePort;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.When;
import io.cucumber.java.en.Then;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;

public class CertificateIssuanceSteps {
    private static final CertificateProfileId PROFILE_ID = new CertificateProfileId(
            "x509-profile-v1-sha256-d40ed2a8c1f61164e3f540e7623608c9a8797a7ad1a657d4dffbb661cd1999ee");
    private static final KeyHandle CA_KEY_HANDLE = new KeyHandle("root-ca-key-001");
    private static final String ROOT_CA_SUBJECT = "CN=Magrathea Root CA 2026,O=Magrathea PKI";

    private final CertificateIssuancePort issuancePort;
    private final CertificateIssuanceCucumberConfiguration.TestEcKey testEcKey;

    private String algorithm;
    private String usages;
    private String lifecycleState;
    private String profilePath;
    private String profileId;
    private String subject;
    private int validityDays;
    private boolean ca;
    private int pathLength;
    private IssuanceRequest issuanceRequest;
    private IssuedCertificate issuedCertificate;

    @Autowired
    public CertificateIssuanceSteps(
            CertificateIssuancePort issuancePort,
            CertificateIssuanceCucumberConfiguration.TestEcKey testEcKey) {
        this.issuancePort = issuancePort;
        this.testEcKey = testEcKey;
    }

    @Given("a root CA key exists with algorithm {word}, usages {word}, and lifecycle state {word}")
    public void rootCaKeyExists(String algorithm, String usages, String lifecycleState) {
        this.algorithm = algorithm;
        this.usages = usages;
        this.lifecycleState = lifecycleState;
        // The key pair is pre-generated in the Spring configuration (TestEcKey bean)
        assertNotNull(testEcKey.keyPair(), "EC key pair must be available");
    }

    @Given("the certificate profile {string} passes the integrity gate with profile ID {string}")
    public void certificateProfilePassesIntegrityGate(String profilePath, String profileId) {
        this.profilePath = profilePath;
        this.profileId = profileId;
        assertEquals(PROFILE_ID.value(), profileId);
    }

    @Given("the root CA certificate template uses subject {string}")
    public void rootCaCertificateTemplateUsesSubject(String subject) {
        this.subject = subject;
        assertEquals(ROOT_CA_SUBJECT, subject);
    }

    @Given("the profile defines validityDays {int} and basicConstraints.ca true with pathLength {int}")
    public void profileDefinesValidityDaysAndBasicConstraints(int validityDays, int pathLength) {
        this.validityDays = validityDays;
        this.ca = true;
        this.pathLength = pathLength;
    }

    @When("the RA operator requests self-issuance of a root CA certificate")
    public void raOperatorRequestsSelfIssuance() {
        // Build the issuance request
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
                PROFILE_ID,
                CA_KEY_HANDLE,
                ROOT_CA_SUBJECT,
                notBefore,
                notAfter,
                spkiDer,
                true);

        this.issuedCertificate = issuancePort.issue(issuanceRequest);
        assertNotNull(issuedCertificate, "IssuedCertificate must not be null");
        assertNotNull(issuedCertificate.certificateDer(), "Certificate DER must not be null");
        assertTrue(issuedCertificate.certificateDer().length > 0, "Certificate DER must not be empty");
    }

    @Then("the issued certificate has subject {string}")
    public void issuedCertificateHasSubject(String expectedSubject) {
        assertEquals(expectedSubject, issuedCertificate.subject());
        assertEquals(ROOT_CA_SUBJECT, expectedSubject);
    }

    @Then("the issuer is identical to the subject")
    public void issuerIsIdenticalToSubject() {
        assertEquals(issuedCertificate.subject(), issuedCertificate.issuer());
    }

    @Then("the certificate contains basicConstraints with CA:TRUE and pathLength {int}")
    public void certificateContainsBasicConstraints(int expectedPathLength) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(issuedCertificate.certificateDer()));

        boolean isCa = cert.getBasicConstraints() >= 0;
        assertTrue(isCa, "Certificate must have CA:TRUE basic constraint");

        int actualPathLength = cert.getBasicConstraints();
        // For CA:TRUE with pathLength, getBasicConstraints returns pathLength
        assertEquals(expectedPathLength, actualPathLength,
                "Path length must match expected value");
    }

    @Then("the certificate is signed with the root CA's KMS-managed key using SHA-{int}-with-ECDSA")
    public void certificateIsSignedWithExpectedAlgorithm(int shaSize) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(issuedCertificate.certificateDer()));

        String sigAlgName = cert.getSigAlgName();
        assertEquals("SHA256withECDSA", sigAlgName, "Signature algorithm must match");

        // Also verify the signature algorithm OID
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
}
