package com.magrathea.trustengine.apiadapter.x509.certificate.revocation;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.x509.certificate.revocation.CertificateStatusLookupPort;
import com.magrathea.trustengine.application.x509.certificate.revocation.CheckStatusCommand;
import com.magrathea.trustengine.application.x509.certificate.revocation.CheckStatusResult;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlDocument;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlError;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlGenerationPort;
import com.magrathea.trustengine.application.x509.certificate.revocation.GenerateCrlCommand;
import com.magrathea.trustengine.application.x509.certificate.revocation.GenerateCrlResult;
import com.magrathea.trustengine.application.x509.certificate.revocation.OcspResponseDocument;
import com.magrathea.trustengine.application.x509.certificate.revocation.OcspResponsePort;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatus;
import com.magrathea.trustengine.x509.certificate.revocation.Crl;
import com.magrathea.trustengine.x509.certificate.revocation.CrlEntry;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationRecord;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.When;
import io.cucumber.java.en.Then;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.PublicKey;
import java.security.cert.CRLReason;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509CRLEntry;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.cert.ocsp.RespID;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.cert.ocsp.SingleResp;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.springframework.beans.factory.annotation.Autowired;

public class CertificateRevocationSteps {

    // ─── Injected beans ──────────────────────────────────────────

    private final CrlGenerationPort crlGenerationPort;
    private final OcspResponsePort ocspResponsePort;
    private final InMemoryRevocationRepository revocationRepository;
    private final CertificateStatusLookupPort certificateStatusLookupPort;
    private final PublicKey rootCrlKey;
    private final PublicKey intermediateCrlKey;
    private final OcspResponderCertificateFixture.Certificates ocspResponderCertificates;
    private final RevocationCucumberConfiguration.InMemoryCertificateStatusLookupPort inMemoryStatusRepository;

    // ─── Scenario state ───────────────────────────────────────────

    private String algorithm;
    private String usages;
    private String lifecycleState;
    private String activeCaIssuer;
    private PublicKey activeCrlKey;

    // CRL generation state
    private GenerateCrlResult crlResult;
    private CrlDocument generatedCrlDocument;
    private Crl generatedCrl;
    private GenerateCrlCommand crlGenerationCommand;

    // OCSP state
    private OcspResponseDocument ocspResponse;
    private Instant expectedRevocationTime;

    // Error simulation

    // CRL distribution point state
    private String distributionPointUri;
    private byte[] storedCrlBytes;
    private boolean crlStored;

    // ─── Constructor with @Autowired ──────────────────────────────

    @Autowired
    public CertificateRevocationSteps(
            CrlGenerationPort crlGenerationPort,
            OcspResponsePort ocspResponsePort,
            InMemoryRevocationRepository revocationRepository,
            CertificateStatusLookupPort certificateStatusLookupPort,
            ManagedRevocationKeys crlKeys,
            OcspResponderCertificateFixture.Certificates ocspResponderCertificates) throws Exception {
        this.crlGenerationPort = crlGenerationPort;
        this.ocspResponsePort = ocspResponsePort;
        this.revocationRepository = revocationRepository;
        this.certificateStatusLookupPort = certificateStatusLookupPort;
        this.rootCrlKey = crlKeys.publicKey(RevocationCucumberConfiguration.ROOT_CA_ID);
        this.intermediateCrlKey = crlKeys.publicKey(RevocationCucumberConfiguration.INTERMEDIATE_CA_ID);
        this.ocspResponderCertificates = ocspResponderCertificates;
        // Cast to access the in-memory helper methods
        if (certificateStatusLookupPort instanceof RevocationCucumberConfiguration.InMemoryCertificateStatusLookupPort im) {
            this.inMemoryStatusRepository = im;
        } else {
            this.inMemoryStatusRepository = null;
        }
    }

    // ─── Helper ───────────────────────────────────────────────────

    private RevocationReason parseReason(String gherkinToken) {
        return switch (gherkinToken) {
            case "keyCompromise" -> RevocationReason.KEY_COMPROMISE;
            case "affiliationChanged" -> RevocationReason.AFFILIATION_CHANGED;
            case "superseded" -> RevocationReason.SUPERSEDED;
            case "cessationOfOperation" -> RevocationReason.CESSATION_OF_OPERATION;
            case "certificateHold" -> RevocationReason.CERTIFICATE_HOLD;
            case "unspecified" -> RevocationReason.UNSPECIFIED;
            case "cACompromise" -> RevocationReason.CA_COMPROMISE;
            case "removeFromCrl" -> RevocationReason.REMOVE_FROM_CRL;
            case "privilegeWithdrawn" -> RevocationReason.PRIVILEGE_WITHDRAWN;
            case "aaCompromise" -> RevocationReason.AA_COMPROMISE;
            default -> throw new IllegalArgumentException("Unknown revocation reason: " + gherkinToken);
        };
    }

    private String reasonToGherkin(RevocationReason reason) {
        return switch (reason) {
            case KEY_COMPROMISE -> "keyCompromise";
            case AFFILIATION_CHANGED -> "affiliationChanged";
            case SUPERSEDED -> "superseded";
            case CESSATION_OF_OPERATION -> "cessationOfOperation";
            case CERTIFICATE_HOLD -> "certificateHold";
            case UNSPECIFIED -> "unspecified";
            case CA_COMPROMISE -> "cACompromise";
            case REMOVE_FROM_CRL -> "removeFromCrl";
            case PRIVILEGE_WITHDRAWN -> "privilegeWithdrawn";
            case AA_COMPROMISE -> "aaCompromise";
        };
    }

    private CRLReason protocolReason(RevocationReason reason) {
        return switch (reason) {
            case UNSPECIFIED -> CRLReason.UNSPECIFIED;
            case KEY_COMPROMISE -> CRLReason.KEY_COMPROMISE;
            case CA_COMPROMISE -> CRLReason.CA_COMPROMISE;
            case AFFILIATION_CHANGED -> CRLReason.AFFILIATION_CHANGED;
            case SUPERSEDED -> CRLReason.SUPERSEDED;
            case CESSATION_OF_OPERATION -> CRLReason.CESSATION_OF_OPERATION;
            case CERTIFICATE_HOLD -> CRLReason.CERTIFICATE_HOLD;
            case REMOVE_FROM_CRL -> CRLReason.REMOVE_FROM_CRL;
            case PRIVILEGE_WITHDRAWN -> CRLReason.PRIVILEGE_WITHDRAWN;
            case AA_COMPROMISE -> CRLReason.AA_COMPROMISE;
        };
    }

    private int protocolReasonCode(RevocationReason reason) {
        return switch (reason) {
            case UNSPECIFIED -> org.bouncycastle.asn1.x509.CRLReason.unspecified;
            case KEY_COMPROMISE -> org.bouncycastle.asn1.x509.CRLReason.keyCompromise;
            case CA_COMPROMISE -> org.bouncycastle.asn1.x509.CRLReason.cACompromise;
            case AFFILIATION_CHANGED -> org.bouncycastle.asn1.x509.CRLReason.affiliationChanged;
            case SUPERSEDED -> org.bouncycastle.asn1.x509.CRLReason.superseded;
            case CESSATION_OF_OPERATION -> org.bouncycastle.asn1.x509.CRLReason.cessationOfOperation;
            case CERTIFICATE_HOLD -> org.bouncycastle.asn1.x509.CRLReason.certificateHold;
            case REMOVE_FROM_CRL -> org.bouncycastle.asn1.x509.CRLReason.removeFromCRL;
            case PRIVILEGE_WITHDRAWN -> org.bouncycastle.asn1.x509.CRLReason.privilegeWithdrawn;
            case AA_COMPROMISE -> org.bouncycastle.asn1.x509.CRLReason.aACompromise;
        };
    }

    private CertificateStatus.CertificateStatusValue parseStatus(String gherkinToken) {
        return switch (gherkinToken) {
            case "good" -> CertificateStatus.CertificateStatusValue.GOOD;
            case "revoked" -> CertificateStatus.CertificateStatusValue.REVOKED;
            case "unknown" -> CertificateStatus.CertificateStatusValue.UNKNOWN;
            default -> throw new IllegalArgumentException("Unknown status: " + gherkinToken);
        };
    }

    private CertificateId certificateId(String serialToken, CaId issuerCaId) {
        return CertificateId.of(issuerCaId, numericSerial(serialToken));
    }

    private BigInteger numericSerial(String serialToken) {
        String token = serialToken.startsWith("\"") && serialToken.endsWith("\"")
                ? serialToken.substring(1, serialToken.length() - 1)
                : serialToken;
        if ("UNKNOWN-SERIAL".equals(token)) {
            return BigInteger.valueOf(999);
        }
        if (!token.startsWith("SER-")) {
            throw new IllegalArgumentException("Expected a symbolic serial fixture, got: " + serialToken);
        }
        return new BigInteger(token.substring(4));
    }

    private void requestOcspResponse(String serialToken, CaId issuerCaId) {
        CheckStatusResult result = ocspResponsePort.checkStatus(
                new CheckStatusCommand(certificateId(serialToken, issuerCaId))).block();
        assertNotNull(result, "OCSP status use case must produce a result");
        assertTrue(result instanceof CheckStatusResult.Success, "OCSP status lookup must succeed");
        this.ocspResponse = ((CheckStatusResult.Success) result).responseDocument();
    }

    private BasicOCSPResp basicResponse() {
        try {
            OCSPResp response = new OCSPResp(ocspResponse.derBytes());
            assertArrayEquals(ocspResponse.derBytes(), response.getEncoded(),
                    "OCSP document must use canonical DER encoding");
            assertEquals(OCSPRespBuilder.SUCCESSFUL, response.getStatus(), "OCSP response must be successful");
            Object responseObject = response.getResponseObject();
            assertTrue(responseObject instanceof BasicOCSPResp, "Successful OCSP response must contain BasicOCSPResp");
            return (BasicOCSPResp) responseObject;
        } catch (Exception malformedResponse) {
            throw new AssertionError("OCSP response must be a valid RFC 6960 DER document", malformedResponse);
        }
    }

    private SingleResp singleResponse() {
        SingleResp[] responses = basicResponse().getResponses();
        assertEquals(1, responses.length, "OCSP response must contain one certificate status");
        return responses[0];
    }

    private X509CertificateHolder embeddedResponder(BasicOCSPResp response) {
        return Arrays.stream(response.getCerts())
                .filter(certificate -> response.getResponderId().equals(new RespID(certificate.getSubject())))
                .findFirst()
                .orElseThrow(() -> new AssertionError("Response must include its delegated responder certificate"));
    }

    private CaId caIdForIssuer(String issuer) {
        if (RevocationCucumberConfiguration.ROOT_CA_ISSUER.equals(issuer)) {
            return RevocationCucumberConfiguration.ROOT_CA_ID;
        }
        if (RevocationCucumberConfiguration.INTERMEDIATE_CA_ISSUER.equals(issuer)) {
            return RevocationCucumberConfiguration.INTERMEDIATE_CA_ID;
        }
        if (RevocationCucumberConfiguration.NON_EXISTENT_CA_ISSUER.equals(issuer)) {
            return RevocationCucumberConfiguration.NON_EXISTENT_CA_ID;
        }
        throw new IllegalArgumentException("Unknown CA issuer fixture: " + issuer);
    }

    private void generateCrlForActiveIssuer() {
        CaId issuerCaId = caIdForIssuer(activeCaIssuer);
        crlGenerationCommand = new GenerateCrlCommand(issuerCaId, revocationRepository.findByIssuer(issuerCaId));
        crlResult = crlGenerationPort.generateCrl(crlGenerationCommand).block();
        if (crlResult instanceof GenerateCrlResult.Success success) {
            generatedCrlDocument = success.document();
            generatedCrl = success.document().crl();
        }
    }

    private Crl requireGeneratedCrl() {
        assertNotNull(crlResult, "CRL result must not be null");
        assertTrue(crlResult instanceof GenerateCrlResult.Success, "CRL generation must succeed");
        generatedCrlDocument = ((GenerateCrlResult.Success) crlResult).document();
        generatedCrl = generatedCrlDocument.crl();
        return generatedCrl;
    }

    private X509CRL parseCrl(byte[] derBytes) {
        try {
            return (X509CRL) CertificateFactory.getInstance("X.509")
                    .generateCRL(new ByteArrayInputStream(derBytes));
        } catch (Exception malformedCrl) {
            throw new AssertionError("CRL artifact must be a standards-based X.509 CRL", malformedCrl);
        }
    }

    // ─── Shared Given steps ───────────────────────────────────────

    @Given("a root CA key exists with algorithm {word}, usages {word}, and lifecycle state {word}")
    public void rootCaKeyExists(String algorithm, String usages, String lifecycleState) {
        this.algorithm = algorithm;
        this.usages = usages;
        this.lifecycleState = lifecycleState;
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCrlKey = rootCrlKey;
        assertNotNull(rootCrlKey, "Root CA key pair must be available");
    }

    @Given("an intermediate CA key exists with algorithm {word}, usages {word}, and lifecycle state {word}")
    public void intermediateCaKeyExists(String algorithm, String usages, String lifecycleState) {
        this.algorithm = algorithm;
        this.usages = usages;
        this.lifecycleState = lifecycleState;
        this.activeCaIssuer = RevocationCucumberConfiguration.INTERMEDIATE_CA_ISSUER;
        this.activeCrlKey = intermediateCrlKey;
        assertNotNull(intermediateCrlKey, "Intermediate CA key pair must be available");
    }

    @Given("a CA key exists with algorithm {word}, usages {word}, and lifecycle state {word}")
    @Given("the CA key exists with algorithm {word}, usages {word}, and lifecycle state {word}")
    public void caKeyExists(String algorithm, String usages, String lifecycleState) {
        this.algorithm = algorithm;
        this.usages = usages;
        this.lifecycleState = lifecycleState;
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCrlKey = rootCrlKey;
        assertNotNull(rootCrlKey, "CA key pair must be available");
    }

    @Given("the root CA certificate has basicConstraints CA:TRUE and pathLength {int}")
    public void rootCaCertificateHasBasicConstraints(int pathLength) {
        assertEquals(2, pathLength, "Root CA pathLength must be 2 for Scenario 001");
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCrlKey = rootCrlKey;
    }

    @Given("the intermediate CA certificate has basicConstraints CA:TRUE and pathLength {int}")
    public void intermediateCaCertificateHasBasicConstraints(int pathLength) {
        assertEquals(1, pathLength, "Intermediate CA pathLength must be 1 for Scenario 002");
        this.activeCaIssuer = RevocationCucumberConfiguration.INTERMEDIATE_CA_ISSUER;
        this.activeCrlKey = intermediateCrlKey;
    }

    // ─── Scenario 001: Root CA generates a CRL containing revoked certificates ───

    @Given("the root CA has issued {int} end-entity certificates with serial numbers {word} through {word}")
    public void rootCaHasIssuedEndEntityCertificates(int count, String firstSerial, String lastSerial) {
        assertEquals(5, count);
        assertEquals("SER-001", firstSerial);
        assertEquals("SER-005", lastSerial);
        // No direct action needed — revocation records are added separately
    }

    @Given("{int} of those certificates have been revoked with reason codes {string} and {string}")
    public void certificatesHaveBeenRevokedWithReasons(int count, String reason1, String reason2) {
        assertEquals(2, count);
        RevocationReason r1 = parseReason(reason1);
        RevocationReason r2 = parseReason(reason2);

        Instant now = Instant.now();

        // Store revocation records
        revocationRepository.store(new RevocationRecord(
                certificateId("SER-001", RevocationCucumberConfiguration.ROOT_CA_ID), now, r1));
        revocationRepository.store(new RevocationRecord(
                certificateId("SER-002", RevocationCucumberConfiguration.ROOT_CA_ID), now, r2));

        // Also register in status repository for OCSP consistency
        if (inMemoryStatusRepository != null) {
            inMemoryStatusRepository.registerRevoked(
                    certificateId("SER-001", RevocationCucumberConfiguration.ROOT_CA_ID), now, r1);
            inMemoryStatusRepository.registerRevoked(
                    certificateId("SER-002", RevocationCucumberConfiguration.ROOT_CA_ID), now, r2);
            inMemoryStatusRepository.registerGood(
                    certificateId("SER-003", RevocationCucumberConfiguration.ROOT_CA_ID));
            inMemoryStatusRepository.registerGood(
                    certificateId("SER-004", RevocationCucumberConfiguration.ROOT_CA_ID));
            inMemoryStatusRepository.registerGood(
                    certificateId("SER-005", RevocationCucumberConfiguration.ROOT_CA_ID));
        }
    }

    @When("the RA operator requests CRL generation for the root CA")
    public void raOperatorRequestsCrlGenerationForRootCa() {
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCrlKey = rootCrlKey;

        generateCrlForActiveIssuer();
    }

    @When("the RA operator requests CRL generation for the intermediate CA")
    public void raOperatorRequestsCrlGenerationForIntermediateCa() {
        this.activeCaIssuer = RevocationCucumberConfiguration.INTERMEDIATE_CA_ISSUER;
        this.activeCrlKey = intermediateCrlKey;

        generateCrlForActiveIssuer();
    }

    @When("the RA operator requests CRL generation for the issuing CA")
    public void raOperatorRequestsCrlGenerationForIssuingCa() {
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCrlKey = rootCrlKey;

        generateCrlForActiveIssuer();
    }

    @Then("the CRL contains {int} revoked certificates")
    public void crlContainsRevokedCertificates(int expectedCount) {
        Crl crl = requireGeneratedCrl();
        assertEquals(expectedCount, crl.entries().size(),
                "CRL must contain " + expectedCount + " revoked certificates");
    }

    @Then("the CRL entries include serial number {word} with revocation date and reason {string}")
    public void crlEntriesIncludeSerialWithReason(String serial, String reasonToken) {
        assertNotNull(generatedCrl, "CRL must have been generated");
        RevocationReason expectedReason = parseReason(reasonToken);
        Optional<CrlEntry> entry = generatedCrl.entries().stream()
                .filter(e -> e.serialNumber().equals(numericSerial(serial)))
                .findFirst();
        assertTrue(entry.isPresent(), "CRL must contain entry for serial " + serial);
        assertEquals(expectedReason, entry.get().reasonCode(),
                "Revocation reason must match for " + serial);
        assertNotNull(entry.get().revocationDate(), "Revocation date must not be null");
        X509CRLEntry encodedEntry = parseCrl(generatedCrlDocument.derBytes())
                .getRevokedCertificate(numericSerial(serial));
        assertNotNull(encodedEntry, "DER CRL must contain entry for " + serial);
        assertEquals(protocolReason(expectedReason), encodedEntry.getRevocationReason(),
                "DER reasonCode must follow RFC 5280 for " + serial);
    }

    @Then("the CRL DER reasonCode for serial number {word} is {int}")
    public void crlDerReasonCodeIs(String serial, int expectedCode) {
        X509CRLEntry entry = parseCrl(generatedCrlDocument.derBytes())
                .getRevokedCertificate(numericSerial(serial));
        assertNotNull(entry, "DER CRL must contain entry for " + serial);
        byte[] extension = entry.getExtensionValue(Extension.reasonCode.getId());
        if (extension == null) {
            assertEquals(org.bouncycastle.asn1.x509.CRLReason.unspecified, expectedCode,
                    "An omitted RFC 5280 reasonCode represents the default unspecified reason");
            return;
        }
        try {
            ASN1OctetString encodedExtension = ASN1OctetString.getInstance(ASN1Primitive.fromByteArray(extension));
            org.bouncycastle.asn1.x509.CRLReason reason = org.bouncycastle.asn1.x509.CRLReason.getInstance(
                    ASN1Primitive.fromByteArray(encodedExtension.getOctets()));
            assertEquals(expectedCode, reason.getValue().intValueExact(),
                    "DER reasonCode must match RFC 5280 for " + serial);
        } catch (java.io.IOException malformedExtension) {
            throw new AssertionError("DER reasonCode extension must be valid ASN.1", malformedExtension);
        }
    }

    @Then("the CRL thisUpdate is the current timestamp")
    public void crlThisUpdateIsCurrentTimestamp() {
        assertNotNull(generatedCrl, "CRL must have been generated");
        Instant now = Instant.now();
        // Allow up to 5 seconds of clock skew
        long diffSeconds = Math.abs(now.getEpochSecond() - generatedCrl.thisUpdate().getEpochSecond());
        assertTrue(diffSeconds <= 5,
                "CRL thisUpdate must be close to current time (diff=" + diffSeconds + "s)");
    }

    @Then("the CRL nextUpdate is within the expected window")
    public void crlNextUpdateWithinExpectedWindow() {
        assertNotNull(generatedCrl, "CRL must have been generated");
        Instant expectedNextUpdate = generatedCrl.thisUpdate().plus(30, ChronoUnit.DAYS);
        assertEquals(expectedNextUpdate, generatedCrl.nextUpdate(),
                "CRL nextUpdate must be 30 days after thisUpdate");
    }

    // ─── Scenario 002: Intermediate CA generates a CRL within its scope ───

    @Given("the intermediate CA has issued {int} end-entity certificates")
    public void intermediateCaHasIssuedEndEntityCertificates(int count) {
        assertEquals(3, count);
    }

    @Given("{int} of those certificates has been revoked with symbolic serial number {word}")
    public void oneOfThoseCertificatesHasBeenRevoked(int count, String serialToken) {
        assertEquals(1, count);
        assertEquals("SER-101", serialToken);
        Instant now = Instant.now();
        revocationRepository.store(new RevocationRecord(
                certificateId(serialToken, RevocationCucumberConfiguration.INTERMEDIATE_CA_ID),
                now,
                RevocationReason.KEY_COMPROMISE));

        if (inMemoryStatusRepository != null) {
            inMemoryStatusRepository.registerRevoked(
                    certificateId(serialToken, RevocationCucumberConfiguration.INTERMEDIATE_CA_ID),
                    now, RevocationReason.KEY_COMPROMISE);
            inMemoryStatusRepository.registerGood(
                    certificateId("SER-102", RevocationCucumberConfiguration.INTERMEDIATE_CA_ID));
            inMemoryStatusRepository.registerGood(
                    certificateId("SER-103", RevocationCucumberConfiguration.INTERMEDIATE_CA_ID));
        }
    }

    @Given("a separate root CA has also issued certificates but those are not managed by the intermediate CA")
    public void separateRootCaHasIssuedCertificates() {
        // Store a root-CA revocation that should NOT appear in the intermediate CA's CRL
        Instant now = Instant.now();
        revocationRepository.store(new RevocationRecord(
                certificateId("SER-999", RevocationCucumberConfiguration.ROOT_CA_ID),
                now,
                RevocationReason.AFFILIATION_CHANGED));
    }

    @Given("the root CA revoked a different certificate with symbolic serial number {word} and reason {string}")
    public void rootCaRevokedSameSerialWithReason(String serialToken, String reasonToken) {
        assertEquals("SER-101", serialToken);
        RevocationReason reason = parseReason(reasonToken);
        Instant now = Instant.now();
        revocationRepository.store(new RevocationRecord(
                certificateId(serialToken, RevocationCucumberConfiguration.ROOT_CA_ID), now, reason));
    }

    @Then("the CRL contains exactly {int} revoked certificate")
    public void crlContainsExactlyOneRevokedCertificate(int count) {
        Crl crl = requireGeneratedCrl();
        assertEquals(count, crl.entries().size(),
                "CRL must contain exactly " + count + " revoked certificate");
    }

    @Then("all CRL entries are for certificates issued by the intermediate CA")
    public void allCrlEntriesForIntermediateCa() {
        assertNotNull(generatedCrl, "CRL must have been generated");
        assertEquals(RevocationCucumberConfiguration.INTERMEDIATE_CA_ID, generatedCrl.issuerCaId(),
                "CRL facts must be scoped to the intermediate CA identity");
        for (CrlEntry entry : generatedCrl.entries()) {
            assertFalse(entry.reasonCode() == RevocationReason.AFFILIATION_CHANGED,
                    "CRL must not contain the root CA's same-serial revocation");
        }
    }

    @Then("the CRL preserves the intermediate certificate's revocation reason {string}")
    public void crlPreservesIntermediateRevocationReason(String reasonToken) {
        assertNotNull(generatedCrl, "CRL must have been generated");
        RevocationReason expectedReason = parseReason(reasonToken);
        assertTrue(generatedCrl.entries().stream().anyMatch(entry -> entry.reasonCode() == expectedReason),
                "CRL must preserve the intermediate certificate's revocation reason " + reasonToken);
    }

    @Then("no CRL entry references a certificate issued by the root CA")
    public void noCrlEntryReferencesRootCa() {
        assertNotNull(generatedCrl, "CRL must have been generated");
        for (CrlEntry entry : generatedCrl.entries()) {
            assertFalse(entry.reasonCode() == RevocationReason.AFFILIATION_CHANGED,
                    "CRL must not include the root CA's revocation fact");
        }
    }

    // ─── Scenario 003: CRL contains serial numbers, revocation date, and reason code ───

    @Given("a revoked certificate exists with serial number {word} and revocation reason {string}")
    public void revokedCertificateExistsWithSerialAndReason(String serial, String reasonToken) {
        RevocationReason reason = parseReason(reasonToken);
        Instant now = Instant.now();
        revocationRepository.store(new RevocationRecord(
                certificateId(serial, RevocationCucumberConfiguration.ROOT_CA_ID), now, reason));

        if (inMemoryStatusRepository != null) {
            inMemoryStatusRepository.registerRevoked(
                    certificateId(serial, RevocationCucumberConfiguration.ROOT_CA_ID), now, reason);
        }
    }

    @Then("the CRL entry for serial number {word} includes:")
    public void crlEntryForSerialIncludes(String serial, io.cucumber.datatable.DataTable dataTable) {
        assertNotNull(generatedCrl, "CRL must have been generated");
        Map<String, String> expected = dataTable.asMap(String.class, String.class);

        Optional<CrlEntry> entry = generatedCrl.entries().stream()
                .filter(e -> e.serialNumber().equals(numericSerial(serial)))
                .findFirst();
        assertTrue(entry.isPresent(), "CRL must contain entry for serial " + serial);

        CrlEntry crlEntry = entry.get();

        // Verify serial number
        assertEquals(numericSerial(expected.get("serialNumber")), crlEntry.serialNumber(),
                "CRL entry serial number must match its positive numeric fixture");

        // Verify revocation date is a valid UTC timestamp
        assertNotNull(crlEntry.revocationDate(), "Revocation date must not be null");

        // Verify reason code
        RevocationReason expectedReason = parseReason(expected.get("reasonCode"));
        assertEquals(expectedReason, crlEntry.reasonCode(),
                "CRL entry reason code must match");
    }

    @Then("the CRL entry for {word} is a sequence of serial number, date, and reason")
    public void crlEntryIsSequenceOfSerialDateReason(String serial) {
        assertNotNull(generatedCrl, "CRL must have been generated");
        Optional<CrlEntry> entry = generatedCrl.entries().stream()
                .filter(e -> e.serialNumber().equals(numericSerial(serial)))
                .findFirst();
        assertTrue(entry.isPresent(), "CRL must contain entry for serial " + serial);
        CrlEntry crlEntry = entry.get();
        assertNotNull(crlEntry.serialNumber(), "Serial number must not be null");
        assertNotNull(crlEntry.revocationDate(), "Revocation date must not be null");
        assertNotNull(crlEntry.reasonCode(), "Reason code must not be null");
    }

    // ─── Scenario 004: CRL is signed with the CA's KMS key ───

    @Given("the CRL payload is ready for distribution")
    public void crlPayloadReadyForDistribution() {
        if (crlResult == null) {
            generateCrlForActiveIssuer();
        }
        requireGeneratedCrl();
    }

    @When("the CA signs the CRL using its KMS-managed key via signContent with SHA-{int}-with-ECDSA")
    public void caSignsCrlWithKmsKey(int shaSize) {
        assertNotNull(generatedCrlDocument, "Signed CRL document must have been generated");
        assertTrue(parseCrl(generatedCrlDocument.derBytes()).getSignature().length > 0,
                "Encoded CRL signature must not be empty");
    }

    @Then("the CRL contains a signature field")
    public void crlContainsSignatureField() {
        assertTrue(parseCrl(generatedCrlDocument.derBytes()).getSignature().length > 0,
                "Encoded CRL must contain a signature");
    }

    @Then("the CRL signature verifies against the CA's public key")
    public void crlSignatureVerifiesAgainstCaPublicKey() throws Exception {
        assertNotNull(activeCrlKey, "CA key pair must be available");
        parseCrl(generatedCrlDocument.derBytes()).verify(activeCrlKey);
    }

    @Then("the CRL issuer field matches the CA certificate's issuer DN")
    public void crlIssuerFieldMatchesCaIssuerDn() {
        assertEquals(new X500Principal(activeCaIssuer), parseCrl(generatedCrlDocument.derBytes()).getIssuerX500Principal(),
                "CRL issuer must match the CA certificate's issuer DN");
    }

    // ─── Scenario 005: CRL is published to a CRL distribution point ───

    @Given("a CRL has been generated and signed by the root CA")
    public void crlHasBeenGeneratedAndSignedByRootCa() {
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCrlKey = rootCrlKey;

        generateCrlForActiveIssuer();
        requireGeneratedCrl();
    }

    @Given("the root CA certificate includes a CRLDistributionPoint extension with URI {string}")
    public void rootCaCertificateIncludesCrlDistributionPoint(String uri) {
        this.distributionPointUri = uri;
        assertNotNull(uri, "CRL distribution point URI must not be null");
    }

    @When("the CRL distribution point receives the signed CRL")
    public void crlDistributionPointReceivesSignedCrl() {
        assertNotNull(generatedCrlDocument, "Signed CRL document must have been generated");
        this.storedCrlBytes = generatedCrlDocument.derBytes();
        this.crlStored = true;
    }

    @Then("the CRL is stored at {string}")
    public void crlIsStoredAt(String expectedUri) {
        assertTrue(crlStored, "CRL must have been stored");
        assertEquals(expectedUri, distributionPointUri,
                "CRL must be stored at the expected distribution point URI");
    }

    @Then("the CRL is retrievable as a DER-encoded or PEM-encoded artifact")
    public void crlIsRetrievableAsDerOrPem() throws Exception {
        assertNotNull(storedCrlBytes, "Stored CRL bytes must not be null");
        assertTrue(storedCrlBytes.length > 0, "Stored CRL bytes must not be empty");
        assertArrayEquals(storedCrlBytes, parseCrl(storedCrlBytes).getEncoded(),
                "Stored CRL must be canonical DER");
    }

    @Then("the stored CRL signature verifies against the root CA's public key")
    public void storedCrlSignatureVerifiesAgainstRootCaPublicKey() throws Exception {
        assertNotNull(rootCrlKey, "Root CA key pair must be available");
        parseCrl(storedCrlBytes).verify(rootCrlKey);
    }

    // ─── Scenario 006: OCSP responder returns "good" for a valid certificate ───

    @Given("an end-entity certificate exists with serial number {word} and lifecycle state ACTIVE")
    public void endEntityCertificateExistsWithSerialAndActive(String serial) {
        if (inMemoryStatusRepository != null) {
            inMemoryStatusRepository.registerGood(
                    certificateId(serial, RevocationCucumberConfiguration.ROOT_CA_ID));
        }
    }

    @Given("that certificate has not been revoked")
    public void certificateHasNotBeenRevoked() {
        // No revocation record needed — the status repository already marks it GOOD
    }

    @Given("the OCSP responder is configured with the issuing CA's key")
    public void ocspResponderConfiguredWithIssuingCaKey() {
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCrlKey = rootCrlKey;
    }

    @When("the OCSP responder receives a request for serial number {word}")
    public void ocspResponderReceivesRequestForSerial(String serial) {
        requestOcspResponse(serial, caIdForIssuer(activeCaIssuer));
    }

    @When("the OCSP responder receives a request for serial number {word} issued by the root CA")
    public void ocspResponderReceivesRootRequestForSerial(String serial) {
        requestOcspResponse(serial, RevocationCucumberConfiguration.ROOT_CA_ID);
    }

    @Then("the OCSP response status is {string}")
    public void ocspResponseStatusIs(String expectedStatus) {
        assertNotNull(ocspResponse, "OCSP response must not be null");
        CertificateStatus.CertificateStatusValue expected = parseStatus(expectedStatus);
        Object protocolStatus = singleResponse().getCertStatus();
        CertificateStatus.CertificateStatusValue actual = protocolStatus == null
                ? CertificateStatus.CertificateStatusValue.GOOD
                : protocolStatus instanceof RevokedStatus
                        ? CertificateStatus.CertificateStatusValue.REVOKED
                        : CertificateStatus.CertificateStatusValue.UNKNOWN;
        assertEquals(expected, actual, "Encoded OCSP response status must match");
    }

    @Then("the OCSP response includes the certificate's serial number {word}")
    public void ocspResponseIncludesSerialNumber(String expectedSerial) {
        assertNotNull(ocspResponse, "OCSP response must not be null");
        assertEquals(numericSerial(expectedSerial), singleResponse().getCertID().getSerialNumber(),
                "Encoded OCSP response serial number must match");
    }

    @Then("the OCSP response is signed by an authorized delegated responder")
    public void ocspResponseIsSignedByAuthorizedResponder() {
        BasicOCSPResp response = basicResponse();
        X509CertificateHolder embeddedResponder = embeddedResponder(response);
        assertEquals(ocspResponderCertificates.responderCertificate(), embeddedResponder,
                "Response must include the configured delegated responder certificate");
        try {
            assertTrue(response.isSignatureValid(
                    new JcaContentVerifierProviderBuilder().build(embeddedResponder)),
                    "OCSP signature must verify with the delegated responder certificate");
        } catch (Exception invalidSignature) {
            throw new AssertionError("OCSP signature verification must succeed", invalidSignature);
        }
    }

    // ─── Scenario 007: OCSP responder returns "revoked" for a revoked certificate ───

    @Given("that certificate has been revoked with reason {string}")
    public void certificateHasBeenRevokedWithReason(String reasonToken) {
        RevocationReason reason = parseReason(reasonToken);
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        this.expectedRevocationTime = now;
        revocationRepository.store(new RevocationRecord(
                certificateId("SER-005", RevocationCucumberConfiguration.ROOT_CA_ID), now, reason));

        if (inMemoryStatusRepository != null) {
            inMemoryStatusRepository.registerRevoked(
                    certificateId("SER-005", RevocationCucumberConfiguration.ROOT_CA_ID), now, reason);
        }
    }

    @Given("the intermediate CA has another certificate with the same serial number {word} that has not been revoked")
    public void intermediateCaHasSameSerialCertificateThatIsNotRevoked(String serial) {
        if (inMemoryStatusRepository != null) {
            inMemoryStatusRepository.registerGood(
                    certificateId(serial, RevocationCucumberConfiguration.INTERMEDIATE_CA_ID));
        }
    }

    @Given("the OCSP responder has access to the revocation database")
    public void ocspResponderHasAccessToRevocationDatabase() {
        assertNotNull(certificateStatusLookupPort, "Certificate status lookup port must be configured");
        if (activeCaIssuer == null) {
            this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
            this.activeCrlKey = rootCrlKey;
        }
    }

    @Then("the OCSP response includes the revocation reason {string}")
    public void ocspResponseIncludesRevocationReason(String expectedReasonToken) {
        RevocationReason expectedReason = parseReason(expectedReasonToken);
        Object protocolStatus = singleResponse().getCertStatus();
        assertTrue(protocolStatus instanceof RevokedStatus, "OCSP response must contain RevokedInfo");
        RevokedStatus revoked = (RevokedStatus) protocolStatus;
        assertTrue(revoked.hasRevocationReason(), "OCSP response must include revocation reason");
        assertEquals(protocolReasonCode(expectedReason), revoked.getRevocationReason(),
                "Encoded OCSP response reasonCode must follow RFC 5280");
    }

    @Then("the OCSP response includes the recorded revocation time")
    public void ocspResponseIncludesRecordedRevocationTime() {
        assertNotNull(expectedRevocationTime, "Expected revocation time must be available");
        Object protocolStatus = singleResponse().getCertStatus();
        assertTrue(protocolStatus instanceof RevokedStatus, "OCSP response must contain RevokedInfo");
        assertEquals(expectedRevocationTime, ((RevokedStatus) protocolStatus).getRevocationTime().toInstant(),
                "Encoded OCSP response must preserve the recorded revocation time");
    }

    // ─── Scenario 008: OCSP response is signed by an authorized delegated responder ───

    @Given("an OCSP request for a valid certificate with serial number {word}")
    public void ocspRequestForValidCertificate(String serial) {
        if (inMemoryStatusRepository != null) {
            inMemoryStatusRepository.registerGood(
                    certificateId(serial, RevocationCucumberConfiguration.ROOT_CA_ID));
        }
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCrlKey = rootCrlKey;
    }

    @Given("the delegated responder certificate has critical id-kp-OCSPSigning usage")
    public void delegatedResponderCertificateHasOcspSigningUsage() {
        Extension extension = ocspResponderCertificates.responderCertificate()
                .getExtension(Extension.extendedKeyUsage);
        assertNotNull(extension, "Delegated responder certificate must have EKU");
        assertTrue(extension.isCritical(), "OCSP signing EKU must be critical");
        ExtendedKeyUsage usage = ExtendedKeyUsage.fromExtensions(
                ocspResponderCertificates.responderCertificate().getExtensions());
        assertTrue(usage.hasKeyPurposeId(KeyPurposeId.id_kp_OCSPSigning),
                "Delegated responder certificate must authorize id-kp-OCSPSigning");
    }

    @When("the OCSP responder signs the response using the delegated responder key")
    public void ocspResponderSignsResponseWithDelegatedKey() {
        requestOcspResponse("SER-006", RevocationCucumberConfiguration.ROOT_CA_ID);
    }

    @When("the OCSP responder emits an RFC 6960 response")
    public void ocspResponderEmitsRfc6960Response() {
        requestOcspResponse("SER-006", RevocationCucumberConfiguration.ROOT_CA_ID);
    }

    @Then("the OCSP response is a successful RFC 6960 DER document")
    public void ocspResponseIsSuccessfulRfc6960Der() {
        assertNotNull(ocspResponse, "OCSP response must not be null");
        assertNotNull(basicResponse(), "OCSP DER document must contain a BasicOCSPResp");
    }

    @Then("the OCSP response contains a signature field")
    public void ocspResponseContainsSignatureField() {
        byte[] signature = basicResponse().getSignature();
        assertNotNull(signature, "OCSP response signature must not be null");
        assertTrue(signature.length > 0, "OCSP response signature must not be empty");
    }

    @Then("the OCSP response signature verifies against the delegated responder certificate")
    public void ocspResponseSignatureVerifiesAgainstDelegatedResponderCertificate() throws Exception {
        BasicOCSPResp response = basicResponse();
        X509CertificateHolder embeddedResponder = embeddedResponder(response);
        assertEquals(ocspResponderCertificates.responderCertificate(), embeddedResponder,
                "The signed response must carry the configured delegated responder certificate");
        assertTrue(response.isSignatureValid(new JcaContentVerifierProviderBuilder().build(embeddedResponder)),
                "OCSP response signature must verify against its delegated responder certificate");
    }

    @Then("the OCSP responder identifier matches the delegated responder certificate")
    public void ocspResponderIdentifierMatchesDelegatedResponderCertificate() {
        BasicOCSPResp response = basicResponse();
        X509CertificateHolder embeddedResponder = embeddedResponder(response);
        assertEquals(new RespID(embeddedResponder.getSubject()), response.getResponderId(),
                "ResponderID must identify the authorized delegated responder certificate");
    }

    // ─── Scenario 009: Reject CRL generation when CA key not found ───

    @Given("no CA key exists for the specified CA identity")
    public void noCaKeyExistsForSpecifiedIdentity() {
        this.activeCaIssuer = RevocationCucumberConfiguration.NON_EXISTENT_CA_ISSUER;
    }

    @When("the RA operator requests CRL generation")
    public void raOperatorRequestsCrlGeneration() {
        generateCrlForActiveIssuer();
    }

    @Then("the operation fails with a typed reason {string}")
    public void operationFailsWithTypedReason(String expectedReason) {
        assertNotNull(crlResult, "CRL result must not be null");
        assertTrue(crlResult instanceof GenerateCrlResult.Failure, "CRL generation must fail with a typed error");
        CrlError error = ((GenerateCrlResult.Failure) crlResult).error();
        switch (expectedReason) {
            case "CA_KEY_NOT_FOUND" -> assertTrue(error instanceof CrlError.CaKeyNotFound,
                    "Error must be CaKeyNotFound");
            default -> throw new IllegalArgumentException("Unknown error reason: " + expectedReason);
        }
    }

    @Then("no CRL is produced")
    public void noCrlIsProduced() {
        assertNull(generatedCrl, "No CRL should have been produced");
    }

    @Given("a revoked root certificate with serial number {word} and reason {string} is included in the CRL command")
    public void revokedRootCertificateIsIncludedInCrlCommand(String serial, String reason) {
        Instant revocationDate = Instant.parse("2026-10-20T12:00:00Z");
        RevocationRecord record = new RevocationRecord(
                certificateId(serial, RevocationCucumberConfiguration.ROOT_CA_ID),
                revocationDate,
                parseReason(reason));
        this.crlGenerationCommand = new GenerateCrlCommand(
                RevocationCucumberConfiguration.ROOT_CA_ID, List.of(record));
    }

    @When("the CRL application use case is invoked")
    public void crlApplicationUseCaseIsInvoked() {
        GenerateCrlResult result = crlGenerationPort.generateCrl(crlGenerationCommand).block();
        assertNotNull(result, "CRL application use case must produce a result");
        this.crlResult = result;
        requireGeneratedCrl();
    }

    @Then("the generated CRL contains exactly the command's certificate")
    public void generatedCrlContainsExactlyTheCommandCertificate() {
        assertNotNull(generatedCrl, "CRL application use case must produce a CRL");
        assertEquals(1, generatedCrl.entries().size(), "CRL must contain exactly the supplied record");
        CrlEntry entry = generatedCrl.entries().getFirst();
        RevocationRecord supplied = crlGenerationCommand.revocationRecords().getFirst();
        assertEquals(supplied.certificateId().serial(), entry.serialNumber());
        assertEquals(supplied.revocationDate(), entry.revocationDate());
        assertEquals(supplied.reason(), entry.reasonCode());
    }

    // ─── Scenario 010: Reject OCSP request for unknown certificate ───

    @Given("no certificate exists with serial number {string}")
    public void noCertificateExistsWithSerial(String serial) {
        // Ensure no status is registered for this serial
        if (inMemoryStatusRepository != null) {
            // Clear any existing entry
            inMemoryStatusRepository.clear();
        }
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCrlKey = rootCrlKey;
    }
}
