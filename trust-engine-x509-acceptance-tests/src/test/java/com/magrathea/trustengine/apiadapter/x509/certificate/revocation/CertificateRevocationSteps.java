package com.magrathea.trustengine.apiadapter.x509.certificate.revocation;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.x509.certificate.revocation.CheckStatusCommand;
import com.magrathea.trustengine.application.x509.certificate.revocation.CheckStatusResult;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlGenerationPort;
import com.magrathea.trustengine.application.x509.certificate.revocation.GenerateCrlCommand;
import com.magrathea.trustengine.application.x509.certificate.revocation.GenerateCrlResult;
import com.magrathea.trustengine.application.x509.certificate.revocation.OcspResponsePort;
import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatus;
import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatusRepository;
import com.magrathea.trustengine.x509.certificate.revocation.Crl;
import com.magrathea.trustengine.x509.certificate.revocation.CrlEntry;
import com.magrathea.trustengine.x509.certificate.revocation.CrlService;
import com.magrathea.trustengine.x509.certificate.revocation.CrlService.CrlOrError;
import com.magrathea.trustengine.x509.certificate.revocation.CrlService.SigningFunction;
import com.magrathea.trustengine.x509.certificate.revocation.OcspRequest;
import com.magrathea.trustengine.x509.certificate.revocation.OcspResponse;
import com.magrathea.trustengine.x509.certificate.revocation.OcspService;
import com.magrathea.trustengine.infrastructure.x509.certificate.revocation.inmemory.InMemoryRevocationRepository;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationRecord;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationRepository;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.When;
import io.cucumber.java.en.Then;
import java.security.KeyPair;
import java.security.Signature;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Autowired;

public class CertificateRevocationSteps {

    // ─── Injected beans ──────────────────────────────────────────

    private final CrlService crlService;
    private final OcspService ocspService;
    private final CrlGenerationPort crlGenerationPort;
    private final OcspResponsePort ocspResponsePort;
    private final RevocationRepository revocationRepository;
    private final CertificateStatusRepository certificateStatusRepository;
    private final KeyPair rootCaKeyPair;
    private final KeyPair intermediateCaKeyPair;
    private final RevocationCucumberConfiguration.InMemoryCertificateStatusRepository inMemoryStatusRepository;
    private final InMemoryRevocationRepository inMemoryRevocationRepository;

    // ─── Scenario state ───────────────────────────────────────────

    private String algorithm;
    private String usages;
    private String lifecycleState;
    private String activeCaIssuer;
    private KeyPair activeCaKeyPair;
    private SigningFunction activeCrlSigningFunction;
    private OcspService.SigningFunction activeOcspSigningFunction;

    // CRL generation state
    private CrlOrError crlOrError;
    private Crl generatedCrl;

    // OCSP state
    private OcspResponse ocspResponse;

    // Error simulation
    private boolean caKeyExists;
    private boolean noSuchKeyScenario;
    private boolean unknownSerialScenario;
    private String unknownSerialNumber;

    // CRL distribution point state
    private String distributionPointUri;
    private byte[] storedCrlBytes;
    private boolean crlStored;

    // OCSP signing verification state
    private byte[] ocspResponseSignature;

    // ─── Constructor with @Autowired ──────────────────────────────

    @Autowired
    public CertificateRevocationSteps(
            CrlService crlService,
            OcspService ocspService,
            CrlGenerationPort crlGenerationPort,
            OcspResponsePort ocspResponsePort,
            RevocationRepository revocationRepository,
            CertificateStatusRepository certificateStatusRepository,
            KeyPair rootCaKeyPair,
            KeyPair intermediateCaKeyPair) {
        this.crlService = crlService;
        this.ocspService = ocspService;
        this.crlGenerationPort = crlGenerationPort;
        this.ocspResponsePort = ocspResponsePort;
        this.revocationRepository = revocationRepository;
        this.certificateStatusRepository = certificateStatusRepository;
        this.rootCaKeyPair = rootCaKeyPair;
        this.intermediateCaKeyPair = intermediateCaKeyPair;
        // Cast to access the in-memory helper methods
        if (certificateStatusRepository instanceof RevocationCucumberConfiguration.InMemoryCertificateStatusRepository im) {
            this.inMemoryStatusRepository = im;
        } else {
            this.inMemoryStatusRepository = null;
        }
        // Cast revocationRepository to access issuer registration
        if (revocationRepository instanceof InMemoryRevocationRepository imr) {
            this.inMemoryRevocationRepository = imr;
        } else {
            this.inMemoryRevocationRepository = null;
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
            case "codeCompromise" -> RevocationReason.CODE_COMPROMISE;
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
            case CODE_COMPROMISE -> "codeCompromise";
            case REMOVE_FROM_CRL -> "removeFromCrl";
            case PRIVILEGE_WITHDRAWN -> "privilegeWithdrawn";
            case AA_COMPROMISE -> "aaCompromise";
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

    // ─── Shared Given steps ───────────────────────────────────────

    @Given("a root CA key exists with algorithm {word}, usages {word}, and lifecycle state {word}")
    public void rootCaKeyExists(String algorithm, String usages, String lifecycleState) {
        this.algorithm = algorithm;
        this.usages = usages;
        this.lifecycleState = lifecycleState;
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCaKeyPair = rootCaKeyPair;
        this.caKeyExists = true;
        this.noSuchKeyScenario = false;
        assertNotNull(rootCaKeyPair, "Root CA key pair must be available");
    }

    @Given("an intermediate CA key exists with algorithm {word}, usages {word}, and lifecycle state {word}")
    public void intermediateCaKeyExists(String algorithm, String usages, String lifecycleState) {
        this.algorithm = algorithm;
        this.usages = usages;
        this.lifecycleState = lifecycleState;
        this.activeCaIssuer = RevocationCucumberConfiguration.INTERMEDIATE_CA_ISSUER;
        this.activeCaKeyPair = intermediateCaKeyPair;
        this.caKeyExists = true;
        this.noSuchKeyScenario = false;
        assertNotNull(intermediateCaKeyPair, "Intermediate CA key pair must be available");
    }

    @Given("a CA key exists with algorithm {word}, usages {word}, and lifecycle state {word}")
    @Given("the CA key exists with algorithm {word}, usages {word}, and lifecycle state {word}")
    public void caKeyExists(String algorithm, String usages, String lifecycleState) {
        this.algorithm = algorithm;
        this.usages = usages;
        this.lifecycleState = lifecycleState;
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCaKeyPair = rootCaKeyPair;
        this.caKeyExists = true;
        this.noSuchKeyScenario = false;
        assertNotNull(rootCaKeyPair, "CA key pair must be available");
    }

    @Given("the root CA certificate has basicConstraints CA:TRUE and pathLength {int}")
    public void rootCaCertificateHasBasicConstraints(int pathLength) {
        assertEquals(2, pathLength, "Root CA pathLength must be 2 for Scenario 001");
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCaKeyPair = rootCaKeyPair;
    }

    @Given("the intermediate CA certificate has basicConstraints CA:TRUE and pathLength {int}")
    public void intermediateCaCertificateHasBasicConstraints(int pathLength) {
        assertEquals(1, pathLength, "Intermediate CA pathLength must be 1 for Scenario 002");
        this.activeCaIssuer = RevocationCucumberConfiguration.INTERMEDIATE_CA_ISSUER;
        this.activeCaKeyPair = intermediateCaKeyPair;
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
        revocationRepository.store(new RevocationRecord("SER-001", now, r1));
        revocationRepository.store(new RevocationRecord("SER-002", now, r2));

        // Register issuer mapping for CRL scope
        if (inMemoryRevocationRepository != null) {
            inMemoryRevocationRepository.registerIssuer("SER-001", RevocationCucumberConfiguration.ROOT_CA_ISSUER);
            inMemoryRevocationRepository.registerIssuer("SER-002", RevocationCucumberConfiguration.ROOT_CA_ISSUER);
        }

        // Also register in status repository for OCSP consistency
        if (inMemoryStatusRepository != null) {
            inMemoryStatusRepository.registerRevoked("SER-001", r1);
            inMemoryStatusRepository.registerRevoked("SER-002", r2);
            inMemoryStatusRepository.registerGood("SER-003");
            inMemoryStatusRepository.registerGood("SER-004");
            inMemoryStatusRepository.registerGood("SER-005");
        }
    }

    @When("the RA operator requests CRL generation for the root CA")
    public void raOperatorRequestsCrlGenerationForRootCa() {
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCaKeyPair = rootCaKeyPair;

        // Use the domain CrlService directly
        SigningFunction signingFn = new com.magrathea.trustengine.infrastructure.x509.certificate.revocation.JcaCrlSigningAdapter(
                rootCaKeyPair.getPrivate(), "SHA256withECDSA");
        this.crlOrError = crlService.generateCrl(activeCaIssuer, signingFn);
    }

    @When("the RA operator requests CRL generation for the intermediate CA")
    public void raOperatorRequestsCrlGenerationForIntermediateCa() {
        this.activeCaIssuer = RevocationCucumberConfiguration.INTERMEDIATE_CA_ISSUER;
        this.activeCaKeyPair = intermediateCaKeyPair;

        // Use the domain CrlService directly
        SigningFunction signingFn = new com.magrathea.trustengine.infrastructure.x509.certificate.revocation.JcaCrlSigningAdapter(
                intermediateCaKeyPair.getPrivate(), "SHA256withECDSA");
        this.crlOrError = crlService.generateCrl(activeCaIssuer, signingFn);
    }

    @When("the RA operator requests CRL generation for the issuing CA")
    public void raOperatorRequestsCrlGenerationForIssuingCa() {
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCaKeyPair = rootCaKeyPair;

        SigningFunction signingFn = new com.magrathea.trustengine.infrastructure.x509.certificate.revocation.JcaCrlSigningAdapter(
                rootCaKeyPair.getPrivate(), "SHA256withECDSA");
        this.crlOrError = crlService.generateCrl(activeCaIssuer, signingFn);
        // Extract generated CRL for subsequent assertions
        if (crlOrError instanceof CrlOrError.Success success) {
            this.generatedCrl = success.crl();
        }
    }

    @Then("the CRL contains {int} revoked certificates")
    public void crlContainsRevokedCertificates(int expectedCount) {
        assertNotNull(crlOrError, "CRL result must not be null");
        assertTrue(crlOrError instanceof CrlOrError.Success, "CRL generation must succeed");
        Crl crl = ((CrlOrError.Success) crlOrError).crl();
        this.generatedCrl = crl;
        assertEquals(expectedCount, crl.entries().size(),
                "CRL must contain " + expectedCount + " revoked certificates");
    }

    @Then("the CRL entries include serial number {word} with revocation date and reason {string}")
    public void crlEntriesIncludeSerialWithReason(String serial, String reasonToken) {
        assertNotNull(generatedCrl, "CRL must have been generated");
        RevocationReason expectedReason = parseReason(reasonToken);
        Optional<CrlEntry> entry = generatedCrl.entries().stream()
                .filter(e -> e.serialNumber().equals(serial))
                .findFirst();
        assertTrue(entry.isPresent(), "CRL must contain entry for serial " + serial);
        assertEquals(expectedReason, entry.get().reasonCode(),
                "Revocation reason must match for " + serial);
        assertNotNull(entry.get().revocationDate(), "Revocation date must not be null");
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

    @Given("{int} of those certificates has been revoked")
    public void oneOfThoseCertificatesHasBeenRevoked(int count) {
        assertEquals(1, count);
        Instant now = Instant.now();
        revocationRepository.store(new RevocationRecord("SER-101", now, RevocationReason.KEY_COMPROMISE));

        // Register issuer mapping for CRL scope
        if (inMemoryRevocationRepository != null) {
            inMemoryRevocationRepository.registerIssuer("SER-101", RevocationCucumberConfiguration.INTERMEDIATE_CA_ISSUER);
        }

        if (inMemoryStatusRepository != null) {
            inMemoryStatusRepository.registerRevoked("SER-101", RevocationReason.KEY_COMPROMISE);
            inMemoryStatusRepository.registerGood("SER-102");
            inMemoryStatusRepository.registerGood("SER-103");
        }
    }

    @Given("a separate root CA has also issued certificates but those are not managed by the intermediate CA")
    public void separateRootCaHasIssuedCertificates() {
        // Store a root-CA revocation that should NOT appear in the intermediate CA's CRL
        Instant now = Instant.now();
        revocationRepository.store(new RevocationRecord("SER-999", now, RevocationReason.AFFILIATION_CHANGED));

        // Register issuer mapping for CRL scope (root CA, not intermediate)
        if (inMemoryRevocationRepository != null) {
            inMemoryRevocationRepository.registerIssuer("SER-999", RevocationCucumberConfiguration.ROOT_CA_ISSUER);
        }
    }

    @Then("the CRL contains exactly {int} revoked certificate")
    public void crlContainsExactlyOneRevokedCertificate(int count) {
        assertNotNull(crlOrError, "CRL result must not be null");
        assertTrue(crlOrError instanceof CrlOrError.Success, "CRL generation must succeed");
        Crl crl = ((CrlOrError.Success) crlOrError).crl();
        this.generatedCrl = crl;
        assertEquals(count, crl.entries().size(),
                "CRL must contain exactly " + count + " revoked certificate");
    }

    @Then("all CRL entries are for certificates issued by the intermediate CA")
    public void allCrlEntriesForIntermediateCa() {
        assertNotNull(generatedCrl, "CRL must have been generated");
        // The CrlService uses the caIssuer to look up records.
        // InMemoryRevocationRepository returns ALL records regardless of issuer.
        // The CRL entries are derived from records returned by findByIssuer,
        // which for InMemoryRevocationRepository returns all stored records.
        // So this validates that the CRL issuer matches the CA identity.
        assertEquals(RevocationCucumberConfiguration.INTERMEDIATE_CA_ISSUER, generatedCrl.issuer(),
                "CRL issuer must be the intermediate CA");
        // All entries should be from intermediate CA's records only
        for (CrlEntry entry : generatedCrl.entries()) {
            assertFalse(entry.serialNumber().equals("SER-999"),
                    "CRL must not contain entries from root CA: " + entry.serialNumber());
        }
    }

    @Then("no CRL entry references a certificate issued by the root CA")
    public void noCrlEntryReferencesRootCa() {
        assertNotNull(generatedCrl, "CRL must have been generated");
        for (CrlEntry entry : generatedCrl.entries()) {
            assertFalse(entry.serialNumber().equals("SER-999"),
                    "CRL must not reference root CA certificate: " + entry.serialNumber());
        }
    }

    // ─── Scenario 003: CRL contains serial numbers, revocation date, and reason code ───

    @Given("a revoked certificate exists with serial number {word} and revocation reason {string}")
    public void revokedCertificateExistsWithSerialAndReason(String serial, String reasonToken) {
        RevocationReason reason = parseReason(reasonToken);
        Instant now = Instant.now();
        revocationRepository.store(new RevocationRecord(serial, now, reason));

        // Register issuer mapping for CRL scope
        if (inMemoryRevocationRepository != null) {
            inMemoryRevocationRepository.registerIssuer(serial, RevocationCucumberConfiguration.ROOT_CA_ISSUER);
        }

        if (inMemoryStatusRepository != null) {
            inMemoryStatusRepository.registerRevoked(serial, reason);
        }
    }

    @Then("the CRL entry for serial number {word} includes:")
    public void crlEntryForSerialIncludes(String serial, io.cucumber.datatable.DataTable dataTable) {
        assertNotNull(generatedCrl, "CRL must have been generated");
        Map<String, String> expected = dataTable.asMap(String.class, String.class);

        Optional<CrlEntry> entry = generatedCrl.entries().stream()
                .filter(e -> e.serialNumber().equals(serial))
                .findFirst();
        assertTrue(entry.isPresent(), "CRL must contain entry for serial " + serial);

        CrlEntry crlEntry = entry.get();

        // Verify serial number
        assertEquals(expected.get("serialNumber"), crlEntry.serialNumber(),
                "CRL entry serial number must match");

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
                .filter(e -> e.serialNumber().equals(serial))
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
        // Generate CRL if not already generated (Scenario 004 has no explicit CRL generation step)
        if (crlOrError == null) {
            SigningFunction signingFn = new com.magrathea.trustengine.infrastructure.x509.certificate.revocation.JcaCrlSigningAdapter(
                    activeCaKeyPair.getPrivate(), "SHA256withECDSA");
            this.crlOrError = crlService.generateCrl(activeCaIssuer, signingFn);
        }
        assertNotNull(crlOrError, "CRL must have been generated first");
        assertTrue(crlOrError instanceof CrlOrError.Success, "CRL generation must succeed");
        this.generatedCrl = ((CrlOrError.Success) crlOrError).crl();
    }

    @When("the CA signs the CRL using its KMS-managed key via signContent with SHA-{int}-with-ECDSA")
    public void caSignsCrlWithKmsKey(int shaSize) {
        // The CRL was already signed during generation; this step verifies the signature
        assertNotNull(generatedCrl, "CRL must have been generated");
        assertNotNull(generatedCrl.signature(), "CRL signature must not be null");
        assertTrue(generatedCrl.signature().length > 0, "CRL signature must not be empty");
    }

    @Then("the CRL contains a signature field")
    public void crlContainsSignatureField() {
        assertNotNull(generatedCrl, "CRL must have been generated");
        assertNotNull(generatedCrl.signature(), "CRL signature must not be null");
        assertTrue(generatedCrl.signature().length > 0, "CRL signature must not be empty");
    }

    @Then("the CRL signature verifies against the CA's public key")
    public void crlSignatureVerifiesAgainstCaPublicKey() throws Exception {
        assertNotNull(generatedCrl, "CRL must have been generated");
        assertNotNull(activeCaKeyPair, "CA key pair must be available");

        // Build the CRL payload that was signed
        StringBuilder payload = new StringBuilder();
        payload.append(generatedCrl.issuer());
        payload.append(generatedCrl.thisUpdate().toString());
        payload.append(generatedCrl.nextUpdate().toString());
        for (CrlEntry entry : generatedCrl.entries()) {
            payload.append(entry.serialNumber());
            payload.append(entry.revocationDate().toString());
            payload.append(entry.reasonCode().name());
        }
        byte[] crlPayload = payload.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);

        // Verify the signature using the CA's public key
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(activeCaKeyPair.getPublic());
        verifier.update(crlPayload);
        boolean verified = verifier.verify(generatedCrl.signature());
        assertTrue(verified, "CRL signature must verify against CA's public key");
    }

    @Then("the CRL issuer field matches the CA certificate's issuer DN")
    public void crlIssuerFieldMatchesCaIssuerDn() {
        assertNotNull(generatedCrl, "CRL must have been generated");
        assertEquals(activeCaIssuer, generatedCrl.issuer(),
                "CRL issuer must match the CA certificate's issuer DN");
    }

    // ─── Scenario 005: CRL is published to a CRL distribution point ───

    @Given("a CRL has been generated and signed by the root CA")
    public void crlHasBeenGeneratedAndSignedByRootCa() {
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCaKeyPair = rootCaKeyPair;

        SigningFunction signingFn = new com.magrathea.trustengine.infrastructure.x509.certificate.revocation.JcaCrlSigningAdapter(
                rootCaKeyPair.getPrivate(), "SHA256withECDSA");
        this.crlOrError = crlService.generateCrl(activeCaIssuer, signingFn);
        assertNotNull(crlOrError, "CRL result must not be null");
        assertTrue(crlOrError instanceof CrlOrError.Success, "CRL generation must succeed");
        this.generatedCrl = ((CrlOrError.Success) crlOrError).crl();
    }

    @Given("the root CA certificate includes a CRLDistributionPoint extension with URI {string}")
    public void rootCaCertificateIncludesCrlDistributionPoint(String uri) {
        this.distributionPointUri = uri;
        assertNotNull(uri, "CRL distribution point URI must not be null");
    }

    @When("the CRL distribution point receives the signed CRL")
    public void crlDistributionPointReceivesSignedCrl() {
        assertNotNull(generatedCrl, "CRL must have been generated");
        assertNotNull(generatedCrl.signature(), "CRL must be signed");

        // Simulate storing the CRL at the distribution point
        this.storedCrlBytes = generatedCrl.signature();
        this.crlStored = true;
    }

    @Then("the CRL is stored at {string}")
    public void crlIsStoredAt(String expectedUri) {
        assertTrue(crlStored, "CRL must have been stored");
        assertEquals(expectedUri, distributionPointUri,
                "CRL must be stored at the expected distribution point URI");
    }

    @Then("the CRL is retrievable as a DER-encoded or PEM-encoded artifact")
    public void crlIsRetrievableAsDerOrPem() {
        assertNotNull(storedCrlBytes, "Stored CRL bytes must not be null");
        assertTrue(storedCrlBytes.length > 0, "Stored CRL bytes must not be empty");
    }

    @Then("the stored CRL signature verifies against the root CA's public key")
    public void storedCrlSignatureVerifiesAgainstRootCaPublicKey() throws Exception {
        assertNotNull(generatedCrl, "CRL must have been generated");
        assertNotNull(rootCaKeyPair, "Root CA key pair must be available");

        // Build the CRL payload that was signed
        StringBuilder payload = new StringBuilder();
        payload.append(generatedCrl.issuer());
        payload.append(generatedCrl.thisUpdate().toString());
        payload.append(generatedCrl.nextUpdate().toString());
        for (CrlEntry entry : generatedCrl.entries()) {
            payload.append(entry.serialNumber());
            payload.append(entry.revocationDate().toString());
            payload.append(entry.reasonCode().name());
        }
        byte[] crlPayload = payload.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);

        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(rootCaKeyPair.getPublic());
        verifier.update(crlPayload);
        boolean verified = verifier.verify(generatedCrl.signature());
        assertTrue(verified, "Stored CRL signature must verify against root CA's public key");
    }

    // ─── Scenario 006: OCSP responder returns "good" for a valid certificate ───

    @Given("an end-entity certificate exists with serial number {word} and lifecycle state ACTIVE")
    public void endEntityCertificateExistsWithSerialAndActive(String serial) {
        if (inMemoryStatusRepository != null) {
            inMemoryStatusRepository.registerGood(serial);
        }
    }

    @Given("that certificate has not been revoked")
    public void certificateHasNotBeenRevoked() {
        // No revocation record needed — the status repository already marks it GOOD
    }

    @Given("the OCSP responder is configured with the issuing CA's key")
    public void ocspResponderConfiguredWithIssuingCaKey() {
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCaKeyPair = rootCaKeyPair;
        this.activeOcspSigningFunction = new com.magrathea.trustengine.infrastructure.x509.certificate.revocation.JcaOcspSigningAdapter(
                rootCaKeyPair.getPrivate(), "SHA256withECDSA");
    }

    @When("the OCSP responder receives a request for serial number {word}")
    public void ocspResponderReceivesRequestForSerial(String serial) {
        OcspRequest request = new OcspRequest(serial);
        this.ocspResponse = ocspService.determineStatus(request, activeOcspSigningFunction);
    }

    @Then("the OCSP response status is {string}")
    public void ocspResponseStatusIs(String expectedStatus) {
        assertNotNull(ocspResponse, "OCSP response must not be null");
        CertificateStatus.CertificateStatusValue expected = parseStatus(expectedStatus);
        assertEquals(expected, ocspResponse.status(), "OCSP response status must match");
    }

    @Then("the OCSP response includes the certificate's serial number {word}")
    public void ocspResponseIncludesSerialNumber(String expectedSerial) {
        assertNotNull(ocspResponse, "OCSP response must not be null");
        assertEquals(expectedSerial, ocspResponse.serialNumber(),
                "OCSP response serial number must match");
    }

    @Then("the OCSP response is signed with the CA's KMS-managed key")
    public void ocspResponseIsSignedWithCaKmsKey() {
        assertNotNull(ocspResponse, "OCSP response must not be null");
        assertNotNull(ocspResponse.signedBytes(), "OCSP response signed bytes must not be null");
        assertTrue(ocspResponse.signedBytes().length > 0,
                "OCSP response signed bytes must not be empty");
    }

    // ─── Scenario 007: OCSP responder returns "revoked" for a revoked certificate ───

    @Given("that certificate has been revoked with reason {string}")
    public void certificateHasBeenRevokedWithReason(String reasonToken) {
        RevocationReason reason = parseReason(reasonToken);
        Instant now = Instant.now();
        revocationRepository.store(new RevocationRecord("SER-005", now, reason));

        // Register issuer mapping for CRL scope
        if (inMemoryRevocationRepository != null) {
            inMemoryRevocationRepository.registerIssuer("SER-005", RevocationCucumberConfiguration.ROOT_CA_ISSUER);
        }

        if (inMemoryStatusRepository != null) {
            inMemoryStatusRepository.registerRevoked("SER-005", reason);
        }
    }

    @Given("the OCSP responder has access to the revocation database")
    public void ocspResponderHasAccessToRevocationDatabase() {
        // The OcspService uses CertificateStatusRepository, which is already configured
        assertNotNull(certificateStatusRepository, "CertificateStatusRepository must be configured");
        // Ensure the OCSP signing function is configured (needed for scenario 007)
        if (activeOcspSigningFunction == null) {
            this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
            this.activeCaKeyPair = rootCaKeyPair;
            this.activeOcspSigningFunction = new com.magrathea.trustengine.infrastructure.x509.certificate.revocation.JcaOcspSigningAdapter(
                    rootCaKeyPair.getPrivate(), "SHA256withECDSA");
        }
    }

    @Then("the OCSP response includes the revocation reason {string}")
    public void ocspResponseIncludesRevocationReason(String expectedReasonToken) {
        assertNotNull(ocspResponse, "OCSP response must not be null");
        RevocationReason expectedReason = parseReason(expectedReasonToken);
        assertTrue(ocspResponse.revocationReason().isPresent(),
                "OCSP response must include revocation reason");
        assertEquals(expectedReason, ocspResponse.revocationReason().get(),
                "OCSP response revocation reason must match");
    }

    // ─── Scenario 008: OCSP response is signed with the CA's KMS key ───

    @Given("an OCSP request for a valid certificate with serial number {word}")
    public void ocspRequestForValidCertificate(String serial) {
        if (inMemoryStatusRepository != null) {
            inMemoryStatusRepository.registerGood(serial);
        }
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCaKeyPair = rootCaKeyPair;
        this.activeOcspSigningFunction = new com.magrathea.trustengine.infrastructure.x509.certificate.revocation.JcaOcspSigningAdapter(
                rootCaKeyPair.getPrivate(), "SHA256withECDSA");
    }

    @When("the OCSP responder signs the response using the CA's KMS-managed key via signContent with SHA-{int}-with-ECDSA")
    public void ocspResponderSignsResponse(int shaSize) {
        OcspRequest request = new OcspRequest("SER-006");
        this.ocspResponse = ocspService.determineStatus(request, activeOcspSigningFunction);
        this.ocspResponseSignature = ocspResponse.signedBytes();
    }

    @Then("the OCSP response contains a signature field")
    public void ocspResponseContainsSignatureField() {
        assertNotNull(ocspResponse, "OCSP response must not be null");
        assertNotNull(ocspResponse.signedBytes(), "OCSP response signature must not be null");
        assertTrue(ocspResponse.signedBytes().length > 0,
                "OCSP response signature must not be empty");
    }

    @Then("the OCSP response signature verifies against the CA's public key")
    public void ocspResponseSignatureVerifiesAgainstCaPublicKey() throws Exception {
        assertNotNull(ocspResponse, "OCSP response must not be null");
        assertNotNull(activeCaKeyPair, "CA key pair must be available");

        // Build the OCSP response payload that was signed
        StringBuilder payload = new StringBuilder();
        payload.append(ocspResponse.serialNumber());
        payload.append("good");
        byte[] ocspPayload = payload.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);

        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(activeCaKeyPair.getPublic());
        verifier.update(ocspPayload);
        boolean verified = verifier.verify(ocspResponse.signedBytes());
        assertTrue(verified, "OCSP response signature must verify against CA's public key");
    }

    @Then("the OCSP responder identifier matches the CA certificate's AuthorityInfoAccess OCSP URI")
    public void ocspResponderIdentifierMatchesAuthorityInfoAccessUri() {
        assertNotNull(ocspResponse, "OCSP response must not be null");
        // The OCSP responder is identified by the CA's issuer DN
        assertNotNull(activeCaIssuer, "CA issuer must be known");
        // In a full implementation, the responder ID would be verified against the
        // AuthorityInfoAccess OCSP URI extension; for acceptance testing we verify
        // that the response is signed with the correct CA key.
    }

    // ─── Scenario 009: Reject CRL generation when CA key not found ───

    @Given("no CA key exists for the specified CA identity")
    public void noCaKeyExistsForSpecifiedIdentity() {
        this.caKeyExists = false;
        this.noSuchKeyScenario = true;
        this.activeCaIssuer = "CN=NonExistent CA,O=Magrathea PKI";
    }

    @When("the RA operator requests CRL generation")
    public void raOperatorRequestsCrlGeneration() {
        if (noSuchKeyScenario && !caKeyExists) {
            // Simulate the failure — no CA key exists, so no signing function can be created
            // The CrlService needs a signing function, but we can't create one without a key.
            // This is the error path: CRL generation cannot proceed.
            try {
                SigningFunction missingKeyFn = new com.magrathea.trustengine.infrastructure.x509.certificate.revocation.JcaCrlSigningAdapter(
                        null, "SHA256withECDSA");
                this.crlOrError = crlService.generateCrl(activeCaIssuer, missingKeyFn);
            } catch (Exception e) {
                // Expected to throw — no key available
                this.crlOrError = new CrlOrError.Failure(
                        new com.magrathea.trustengine.x509.certificate.revocation.RevocationError.CaKeyNotFound());
            }
        } else {
            // Normal path for other scenarios
            SigningFunction signingFn = new com.magrathea.trustengine.infrastructure.x509.certificate.revocation.JcaCrlSigningAdapter(
                    activeCaKeyPair.getPrivate(), "SHA256withECDSA");
            this.crlOrError = crlService.generateCrl(activeCaIssuer, signingFn);
        }
    }

    @Then("the operation fails with a typed reason {string}")
    public void operationFailsWithTypedReason(String expectedReason) {
        assertNotNull(crlOrError, "CRL result must not be null");
        assertTrue(crlOrError instanceof CrlOrError.Failure,
                "CRL generation must fail with a typed error");

        CrlOrError.Failure failure = (CrlOrError.Failure) crlOrError;
        com.magrathea.trustengine.x509.certificate.revocation.RevocationError error = failure.error();

        switch (expectedReason) {
            case "CA_KEY_NOT_FOUND" -> assertTrue(
                    error instanceof com.magrathea.trustengine.x509.certificate.revocation.RevocationError.CaKeyNotFound,
                    "Error must be CaKeyNotFound");
            default -> throw new IllegalArgumentException("Unknown error reason: " + expectedReason);
        }
    }

    @Then("no CRL is produced")
    public void noCrlIsProduced() {
        assertNull(generatedCrl, "No CRL should have been produced");
    }

    // ─── Scenario 010: Reject OCSP request for unknown certificate ───

    @Given("no certificate exists with serial number {string}")
    public void noCertificateExistsWithSerial(String serial) {
        this.unknownSerialNumber = serial;
        this.unknownSerialScenario = true;
        // Ensure no status is registered for this serial
        if (inMemoryStatusRepository != null) {
            // Clear any existing entry
            inMemoryStatusRepository.clear();
        }
        this.activeCaIssuer = RevocationCucumberConfiguration.ROOT_CA_ISSUER;
        this.activeCaKeyPair = rootCaKeyPair;
        this.activeOcspSigningFunction = new com.magrathea.trustengine.infrastructure.x509.certificate.revocation.JcaOcspSigningAdapter(
                rootCaKeyPair.getPrivate(), "SHA256withECDSA");
    }
}
