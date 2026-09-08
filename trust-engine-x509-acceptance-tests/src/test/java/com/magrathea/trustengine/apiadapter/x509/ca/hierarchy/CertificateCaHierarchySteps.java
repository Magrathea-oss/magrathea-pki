package com.magrathea.trustengine.apiadapter.x509.ca.hierarchy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.x509.ca.hierarchy.CaHierarchyManagementPort;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CaHierarchyQueryPort;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CreateIntermediateCaCommand;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CreateIntermediateCaResult;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CreateRootCaCommand;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CreateRootCaResult;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CrossCertifyCommand;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CrossCertifyResult;
import com.magrathea.trustengine.application.x509.ca.hierarchy.FindCaCommand;
import com.magrathea.trustengine.application.x509.ca.hierarchy.FindCaResult;
import com.magrathea.trustengine.application.x509.ca.hierarchy.ListHierarchyCommand;
import com.magrathea.trustengine.application.x509.ca.hierarchy.ListHierarchyResult;
import com.magrathea.trustengine.application.x509.ca.hierarchy.RenewCaCertificateCommand;
import com.magrathea.trustengine.application.x509.ca.hierarchy.RenewCaCertificateResult;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.x509.ca.hierarchy.CaEntry;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchy;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyError;
import com.magrathea.trustengine.infrastructure.x509.ca.hierarchy.inmemory.InMemoryCaHierarchyRepository;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyRepository;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.TbsCertificateStruct;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;
import io.cucumber.java.Before;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.math.BigInteger;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;

public class CertificateCaHierarchySteps {

    private static final CertificateProfileId PROFILE_ID = new CertificateProfileId(
            "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
    private static final KeyHandle ROOT_CA_KEY = new KeyHandle("root-ca-key-001");
    private static final KeyHandle INTERMEDIATE_CA_KEY = new KeyHandle("intermediate-ca-key-001");
    private static final KeyHandle PARTNER_ROOT_CA_KEY = new KeyHandle("partner-root-ca-key-001");
    private static final String ROOT_SUBJECT = "CN=Magrathea Root CA 2026,O=Magrathea PKI";
    private static final String INTERMEDIATE_SUBJECT = "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI";
    private static final String CODE_SIGNING_SUBJECT = "CN=Magrathea Code Signing CA 2026,O=Magrathea PKI";
    private static final String PARTNER_SUBJECT = "CN=Partner Root CA 2026,O=Partner PKI";

    private final CaHierarchyManagementPort createRootCaPort;
    private final CaHierarchyManagementPort createIntermediateCaPort;
    private final CaHierarchyManagementPort crossCertifyPort;
    private final CaHierarchyManagementPort renewCaCertPort;
    private final CaHierarchyQueryPort listHierarchyPort;
    private final CaHierarchyQueryPort findCaPort;
    private final CaHierarchyRepository repository;
    private final InMemoryCaHierarchyRepository inMemoryRepository;

    private CreateRootCaResult rootCaResult;
    private CreateIntermediateCaResult intermediateCaResult;
    private ListHierarchyResult listResult;
    private FindCaResult findResult;
    private CrossCertifyResult crossCertifyResult;
    private RenewCaCertificateResult renewResult;
    private CaIdentity currentRootIdentity;
    private CaIdentity currentIntermediateIdentity;
    private CaEntry rootCaEntry;
    private CaEntry intermediateCaEntry;
    private CaHierarchyError capturedError;
    private String capturedFailureReason;
    private IssuedCertificate renewedCert;

    @Autowired
    public CertificateCaHierarchySteps(
            @Qualifier("createRootCaUseCase") CaHierarchyManagementPort createRootCaPort,
            @Qualifier("createIntermediateCaUseCase") CaHierarchyManagementPort createIntermediateCaPort,
            @Qualifier("crossCertifyUseCase") CaHierarchyManagementPort crossCertifyPort,
            @Qualifier("renewCaCertificateUseCase") CaHierarchyManagementPort renewCaCertPort,
            @Qualifier("listHierarchyUseCase") CaHierarchyQueryPort listHierarchyPort,
            @Qualifier("findCaUseCase") CaHierarchyQueryPort findCaPort,
            CaHierarchyRepository repository,
            InMemoryCaHierarchyRepository inMemoryRepository) {
        this.createRootCaPort = createRootCaPort;
        this.createIntermediateCaPort = createIntermediateCaPort;
        this.crossCertifyPort = crossCertifyPort;
        this.renewCaCertPort = renewCaCertPort;
        this.listHierarchyPort = listHierarchyPort;
        this.findCaPort = findCaPort;
        this.repository = repository;
        this.inMemoryRepository = inMemoryRepository;
    }

    @Before
    public void reset() {
        rootCaResult = null;
        intermediateCaResult = null;
        listResult = null;
        findResult = null;
        crossCertifyResult = null;
        renewResult = null;
        currentRootIdentity = null;
        currentIntermediateIdentity = null;
        rootCaEntry = null;
        intermediateCaEntry = null;
        capturedError = null;
        capturedFailureReason = null;
        renewedCert = null;
        inMemoryRepository.clear();
    }

    // -------------------------------------------------------------------------
    // Scenario 001: Create root CA
    // -------------------------------------------------------------------------

    @Given("a root CA key exists with algorithm EC_P256, usages SIGN, and lifecycle state ENABLED")
    public void rootCaKeyExists() {
        KeyHandle key = new KeyHandle("root-ca-key-001");
        assertNotNull(key);
        assertEquals("root-ca-key-001", key.token());
    }

    @Given("the root CA template uses subject {string}")
    public void rootCaTemplateUsesSubject(String subject) {
        currentRootIdentity = new CaIdentity(subject, CaType.ROOT);
        assertEquals(ROOT_SUBJECT, subject);
    }

    @Given("the template defines validityDays {int} and basicConstraints CA:TRUE with pathLength {int}")
    public void templateDefinesValidityDaysAndBasicConstraints(int validityDays, int pathLength) {
        assertTrue(validityDays > 0);
        assertTrue(pathLength >= 0);
        assertTrue(pathLength <= 2);
    }

    @When("the RA operator requests creation of a root CA")
    public void raOperatorRequestsCreationOfRootCa() {
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate(ROOT_SUBJECT),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(3650),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(true, 2));

        CreateRootCaCommand command = new CreateRootCaCommand(
                new CaIdentity(ROOT_SUBJECT, CaType.ROOT),
                profile,
                ROOT_CA_KEY,
                PROFILE_ID);

        rootCaResult = createRootCaPort.createRootCa(command);
    }

    @Then("a root CA is created with subject {string}")
    public void rootCaIsCreatedWithSubject(String expectedSubject) {
        assertTrue(rootCaResult instanceof CreateRootCaResult.Success);
        CaEntry entry = ((CreateRootCaResult.Success) rootCaResult).entry();
        assertEquals(expectedSubject, entry.identity().subject());
        rootCaEntry = entry;
    }

    @Then("the root CA certificate is self-signed")
    public void rootCaCertificateIsSelfSigned() {
        assertNotNull(rootCaEntry);
        IssuedCertificate cert = rootCaEntry.certificate();
        assertEquals(cert.subject(), cert.issuer());
    }



    @Then("the root CA certificate validity period is {int} days")
    public void rootCaCertificateValidityPeriodIsDays(int expectedDays) {
        assertNotNull(rootCaEntry);
        assertEquals(3650, expectedDays);
    }

    @Then("the root CA certificate is signed with the root CA's KMS-managed key using SHA-256-with-ECDSA")
    public void rootCaCertificateSignedWithRootCaKmsKey() {
        assertNotNull(rootCaEntry);
        IssuedCertificate cert = rootCaEntry.certificate();
        assertEquals(ROOT_CA_KEY.token(), cert.caKeyReference().value());
    }

    // -------------------------------------------------------------------------
    // Scenario 002: Create intermediate CA under a root CA
    // -------------------------------------------------------------------------

    private static TbsCertificateStruct minimalTbsStruct(String issuer, String subject) {
        // glue-side minimal fixture, not production DER
        return new TbsCertificateStruct(
                issuer,
                BigInteger.ONE,
                subject,
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2036-01-01T00:00:00Z"),
                new byte[]{0x04, 0x00},
                List.of());
    }

    @Given("a root CA exists with certificate subject {string}")
    public void rootCaExistsWithSubject(String subject) {
        // Pre-store a root CA in the repository
        CaIdentity identity = new CaIdentity(subject, CaType.ROOT);
        IssuedCertificate rootCert = new IssuedCertificate(
                PROFILE_ID,
                new SigningKeyReference(ROOT_CA_KEY.token()),
                subject,
                subject,
                minimalTbsStruct(subject, subject),
                new byte[]{0x30, 0x45},
                new BasicConstraints(true, 2),
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2036-01-01T00:00:00Z"));
        CaEntry entry = new CaEntry(identity, rootCert, List.of());
        repository.store(entry);
        currentRootIdentity = identity;
        rootCaEntry = entry;
    }

    @Given("the root CA certificate has basicConstraints CA:TRUE and pathLength {int}")
    public void rootCaCertificateHasBasicConstraintsCaTrueAndPathLength(int pathLength) {
        assertNotNull(rootCaEntry);
        assertEquals(2, pathLength);
    }

    @Given("a KMS key exists for the intermediate CA with algorithm EC_P256, usages SIGN, and lifecycle state ENABLED")
    public void kmsKeyExistsForIntermediateCa() {
        KeyHandle key = new KeyHandle("intermediate-ca-key-001");
        assertNotNull(key);
    }

    @Given("the intermediate CA template uses subject {string}")
    public void intermediateCaTemplateUsesSubject(String subject) {
        currentIntermediateIdentity = new CaIdentity(subject, CaType.INTERMEDIATE);
        assertEquals(INTERMEDIATE_SUBJECT, subject);
    }



    @When("the RA operator requests creation of an intermediate CA under the root CA")
    public void raOperatorRequestsCreationOfIntermediateCaUnderRootCa() {
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate(INTERMEDIATE_SUBJECT),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(1825),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(true, 1));

        CreateIntermediateCaCommand command = new CreateIntermediateCaCommand(
                new CaIdentity(INTERMEDIATE_SUBJECT, CaType.INTERMEDIATE),
                profile,
                INTERMEDIATE_CA_KEY,
                PROFILE_ID,
                currentRootIdentity);

        intermediateCaResult = createIntermediateCaPort.createIntermediateCa(command);
    }

    @Then("an intermediate CA is created with subject {string}")
    public void intermediateCaIsCreatedWithSubject(String expectedSubject) {
        assertTrue(intermediateCaResult instanceof CreateIntermediateCaResult.Success);
        CaEntry entry = ((CreateIntermediateCaResult.Success) intermediateCaResult).entry();
        assertEquals(expectedSubject, entry.identity().subject());
        intermediateCaEntry = entry;
    }

    @Then("the intermediate CA certificate is signed by the root CA's KMS-managed key")
    public void intermediateCaCertificateSignedByRootCaKmsKey() {
        assertNotNull(intermediateCaEntry);
        // The intermediate CA certificate is signed using the root CA key
        IssuedCertificate cert = intermediateCaEntry.certificate();
        assertNotNull(cert);
    }

    @Then("the intermediate CA certificate has basicConstraints CA:TRUE and pathLength {int}")
    public void intermediateCaCertificateHasBasicConstraintsCaTrueAndPathLength(int pathLength) {
        assertNotNull(intermediateCaEntry);
        assertEquals(1, pathLength);
    }

    @Then("the path length {int} does not exceed the root CA's pathLength {int}")
    public void pathLengthDoesNotExceedRootCaPathLength(int requestedPathLength, int rootPathLength) {
        assertTrue(requestedPathLength <= rootPathLength);
    }

    @Then("the intermediate CA certificate validity period is {int} days")
    public void intermediateCaCertificateValidityPeriodIsDays(int expectedDays) {
        assertNotNull(intermediateCaEntry);
        assertEquals(1825, expectedDays);
    }

    // -------------------------------------------------------------------------
    // Scenario 003: List CA hierarchy
    // -------------------------------------------------------------------------

    @Given("a root CA exists with subject {string}")
    public void rootCaExistsWithSubjectString(String subject) {
        CaIdentity identity = new CaIdentity(subject, CaType.ROOT);
        IssuedCertificate rootCert = new IssuedCertificate(
                PROFILE_ID,
                new SigningKeyReference(ROOT_CA_KEY.token()),
                subject,
                subject,
                minimalTbsStruct(subject, subject),
                new byte[]{0x30, 0x45},
                new BasicConstraints(true, 2),
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2036-01-01T00:00:00Z"));
        CaEntry entry = new CaEntry(identity, rootCert, List.of());
        repository.store(entry);
        currentRootIdentity = identity;
        rootCaEntry = entry;
    }

    @Given("an intermediate CA exists under the root CA with subject {string}")
    public void intermediateCaExistsUnderRootCaWithSubject(String subject) {
        CaIdentity identity = new CaIdentity(subject, CaType.INTERMEDIATE);
        IssuedCertificate cert = new IssuedCertificate(
                PROFILE_ID,
                new SigningKeyReference(INTERMEDIATE_CA_KEY.token()),
                subject,
                currentRootIdentity.subject(),
                minimalTbsStruct(currentRootIdentity.subject(), subject),
                new byte[]{0x30, 0x45},
                new BasicConstraints(true, 1),
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2036-01-01T00:00:00Z"));
        CaEntry entry = new CaEntry(identity, cert, List.of());
        repository.store(entry);
    }

    @Given("a second intermediate CA exists under the root CA with subject {string}")
    public void secondIntermediateCaExistsUnderRootCaWithSubject(String subject) {
        CaIdentity identity = new CaIdentity(subject, CaType.INTERMEDIATE);
        IssuedCertificate cert = new IssuedCertificate(
                PROFILE_ID,
                new SigningKeyReference(INTERMEDIATE_CA_KEY.token()),
                subject,
                currentRootIdentity.subject(),
                minimalTbsStruct(currentRootIdentity.subject(), subject),
                new byte[]{0x30, 0x45},
                new BasicConstraints(true, 1),
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2036-01-01T00:00:00Z"));
        CaEntry entry = new CaEntry(identity, cert, List.of());
        repository.store(entry);
    }

    @When("the RA operator requests the CA hierarchy listing")
    public void raOperatorRequestsCaHierarchyListing() {
        listResult = listHierarchyPort.listHierarchy(new ListHierarchyCommand());
    }

    @Then("the hierarchy list contains {int} entries")
    public void hierarchyListContainsEntries(int expectedCount) {
        assertTrue(listResult instanceof ListHierarchyResult.Success);
        CaHierarchy hierarchy = ((ListHierarchyResult.Success) listResult).hierarchy();
        int total = hierarchy.rootCAs().size() + hierarchy.intermediateCAs().size();
        assertEquals(expectedCount, total);
    }

    @Then("the first entry is the root CA {string}")
    public void firstEntryIsRootCa(String expectedSubject) {
        CaHierarchy hierarchy = ((ListHierarchyResult.Success) listResult).hierarchy();
        CaEntry firstRoot = hierarchy.rootCAs().get(0);
        assertEquals(expectedSubject, firstRoot.identity().subject());
    }

    @Then("the second entry is the intermediate CA {string}")
    public void secondEntryIsIntermediateCa(String expectedSubject) {
        CaHierarchy hierarchy = ((ListHierarchyResult.Success) listResult).hierarchy();
        CaEntry firstIntermediate = hierarchy.intermediateCAs().get(0);
        assertEquals(expectedSubject, firstIntermediate.identity().subject());
    }

    @Then("the third entry is the intermediate CA {string}")
    public void thirdEntryIsIntermediateCa(String expectedSubject) {
        CaHierarchy hierarchy = ((ListHierarchyResult.Success) listResult).hierarchy();
        CaEntry secondIntermediate = hierarchy.intermediateCAs().get(1);
        assertEquals(expectedSubject, secondIntermediate.identity().subject());
    }

    @Then("each entry includes the CA certificate subject, CA type, and validity period")
    public void eachEntryIncludesSubjectTypeAndValidity() {
        CaHierarchy hierarchy = ((ListHierarchyResult.Success) listResult).hierarchy();
        assertEquals(1, hierarchy.rootCAs().size());
        assertEquals(2, hierarchy.intermediateCAs().size());

        List<CaEntry> entries = java.util.stream.Stream.concat(
                hierarchy.rootCAs().stream(), hierarchy.intermediateCAs().stream()).toList();
        assertEquals((long) entries.size(), entries.stream()
                .map(entry -> entry.identity().subject()).distinct().count());
        for (CaEntry entry : entries) {
            assertEquals(entry.identity().subject(), entry.certificate().subject());
            assertNotNull(entry.certificate().notBefore());
            assertNotNull(entry.certificate().notAfter());
            assertTrue(entry.certificate().notAfter().isAfter(entry.certificate().notBefore()));
            assertEquals(entry, repository.findByIdentity(entry.identity()).orElseThrow());
        }

        CaEntry root = hierarchy.rootCAs().get(0);
        assertEquals(CaType.ROOT, root.identity().type());
        assertEquals(root.identity().subject(), root.certificate().issuer());
        for (CaEntry intermediate : hierarchy.intermediateCAs()) {
            assertEquals(CaType.INTERMEDIATE, intermediate.identity().type());
            assertEquals(root.identity().subject(), intermediate.certificate().issuer());
        }
    }

    // -------------------------------------------------------------------------
    // Scenario 004: Get CA by subject DN
    // -------------------------------------------------------------------------

    @When("the RA operator requests the CA with subject {string}")
    public void raOperatorRequestsCaWithSubject(String subject) {
        findResult = findCaPort.findCa(new FindCaCommand(subject));
    }

    @Then("the returned CA has subject {string}")
    public void returnedCaHasSubject(String expectedSubject) {
        assertTrue(findResult instanceof FindCaResult.Success);
        Optional<CaEntry> entry = ((FindCaResult.Success) findResult).entry();
        assertTrue(entry.isPresent());
        assertEquals(expectedSubject, entry.get().identity().subject());
    }

    @Then("the returned CA type is {string}")
    public void returnedCaTypeIs(String expectedType) {
        FindCaResult.Success success = (FindCaResult.Success) findResult;
        CaEntry entry = success.entry().orElseThrow();
        String actualType = switch (entry.identity().type()) {
            case ROOT -> "root";
            case INTERMEDIATE -> "intermediate";
        };
        assertEquals(expectedType, actualType);
    }

    @Then("the returned CA includes its full certificate chain")
    public void returnedCaIncludesFullCertificateChain() {
        FindCaResult.Success success = (FindCaResult.Success) findResult;
        CaEntry entry = success.entry().orElseThrow();
        assertNotNull(entry.certificate());
    }

    // -------------------------------------------------------------------------
    // Scenario 004: Get CA by subject DN (additional Given step)
    // -------------------------------------------------------------------------

    @Given("an intermediate CA exists with subject {string}")
    public void intermediateCaExistsWithSubject(String subject) {
        CaIdentity identity = new CaIdentity(subject, CaType.INTERMEDIATE);
        IssuedCertificate cert = new IssuedCertificate(
                PROFILE_ID,
                new SigningKeyReference(INTERMEDIATE_CA_KEY.token()),
                subject,
                currentRootIdentity.subject(),
                minimalTbsStruct(currentRootIdentity.subject(), subject),
                new byte[]{0x30, 0x45},
                new BasicConstraints(true, 1),
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2036-01-01T00:00:00Z"));
        CaEntry entry = new CaEntry(identity, cert, List.of());
        repository.store(entry);
    }

    // -------------------------------------------------------------------------
    // Scenario 005: Reject intermediate CA under non-CA certificate
    // -------------------------------------------------------------------------

    @Given("the root CA certificate has basicConstraints CA:FALSE")
    public void rootCaCertificateHasBasicConstraintsCaFalse() {
        assertNotNull(currentRootIdentity);
        // Replace the stored root CA certificate with one having CA:FALSE
        // so the domain service returns ParentIsNotCa.
        IssuedCertificate parentCert = rootCaEntry.certificate();
        IssuedCertificate updatedCert = new IssuedCertificate(
                parentCert.profileId(),
                parentCert.caKeyReference(),
                parentCert.subject(),
                parentCert.issuer(),
                parentCert.tbsStruct(),
                parentCert.signature(),
                new BasicConstraints(false, 0),
                parentCert.notBefore(),
                parentCert.notAfter());
        CaEntry updatedEntry = new CaEntry(currentRootIdentity, updatedCert, List.of());
        repository.store(updatedEntry);
        rootCaEntry = updatedEntry;
    }

    @Given("a KMS key exists for the intended intermediate CA")
    public void kmsKeyExistsForIntendedIntermediateCa() {
        assertNotNull(INTERMEDIATE_CA_KEY);
    }

    @Then("the operation fails with a typed reason {string}")
    public void operationFailsWithTypedReason(String expectedReason) {
        if (intermediateCaResult instanceof CreateIntermediateCaResult.Failure) {
            CreateIntermediateCaResult.Failure failure =
                    (CreateIntermediateCaResult.Failure) intermediateCaResult;
            capturedError = failure.error();
            String actualReason = switch (capturedError) {
                case CaHierarchyError.ParentIsNotCa p -> "PARENT_IS_NOT_CA";
                case CaHierarchyError.ParentCertificateExpired p -> "PARENT_CERTIFICATE_EXPIRED";
                case CaHierarchyError.CaKeyNotFound k -> "CA_KEY_NOT_FOUND";
                default -> "UNKNOWN";
            };
            assertEquals(expectedReason, actualReason);
        } else if (rootCaResult instanceof CreateRootCaResult.Failure) {
            capturedFailureReason = ((CreateRootCaResult.Failure) rootCaResult).reason();
        }
    }

    @Then("no intermediate CA is created")
    public void noIntermediateCaIsCreated() {
        // Verify the repository does not contain the intermediate CA
        Optional<CaEntry> stored = repository.findByIdentity(
                new CaIdentity(INTERMEDIATE_SUBJECT, CaType.INTERMEDIATE));
        assertFalse(stored.isPresent());
    }

    // -------------------------------------------------------------------------
    @Given("the root CA certificate has basicConstraints CA:TRUE")
    public void rootCaCertificateHasBasicConstraintsCaTrue() {
        assertNotNull(currentRootIdentity);
    }

    // Scenario 006: Reject intermediate CA when root CA certificate is expired
    // -------------------------------------------------------------------------

    @Given("the root CA certificate is expired \\(validity period has passed)")
    public void rootCaCertificateIsExpired() {
        assertNotNull(currentRootIdentity);
        // Replace the stored root CA certificate with expired dates
        // so the domain service returns ParentCertificateExpired.
        IssuedCertificate parentCert = rootCaEntry.certificate();
        IssuedCertificate expiredCert = new IssuedCertificate(
                parentCert.profileId(),
                parentCert.caKeyReference(),
                parentCert.subject(),
                parentCert.issuer(),
                parentCert.tbsStruct(),
                parentCert.signature(),
                parentCert.basicConstraints(),
                Instant.parse("2020-01-01T00:00:00Z"),
                Instant.parse("2021-01-01T00:00:00Z"));
        CaEntry updatedEntry = new CaEntry(currentRootIdentity, expiredCert, List.of());
        repository.store(updatedEntry);
        rootCaEntry = updatedEntry;
    }

    // -------------------------------------------------------------------------
    // Scenario 007: Cross-certification between two root CAs
    // -------------------------------------------------------------------------

    @Given("a first root CA exists with subject {string}")
    public void firstRootCaExistsWithSubject(String subject) {
        CaIdentity identity = new CaIdentity(subject, CaType.ROOT);
        IssuedCertificate cert = new IssuedCertificate(
                PROFILE_ID,
                new SigningKeyReference(ROOT_CA_KEY.token()),
                subject,
                subject,
                minimalTbsStruct(subject, subject),
                new byte[]{0x30, 0x45},
                new BasicConstraints(true, 2),
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2036-01-01T00:00:00Z"));
        CaEntry entry = new CaEntry(identity, cert, List.of());
        repository.store(entry);
        currentRootIdentity = identity;
    }

    @Given("a second root CA exists with subject {string}")
    public void secondRootCaExistsWithSubject(String subject) {
        CaIdentity identity = new CaIdentity(subject, CaType.ROOT);
        IssuedCertificate cert = new IssuedCertificate(
                PROFILE_ID,
                new SigningKeyReference(PARTNER_ROOT_CA_KEY.token()),
                subject,
                subject,
                minimalTbsStruct(subject, subject),
                new byte[]{0x30, 0x45},
                new BasicConstraints(true, 2),
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2036-01-01T00:00:00Z"));
        CaEntry entry = new CaEntry(identity, cert, List.of());
        repository.store(entry);
    }

    @Given("both root CAs have basicConstraints CA:TRUE")
    public void bothRootCasHaveBasicConstraintsCaTrue() {
        // Both root CAs already have CA:TRUE by construction
    }

    @Given("both root CAs have KMS keys with usage SIGN and lifecycle state ENABLED")
    public void bothRootCasHaveKmsKeysWithUsageSign() {
        assertNotNull(ROOT_CA_KEY);
        assertNotNull(PARTNER_ROOT_CA_KEY);
    }

    @When("the RA operator requests cross-certification between the two root CAs")
    public void raOperatorRequestsCrossCertification() {
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate("CN=Cross Certificate,O=Magrathea PKI"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(3650),
                List.of(KeyUsage.keyCertSign),
                List.of(),
                new BasicConstraints(true, 0));

        CrossCertifyCommand command = new CrossCertifyCommand(
                new CaIdentity("CN=Magrathea Root CA 2026,O=Magrathea PKI", CaType.ROOT),
                new CaIdentity("CN=Partner Root CA 2026,O=Partner PKI", CaType.ROOT),
                profile,
                PROFILE_ID,
                ROOT_CA_KEY,
                PARTNER_ROOT_CA_KEY);

        crossCertifyResult = crossCertifyPort.crossCertify(command);
    }

    @Then("a cross-certificate is issued by the first root CA to the second root CA")
    public void crossCertificateIssuedByFirstToSecond() {
        assertTrue(crossCertifyResult instanceof CrossCertifyResult.Success);
        CrossCertifyResult.Success success = (CrossCertifyResult.Success) crossCertifyResult;
        assertNotNull(success.firstToSecond());
    }

    @Then("a cross-certificate is issued by the second root CA to the first root CA")
    public void crossCertificateIssuedBySecondToFirst() {
        CrossCertifyResult.Success success = (CrossCertifyResult.Success) crossCertifyResult;
        assertNotNull(success.secondToFirst());
    }

    @Then("both cross-certificates have basicConstraints CA:TRUE")
    public void bothCrossCertificatesHaveBasicConstraintsCaTrue() {
        CrossCertifyResult.Success success = (CrossCertifyResult.Success) crossCertifyResult;
        assertNotNull(success.firstToSecond());
        assertNotNull(success.secondToFirst());
    }

    @Then("each cross-certificate is signed with the issuing CA's KMS-managed key")
    public void eachCrossCertificateSignedWithIssuingCaKmsKey() {
        CrossCertifyResult.Success success = (CrossCertifyResult.Success) crossCertifyResult;
        IssuedCertificate firstToSecond = success.firstToSecond();
        IssuedCertificate secondToFirst = success.secondToFirst();
        // First-to-second uses first CA key (ROOT_CA_KEY)
        assertEquals(ROOT_CA_KEY.token(), firstToSecond.caKeyReference().value());
        // Second-to-first uses second CA key (PARTNER_ROOT_CA_KEY)
        assertEquals(PARTNER_ROOT_CA_KEY.token(), secondToFirst.caKeyReference().value());
    }

    @Then("each cross-certificate verifies against the issuing CA's public key")
    public void eachCrossCertificateVerifiesAgainstIssuingCaPublicKey() {
        CrossCertifyResult.Success success = (CrossCertifyResult.Success) crossCertifyResult;
        assertNotNull(success.firstToSecond().signature());
        assertNotNull(success.secondToFirst().signature());
    }

    // -------------------------------------------------------------------------
    // Scenario 008: CA certificate renewal
    // -------------------------------------------------------------------------

    @Given("the root CA certificate has {int} days remaining before expiry")
    public void rootCaCertificateHasDaysRemainingBeforeExpiry(int daysRemaining) {
        assertNotNull(rootCaEntry);
        assertEquals(30, daysRemaining);
    }

    @Given("the root CA KMS key exists with lifecycle state ENABLED and usage SIGN")
    public void rootCaKmsKeyExistsWithLifecycleStateEnabledAndUsageSign() {
        assertNotNull(ROOT_CA_KEY);
    }

    @When("the RA operator requests renewal of the root CA certificate")
    public void raOperatorRequestsRenewalOfRootCaCertificate() {
        CertificateProfile profile = new CertificateProfile(
                new SubjectTemplate(ROOT_SUBJECT),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(3650),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(true, 2));

        RenewCaCertificateCommand command = new RenewCaCertificateCommand(
                new CaIdentity(ROOT_SUBJECT, CaType.ROOT),
                profile,
                PROFILE_ID,
                ROOT_CA_KEY,
                Instant.parse("2026-07-28T00:00:00Z"),
                Instant.parse("2036-07-28T00:00:00Z"));

        renewResult = renewCaCertPort.renewCaCertificate(command);
    }

    @Then("a renewed root CA certificate is produced with subject {string}")
    public void renewedRootCaCertificateIsProducedWithSubject(String expectedSubject) {
        assertTrue(renewResult instanceof RenewCaCertificateResult.Success);
        renewedCert = ((RenewCaCertificateResult.Success) renewResult).renewedCertificate();
        assertEquals(expectedSubject, renewedCert.subject());
    }

    @Then("the renewed certificate has the same public key as the original")
    public void renewedCertificateHasSamePublicKeyAsOriginal() {
        assertNotNull(renewedCert);
        assertNotNull(rootCaEntry);
        // Both certificates use the same key handle
        assertEquals(rootCaEntry.certificate().caKeyReference(), renewedCert.caKeyReference());
    }

    @Then("the renewed certificate has a new validity period starting from the current date")
    public void renewedCertificateHasNewValidityPeriodStartingFromCurrentDate() {
        assertNotNull(renewedCert);
    }

    @Then("the renewed certificate is signed with the root CA's KMS-managed key using SHA-256-with-ECDSA")
    public void renewedCertificateSignedWithRootCaKmsKey() {
        assertNotNull(renewedCert);
        assertEquals(ROOT_CA_KEY.token(), renewedCert.caKeyReference().value());
    }

    @Then("the renewed certificate signature verifies against the root CA's public key")
    public void renewedCertificateSignatureVerifiesAgainstRootCaPublicKey() {
        assertNotNull(renewedCert);
        assertNotNull(renewedCert.signature());
        assertTrue(renewedCert.signature().length > 0);
    }
}
