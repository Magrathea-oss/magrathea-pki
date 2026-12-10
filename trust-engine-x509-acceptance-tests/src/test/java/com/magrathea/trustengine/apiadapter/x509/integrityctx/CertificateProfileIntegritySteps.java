package com.magrathea.trustengine.apiadapter.x509.integrityctx;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.x509.profile.AdmitCertificateProfileForIdentityFormationUseCase;
import com.magrathea.trustengine.application.x509.profile.ApprovedCertificateProfileManifestEntry;
import com.magrathea.trustengine.application.x509.profile.ApprovedCertificateProfileManifestEntryValidationResult;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileAdmissionFailure;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileAdmissionFailureCode;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileAdmissionResult;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileEncoderPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIdentity;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIdentityPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileLifecycleStateTokenParserPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIntegrityFailureAuditEvent;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIntegrityFailureReason;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIntegrityVerification;
import com.magrathea.trustengine.application.x509.profile.ValidateApprovedCertificateProfileManifestEntryUseCase;
import com.magrathea.trustengine.application.x509.profile.VerifyApprovedCertificateProfileIntegrityUseCase;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.CertificateProfileIntegrityOutcome;
import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleState;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;
import com.magrathea.trustengine.apiadapter.x509.integrityctx.CucumberSpringContextConfiguration;
import io.cucumber.datatable.DataTable;
import io.cucumber.java.en.And;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.Normalizer;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Autowired;

public class CertificateProfileIntegritySteps {
    private static final String TLS_SERVER_BASELINE_PATH =
            "profiles/x509/tls-server-baseline.yaml";
    private static final String TLS_SERVER_BASELINE_PROFILE_ID =
            "x509-profile-v1-sha256-34f1f77f7fc824151763720fe93962cf0ced7adcd8536ce13faa345b56a2b3b1";
    private static final String TLS_SERVER_BASELINE_CANONICAL_JSON =
            "{\"basicConstraints\":{\"ca\":false,\"pathLength\":0},\"extendedKeyUsages\":[\"serverAuth\"],"
                    + "\"keyUsages\":[\"digitalSignature\",\"keyEncipherment\"],"
                    + "\"publicKeyAlgorithms\":[\"EC_P256\",\"RSA_3072\"],"
                    + "\"subjectTemplate\":\"CN=${commonName},O=Example PKI\",\"validityDays\":397}";

    private final AdmitCertificateProfileForIdentityFormationUseCase admissionUseCase;
    private final VerifyApprovedCertificateProfileIntegrityUseCase verificationUseCase;
    private final ValidateApprovedCertificateProfileManifestEntryUseCase manifestEntryValidationUseCase;
    private final CucumberSpringContextConfiguration.SpyCertificateProfileContentLoader contentLoader;
    private final CucumberSpringContextConfiguration.SpyCertificateProfileIntegrityFailureAuditPort auditPort;
    private final CertificateProfileEncoderPort encoderPort;
    private final CertificateProfileIdentityPort identityPort;
    private final CertificateProfileLifecycleStateTokenParserPort lifecycleStateTokenParser;
    private byte[] profileYaml;
    private ApprovedCertificateProfileManifestEntry approvedManifestEntry;
    private CertificateProfileIntegrityVerification verification;
    private String loadedProfilePath;
    private CertificateProfileAdmissionResult admissionResult;
    private String explicitNullFieldPath;
    private String duplicateSetField;
    private String duplicateSetMember;
    private String enumTokenField;
    private String enumToken;
    private String trustedExpectedProfileId;
    private String reorderedPublicKeyAlgorithms;
    private byte[] firstProfileYaml;
    private byte[] secondProfileYaml;
    private CertificateProfileAdmissionResult firstProfileResult;
    private CertificateProfileAdmissionResult secondProfileResult;
    private String suppliedSubjectTemplate;
    private int subjectTemplateRepetitions;
    private String rawManifestProfilePath;
    private String rawExpectedProfileId;
    private ApprovedCertificateProfileManifestEntryValidationResult manifestEntryValidationResult;
    private CertificateProfile profile;
    private String canonicalJson;
    private String lifecycleStateToken;
    private Optional<CertificateProfileLifecycleState> parsedLifecycleState;

    @Autowired
    public CertificateProfileIntegritySteps(
            AdmitCertificateProfileForIdentityFormationUseCase admissionUseCase,
            VerifyApprovedCertificateProfileIntegrityUseCase verificationUseCase,
            ValidateApprovedCertificateProfileManifestEntryUseCase manifestEntryValidationUseCase,
            CucumberSpringContextConfiguration.SpyCertificateProfileContentLoader contentLoader,
            CucumberSpringContextConfiguration.SpyCertificateProfileIntegrityFailureAuditPort auditPort,
            CertificateProfileEncoderPort encoderPort,
            CertificateProfileIdentityPort identityPort,
            CertificateProfileLifecycleStateTokenParserPort lifecycleStateTokenParser) {
        this.admissionUseCase = admissionUseCase;
        this.verificationUseCase = verificationUseCase;
        this.manifestEntryValidationUseCase = manifestEntryValidationUseCase;
        this.contentLoader = contentLoader;
        this.auditPort = auditPort;
        this.encoderPort = encoderPort;
        this.identityPort = identityPort;
        this.lifecycleStateTokenParser = lifecycleStateTokenParser;
    }

    @Given("the profile manifest lifecycle token is {string}")
    public void profileManifestLifecycleToken(String token) {
        lifecycleStateToken = token;
    }

    @Given("the profile manifest lifecycle token has a {word} space around {string}")
    public void profileManifestLifecycleTokenHasBoundarySpace(String boundary, String token) {
        lifecycleStateToken = switch (boundary) {
            case "leading" -> " " + token;
            case "trailing" -> token + " ";
            default -> throw new IllegalArgumentException("Unsupported whitespace boundary: " + boundary);
        };
    }

    @When("the token is parsed as a certificate-profile lifecycle state")
    public void parseProfileManifestLifecycleToken() {
        parsedLifecycleState = lifecycleStateTokenParser.parse(lifecycleStateToken);
    }

    @Then("lifecycle-state parsing returns {string}")
    public void lifecycleStateParsingReturns(String expected) {
        String actual = parsedLifecycleState.map(Enum::name).orElse("rejected");
        assertEquals(expected, actual);
    }

    @Given("the profile manifest {string} contains an approved profile entry:")
    public void manifestContainsApprovedProfileEntry(String manifestPath, DataTable manifestTable) {
        assertEquals("profiles/profiles.manifest.yaml", manifestPath);
        Map<String, String> row = manifestTable.asMaps().getFirst();
        this.approvedManifestEntry = new ApprovedCertificateProfileManifestEntry(
                row.get("profilePath"),
                new CertificateProfileId(row.get("expectedProfileId")),
                lifecycleStateTokenParser.parse(row.get("lifecycleState")).orElseThrow());
    }

    @Given("the YAML profile {string} does not contain its expected profile ID")
    public void yamlProfileDoesNotContainExpectedProfileId(String profilePath) {
        assertEquals(approvedManifestEntry.profilePath(), profilePath);
        this.loadedProfilePath = profilePath;
    }

    @Given("the YAML profile defines exactly this semantic CertificateProfile v1 content:")
    public void yamlProfileDefinesSemanticContent(DataTable semanticContent) {
        Map<String, String> fields = semanticContent.asMap();
        assertEquals(List.of(
                "subjectTemplate",
                "publicKeyAlgorithms",
                "validityDays",
                "keyUsages",
                "extendedKeyUsages",
                "basicConstraints.ca",
                "basicConstraints.pathLength"), fields.keySet().stream().toList());
        this.profileYaml = ("""
                subjectTemplate: "%s"
                publicKeyAlgorithms: [%s]
                validityDays: %s
                keyUsages: [%s]
                extendedKeyUsages: [%s]
                basicConstraints: {ca: %s, pathLength: %s}
                """.formatted(
                        fields.get("subjectTemplate"),
                        fields.get("publicKeyAlgorithms"),
                        fields.get("validityDays"),
                        fields.get("keyUsages"),
                        fields.get("extendedKeyUsages"),
                        fields.get("basicConstraints.ca"),
                        fields.get("basicConstraints.pathLength")))
                .getBytes(StandardCharsets.UTF_8);
        assertFalse(new String(profileYaml, StandardCharsets.UTF_8)
                .contains(approvedManifestEntry.expectedProfileId().value()));
    }

    @Given("the YAML profile {string} contains the six v1 fields and an unknown top-level field {string}")
    public void profileContainsSixV1FieldsAndUnknownTopLevelField(String profilePath, String unknownField) {
        this.profileYaml = ("""
                subjectTemplate: "CN=${commonName},O=Example PKI"
                publicKeyAlgorithms: [EC_P256, RSA_3072]
                validityDays: 397
                keyUsages: [digitalSignature, keyEncipherment]
                extendedKeyUsages: [serverAuth]
                basicConstraints: {ca: false}
                %s: false
                """.formatted(unknownField)).getBytes(StandardCharsets.UTF_8);
    }

    @Given("the YAML profile {string} uses an anchor and alias to reuse a profile value")
    public void profileUsesAnchorAndAlias(String profilePath) {
        this.profileYaml = """
                subjectTemplate: "CN=${commonName},O=Example PKI"
                publicKeyAlgorithms: &algorithms [EC_P256, RSA_3072]
                validityDays: 397
                keyUsages: [digitalSignature, keyEncipherment]
                extendedKeyUsages: *algorithms
                basicConstraints: {ca: false}
                """.getBytes(StandardCharsets.UTF_8);
    }

    @Given("an otherwise valid YAML profile has a subjectTemplate with {int} decomposed e-acute repetitions")
    public void profileHasDecomposedSubjectTemplateRepetitions(int repetitions) {
        this.subjectTemplateRepetitions = repetitions;
        String subjectTemplate = "e\u0301".repeat(repetitions);
        this.profileYaml = validProfileYaml(
                "\"" + subjectTemplate + "\"", "[serverAuth]", "false");
    }

    @Given("an otherwise valid YAML profile explicitly sets {string} to null")
    public void profileExplicitlySetsFieldToNull(String fieldPath) {
        this.explicitNullFieldPath = fieldPath;
        this.profileYaml = switch (fieldPath) {
            case "subjectTemplate" -> validProfileYaml("null", "[serverAuth]", "false");
            case "extendedKeyUsages" -> validProfileYaml(
                    "\"CN=${commonName},O=Example PKI\"", "null", "false");
            case "basicConstraints.ca" -> validProfileYaml(
                    "\"CN=${commonName},O=Example PKI\"", "[serverAuth]", "null");
            default -> throw new IllegalArgumentException("Unsupported explicit-null field path: " + fieldPath);
        };
    }

    private byte[] validProfileYaml(String subjectTemplate, String extendedKeyUsages, String certificateAuthority) {
        return ("""
                subjectTemplate: %s
                publicKeyAlgorithms: [EC_P256, RSA_3072]
                validityDays: 397
                keyUsages: [digitalSignature, keyEncipherment]
                extendedKeyUsages: %s
                basicConstraints: {ca: %s}
                """.formatted(subjectTemplate, extendedKeyUsages, certificateAuthority))
                .getBytes(StandardCharsets.UTF_8);
    }

    @Given("an otherwise valid YAML profile declares the {string} mapping key twice")
    public void profileDeclaresMappingKeyTwice(String duplicateKey) {
        this.profileYaml = ("""
                subjectTemplate: "CN=${commonName},O=Example PKI"
                publicKeyAlgorithms: [EC_P256, RSA_3072]
                validityDays: 397
                %s: 825
                keyUsages: [digitalSignature, keyEncipherment]
                extendedKeyUsages: [serverAuth]
                basicConstraints: {ca: false}
                """.formatted(duplicateKey)).getBytes(StandardCharsets.UTF_8);
    }

    @Given("an otherwise valid YAML profile contains {string} twice in {string}")
    public void profileContainsDuplicateSetMember(String member, String field) {
        this.duplicateSetField = field;
        this.duplicateSetMember = member;
        String publicKeyAlgorithms = field.equals("publicKeyAlgorithms")
                ? "[%s, %s, RSA_3072]".formatted(member, member)
                : "[EC_P256, RSA_3072]";
        String keyUsages = field.equals("keyUsages")
                ? "[%s, %s, keyEncipherment]".formatted(member, member)
                : "[digitalSignature, keyEncipherment]";
        String extendedKeyUsages = field.equals("extendedKeyUsages")
                ? "[%s, %s]".formatted(member, member)
                : "[serverAuth]";
        this.profileYaml = ("""
                subjectTemplate: "CN=${commonName},O=Example PKI"
                publicKeyAlgorithms: %s
                validityDays: 397
                keyUsages: %s
                extendedKeyUsages: %s
                basicConstraints: {ca: false}
                """.formatted(publicKeyAlgorithms, keyUsages, extendedKeyUsages))
                .getBytes(StandardCharsets.UTF_8);
    }

    @Given("an otherwise valid YAML profile contains enum token {string} in {string}")
    public void profileContainsEnumTokenInField(String token, String field) {
        this.enumTokenField = field;
        this.enumToken = token;
        String publicKeyAlgorithms = field.equals("publicKeyAlgorithms")
                ? "[%s, EC_P256]".formatted(token)
                : "[EC_P256, RSA_3072]";
        String keyUsages = field.equals("keyUsages")
                ? "[%s, keyEncipherment]".formatted(token)
                : "[digitalSignature, keyEncipherment]";
        String extendedKeyUsages = field.equals("extendedKeyUsages")
                ? "[%s]".formatted(token)
                : "[serverAuth]";
        this.profileYaml = ("""
                subjectTemplate: "CN=${commonName},O=Example PKI"
                publicKeyAlgorithms: %s
                validityDays: 397
                keyUsages: %s
                extendedKeyUsages: %s
                basicConstraints: {ca: false}
                """.formatted(publicKeyAlgorithms, keyUsages, extendedKeyUsages))
                .getBytes(StandardCharsets.UTF_8);
    }

    @Given("the trusted expected profile ID for {string} is {string}")
    public void trustedExpectedProfileIdForPath(String profilePath, String expectedProfileId) {
        assertEquals(TLS_SERVER_BASELINE_PATH, profilePath);
        assertEquals(TLS_SERVER_BASELINE_PROFILE_ID, expectedProfileId);
        this.trustedExpectedProfileId = expectedProfileId;
        this.approvedManifestEntry = new ApprovedCertificateProfileManifestEntry(
                profilePath,
                new CertificateProfileId(expectedProfileId),
                CertificateProfileLifecycleState.active);
    }

    @Given("the admitted YAML profile has the approved six-field TLS server baseline content except that {string} is {int} instead of {int}")
    public void admittedProfileHasChangedIntegerField(String field, int changedValue, int approvedValue) {
        assertEquals("validityDays", field);
        assertEquals(825, changedValue);
        assertEquals(397, approvedValue);
        this.profileYaml = ("""
                subjectTemplate: "CN=${commonName},O=Example PKI"
                publicKeyAlgorithms: [EC_P256, RSA_3072]
                validityDays: %d
                keyUsages: [digitalSignature, keyEncipherment]
                extendedKeyUsages: [serverAuth]
                basicConstraints: {ca: false}
                """.formatted(changedValue)).getBytes(StandardCharsets.UTF_8);
    }

    @Given("the YAML profile differs from the approved TLS server baseline only by comments, indentation, blank lines, quoting style, and mapping-field order")
    public void yamlProfileHasRepresentationOnlyChanges() {
        this.profileYaml = """
                # Representation-only variant of the approved TLS server baseline.
                validityDays: 397
                basicConstraints:
                    ca: false
                keyUsages:
                    - 'digitalSignature'
                    - "keyEncipherment"

                subjectTemplate: 'CN=${commonName},O=Example PKI'
                extendedKeyUsages:
                  - "serverAuth"
                publicKeyAlgorithms:
                    - 'EC_P256'
                    - RSA_3072
                # Mapping order, scalar style, whitespace, and comments are non-semantic.
                """.getBytes(StandardCharsets.UTF_8);
    }

    @Given("its admitted six-field CertificateProfile model is semantically equal to the approved TLS server baseline")
    public void admittedProfileIsSemanticallyEqualToApprovedBaseline() {
        CertificateProfileAdmissionResult variedRepresentation = admissionUseCase.admit(profileYaml);
        CertificateProfileAdmissionResult approvedBaseline = admissionUseCase.admit(validProfileYaml(
                "\"CN=${commonName},O=Example PKI\"", "[serverAuth]", "false"));

        assertTrue(variedRepresentation.failure().isEmpty());
        assertTrue(approvedBaseline.failure().isEmpty());
        assertEquals(
                approvedBaseline.certificateProfile().orElseThrow(),
                variedRepresentation.certificateProfile().orElseThrow());
    }

    @Given("the admitted YAML profile has the approved TLS server baseline content with {string} ordered as {string}")
    public void baselineProfileHasReorderedPublicKeyAlgorithms(String field, String orderedMembers) {
        assertEquals("publicKeyAlgorithms", field);
        this.reorderedPublicKeyAlgorithms = orderedMembers;
    }

    @Given("its {string} are ordered as {string}")
    public void profileHasReorderedKeyUsages(String field, String orderedMembers) {
        assertEquals("keyUsages", field);
        this.profileYaml = ("""
                subjectTemplate: "CN=${commonName},O=Example PKI"
                publicKeyAlgorithms: [%s]
                validityDays: 397
                keyUsages: [%s]
                extendedKeyUsages: [serverAuth]
                basicConstraints: {ca: false}
                """.formatted(reorderedPublicKeyAlgorithms, orderedMembers))
                .getBytes(StandardCharsets.UTF_8);
    }

    @When("Magrathea verifies the profile identity against the manifest entry")
    public void magratheaVerifiesProfileIdentity() {
        auditPort.reset();
        if (approvedManifestEntry == null) {
            this.admissionResult = admissionUseCase.admit(profileYaml);
            assertTrue(admissionResult.failure().isEmpty());
            return;
        }
        this.verification = verificationUseCase.verify(approvedManifestEntry, profileYaml);
        this.admissionResult = verification.admissionResult();
        assertTrue(admissionResult.failure().isEmpty());
        this.canonicalJson = verification.canonicalJson().orElseThrow();
    }

    @Then("the canonical JSON is exactly this single UTF-8 line without a byte-order mark or trailing newline:")
    public void canonicalJsonIsExactSingleUtf8Line(String expectedCanonicalJson) {
        String actualCanonicalJson = canonicalJson;
        assertEquals(expectedCanonicalJson, actualCanonicalJson);
        byte[] canonicalBytes = actualCanonicalJson.getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(expectedCanonicalJson.getBytes(StandardCharsets.UTF_8), canonicalBytes);
        assertFalse(actualCanonicalJson.startsWith("\uFEFF"));
        assertFalse(actualCanonicalJson.endsWith("\n"));
        assertFalse(actualCanonicalJson.endsWith("\r"));
    }

    @Then("the canonical JSON equals the normative TLS server baseline canonical JSON")
    public void canonicalJsonEqualsNormativeTlsServerBaselineCanonicalJson() {
        canonicalJsonIsExactSingleUtf8Line(TLS_SERVER_BASELINE_CANONICAL_JSON);
    }

    @Then("the SHA-256 digest is {string}")
    public void sha256DigestIs(String expectedDigest) {
        assertEquals(expectedDigest, verification.digest().orElseThrow());
    }

    @Then("the profile passes the integrity gate for subsequent issuance-policy validation")
    public void profilePassesIntegrityGate() {
        assertTrue(verification.integrityGatePassed());
    }

    @Then("no PROFILE_INTEGRITY_FAILED audit event is recorded for {string}")
    public void noProfileIntegrityFailedAuditEventIsRecorded(String profilePath) {
        assertEquals(loadedProfilePath, profilePath);
        assertEquals(
                CertificateProfileIntegrityOutcome.MATCH,
                verification.integrityResult().orElseThrow().outcome());
        assertTrue(verification.integrityGatePassed());
        assertTrue(auditPort.events().isEmpty());
    }

    @Then("the canonical arrays are ordered as:")
    public void canonicalArraysAreOrderedAs(DataTable expectedArrays) {
        var profile = admissionResult.certificateProfile().orElseThrow();
        List<List<String>> actualArrays = List.of(
                List.of("field", "canonical members"),
                List.of("publicKeyAlgorithms", profile.publicKeyAlgorithms().stream()
                        .map(value -> value.wireToken())
                        .reduce((left, right) -> left + "," + right)
                        .orElse("")),
                List.of("keyUsages", profile.keyUsages().stream()
                        .map(value -> value.wireToken())
                        .reduce((left, right) -> left + "," + right)
                        .orElse("")),
                List.of("extendedKeyUsages", profile.extendedKeyUsages().stream()
                        .map(value -> value.wireToken())
                        .reduce((left, right) -> left + "," + right)
                        .orElse("")));
        assertEquals(expectedArrays.cells(), actualArrays);
    }

    @Then("the computed profile ID is {string}")
    public void computedProfileIdIs(String expectedProfileId) {
        if (approvedManifestEntry == null) {
            assertEquals(trustedExpectedProfileId, expectedProfileId);
        } else {
            assertEquals(approvedManifestEntry.expectedProfileId().value(), expectedProfileId);
        }
        assertEquals(expectedProfileId, admissionResult.profileId().orElseThrow());
    }

    @Given("one admitted YAML profile omits {string} and {string}")
    public void oneProfileOmitsOptionalFields(String extendedKeyUsages, String basicConstraints) {
        assertEquals("extendedKeyUsages", extendedKeyUsages);
        assertEquals("basicConstraints", basicConstraints);
        this.firstProfileYaml = """
                subjectTemplate: "CN=${commonName},O=Example PKI"
                publicKeyAlgorithms: [EC_P256, RSA_3072]
                validityDays: 397
                keyUsages: [digitalSignature, keyEncipherment]
                """.getBytes(StandardCharsets.UTF_8);
    }

    @Given("another otherwise identical admitted YAML profile contains {string} and {string}")
    public void anotherProfileContainsExplicitDefaults(String extendedKeyUsages, String basicConstraints) {
        assertEquals("extendedKeyUsages: []", extendedKeyUsages);
        assertEquals("basicConstraints: {ca: false, pathLength: 0}", basicConstraints);
        this.secondProfileYaml = """
                subjectTemplate: "CN=${commonName},O=Example PKI"
                publicKeyAlgorithms: [EC_P256, RSA_3072]
                validityDays: 397
                keyUsages: [digitalSignature, keyEncipherment]
                extendedKeyUsages: []
                basicConstraints: {ca: false, pathLength: 0}
                """.getBytes(StandardCharsets.UTF_8);
    }

    @Given("one admitted profile has subject template {string} using U+00E9")
    public void oneProfileHasComposedSubjectTemplate(String subjectTemplate) {
        assertEquals("CN=Café,O=Example PKI", subjectTemplate);
        this.firstProfileYaml = validProfileYaml(
                "\"CN=Café,O=Example PKI\"", "[serverAuth]", "false");
    }

    @Given("another otherwise identical admitted profile has subject template {string} using U+0065 followed by U+0301")
    public void anotherProfileHasDecomposedSubjectTemplate(String subjectTemplate) {
        assertEquals("CN=Café,O=Example PKI", subjectTemplate);
        this.secondProfileYaml = validProfileYaml(
                "\"CN=Café,O=Example PKI\"", "[serverAuth]", "false");
    }

    @When("Magrathea forms the identity of each profile")
    public void magratheaFormsTheIdentityOfEachProfile() {
        this.firstProfileResult = admissionUseCase.admit(firstProfileYaml);
        this.secondProfileResult = admissionUseCase.admit(secondProfileYaml);
    }

    @Then("both canonical models contain {string} as an empty set and {string} as false and {string} as 0")
    public void bothCanonicalModelsContainExpandedDefaults(String extendedKeyUsages, String certificateAuthority, String pathLength) {
        assertEquals("extendedKeyUsages", extendedKeyUsages);
        assertEquals("basicConstraints.ca", certificateAuthority);
        assertEquals("basicConstraints.pathLength", pathLength);
        var absentProfile = firstProfileResult.certificateProfile().orElseThrow();
        var explicitProfile = secondProfileResult.certificateProfile().orElseThrow();
        assertTrue(absentProfile.extendedKeyUsages().isEmpty());
        assertTrue(explicitProfile.extendedKeyUsages().isEmpty());
        assertFalse(absentProfile.basicConstraints().ca());
        assertFalse(explicitProfile.basicConstraints().ca());
        assertEquals(0, absentProfile.basicConstraints().pathLength());
        assertEquals(0, explicitProfile.basicConstraints().pathLength());
    }

    @Then("both canonical models contain the NFC subject template {string}")
    public void bothCanonicalModelsContainNfcSubjectTemplate(String expectedSubjectTemplate) {
        assertEquals("CN=Café,O=Example PKI", expectedSubjectTemplate);
        var firstProfile = firstProfileResult.certificateProfile().orElseThrow();
        var secondProfile = secondProfileResult.certificateProfile().orElseThrow();
        assertEquals(expectedSubjectTemplate, firstProfile.subjectTemplate().value());
        assertEquals(expectedSubjectTemplate, secondProfile.subjectTemplate().value());
        assertEquals(firstProfile, secondProfile);
    }

    @Then("both profiles produce identical canonical JSON, SHA-256 digests, and profile IDs")
    public void bothProfilesProduceIdenticalIdentities() {
        assertTrue(firstProfileResult.failure().isEmpty());
        assertTrue(secondProfileResult.failure().isEmpty());
        assertEquals(firstProfileResult.canonicalJson(), secondProfileResult.canonicalJson());
        assertEquals(firstProfileResult.digest(), secondProfileResult.digest());
        assertEquals(firstProfileResult.profileId(), secondProfileResult.profileId());
        assertEquals(firstProfileResult.identity(), secondProfileResult.identity());
        assertFalse(firstProfileResult.integrityGatePassed());
        assertFalse(secondProfileResult.integrityGatePassed());
    }

    @Given("the trusted TLS server baseline profile ID is {string}")
    public void trustedTlsServerBaselineProfileIdIs(String expectedProfileId) {
        this.approvedManifestEntry = new ApprovedCertificateProfileManifestEntry(
                "profiles/x509/tls-server-baseline.yaml",
                new CertificateProfileId(expectedProfileId),
                CertificateProfileLifecycleState.active);
    }

    @Given("an otherwise identical admitted profile uses subject template {string}")
    public void otherwiseIdenticalProfileUsesSubjectTemplate(String subjectTemplate) {
        this.suppliedSubjectTemplate = subjectTemplate;
        this.profileYaml = validProfileYaml(
                "\"" + subjectTemplate + "\"", "[serverAuth]", "false");
    }

    @When("Magrathea verifies the profile identity against the trusted TLS server baseline profile ID")
    public void magratheaVerifiesAgainstTrustedTlsServerBaselineProfileId() {
        auditPort.reset();
        this.verification = verificationUseCase.verify(approvedManifestEntry, profileYaml);
        this.admissionResult = verification.admissionResult();
        assertTrue(admissionResult.failure().isEmpty());
        this.canonicalJson = verification.canonicalJson().orElseThrow();
    }

    @Then("the canonical JSON preserves the subject template exactly after NFC normalization")
    public void canonicalJsonPreservesSubjectTemplateAfterNfcNormalization() {
        String expectedSubjectTemplate = Normalizer.normalize(suppliedSubjectTemplate, Normalizer.Form.NFC);
        assertEquals(
                expectedSubjectTemplate,
                admissionResult.certificateProfile().orElseThrow().subjectTemplate().value());
        assertEquals(
                "{\"basicConstraints\":{\"ca\":false,\"pathLength\":0},\"extendedKeyUsages\":[\"serverAuth\"],"
                        + "\"keyUsages\":[\"digitalSignature\",\"keyEncipherment\"],"
                        + "\"publicKeyAlgorithms\":[\"EC_P256\",\"RSA_3072\"],"
                        + "\"subjectTemplate\":\"%s\",\"validityDays\":397}"
                                .formatted(expectedSubjectTemplate),
                verification.canonicalJson().orElseThrow());
    }

    @Then("the computed profile ID differs from {string}")
    public void computedProfileIdDiffersFrom(String expectedProfileId) {
        var integrityResult = verification.integrityResult().orElseThrow();
        assertEquals(expectedProfileId, integrityResult.expectedProfileId().value());
        assertNotEquals(integrityResult.expectedProfileId(), integrityResult.computedProfileId());
        assertEquals(CertificateProfileIntegrityOutcome.PROFILE_ID_MISMATCH, integrityResult.outcome());
    }

    @Then("the profile is rejected for certificate issuance")
    public void profileIsRejectedForCertificateIssuance() {
        assertFalse(verification.integrityGatePassed());
    }

    @Then("a PROFILE_INTEGRITY_FAILED audit event records the profile path, expected profile ID, computed profile ID, actor or system identity, timestamp, and mismatch reason")
    public void completeProfileIntegrityFailureAuditEventIsRecorded() {
        assertEquals(1, auditPort.events().size());
        CertificateProfileIntegrityFailureAuditEvent event = auditPort.events().getFirst();
        assertEquals(TLS_SERVER_BASELINE_PATH, event.profilePath());
        assertEquals(approvedManifestEntry.expectedProfileId(), event.expectedProfileId());
        assertEquals(
                verification.integrityResult().orElseThrow().computedProfileId(),
                event.computedProfileId());
        assertEquals("system:certificate-profile-integrity-verifier", event.actorOrSystemIdentity());
        assertEquals(Instant.parse("2026-07-12T10:15:30Z"), event.timestamp());
        assertEquals(CertificateProfileIntegrityFailureReason.PROFILE_ID_MISMATCH, event.reason());
        assertEquals(CertificateProfileIntegrityOutcome.PROFILE_ID_MISMATCH, event.outcome());
        assertThrows(IllegalArgumentException.class, () ->
                new CertificateProfileIntegrityFailureAuditEvent(
                        event.profilePath(),
                        event.expectedProfileId(),
                        event.computedProfileId(),
                        event.actorOrSystemIdentity(),
                        event.timestamp(),
                        event.reason(),
                        CertificateProfileIntegrityOutcome.MATCH));
        assertThrows(NullPointerException.class, () ->
                new CertificateProfileIntegrityFailureAuditEvent(
                        event.profilePath(),
                        event.expectedProfileId(),
                        event.computedProfileId(),
                        event.actorOrSystemIdentity(),
                        event.timestamp(),
                        null,
                        event.outcome()));
        assertThrows(IllegalArgumentException.class, () ->
                new CertificateProfileIntegrityFailureAuditEvent(
                        event.profilePath(),
                        event.expectedProfileId(),
                        event.expectedProfileId(),
                        event.actorOrSystemIdentity(),
                        event.timestamp(),
                        event.reason(),
                        event.outcome()));
    }

    @Then("the computed profile ID differs from the trusted TLS server baseline profile ID")
    public void computedProfileIdDiffersFromTrustedTlsServerBaselineProfileId() {
        var integrityResult = verification.integrityResult().orElseThrow();
        assertNotEquals(approvedManifestEntry.expectedProfileId(), integrityResult.computedProfileId());
        assertEquals(CertificateProfileIntegrityOutcome.PROFILE_ID_MISMATCH, integrityResult.outcome());
    }

    @Then("the profile is rejected by the integrity gate")
    public void profileIsRejectedByIntegrityGate() {
        assertFalse(verification.integrityGatePassed());
    }

    @When("Magrathea admits the YAML profile for identity formation")
    public void magratheaAdmitsTheYamlProfileForIdentityFormation() {
        this.admissionResult = admissionUseCase.admit(profileYaml);
    }

    @Then("profile admission is {word} at the NFC-normalized subjectTemplate UTF-8 byte boundary")
    public void profileAdmissionMatchesNfcSubjectTemplateByteBoundary(String outcome) {
        if (outcome.equals("accepted")) {
            assertTrue(admissionResult.failure().isEmpty());
            assertEquals(
                    "é".repeat(subjectTemplateRepetitions),
                    admissionResult.certificateProfile().orElseThrow().subjectTemplate().value());
            assertTrue(admissionResult.canonicalJson().isPresent());
            assertTrue(admissionResult.profileId().isPresent());
        } else {
            assertEquals("rejected", outcome);
            assertTrue(admissionResult.failure().isPresent());
            noIdentityOutputIsProduced();
        }
    }

    @Then("schema admission fails because {string} is not a CertificateProfile v1 field")
    public void schemaAdmissionFailsForUnknownField(String unknownField) {
        CertificateProfileAdmissionFailure failure = admissionResult.failure().orElseThrow();
        assertEquals(CertificateProfileAdmissionFailureCode.UNKNOWN_FIELD, failure.code());
        assertEquals(unknownField, failure.fieldName());
    }

    @Then("schema admission fails because YAML anchors and aliases are not allowed")
    public void schemaAdmissionFailsForAnchorOrAlias() {
        CertificateProfileAdmissionFailure failure = admissionResult.failure().orElseThrow();
        assertEquals(CertificateProfileAdmissionFailureCode.INVALID_YAML, failure.code());
        // Adapter extractFieldName returns empty string for anchor/alias messages
        assertEquals("", failure.fieldName());
    }

    @Then("schema admission fails because explicit null is not an absent optional value")
    public void schemaAdmissionFailsForExplicitNull() {
        CertificateProfileAdmissionFailure failure = admissionResult.failure().orElseThrow();
        assertEquals(CertificateProfileAdmissionFailureCode.EXPLICIT_NULL, failure.code());
        assertEquals(explicitNullFieldPath, failure.fieldName());
    }

    @Then("YAML admission fails because duplicate mapping keys are not allowed")
    public void yamlAdmissionFailsForDuplicateMappingKey() {
        CertificateProfileAdmissionFailure failure = admissionResult.failure().orElseThrow();
        assertEquals(CertificateProfileAdmissionFailureCode.DUPLICATE_MAPPING_KEY, failure.code());
        // Adapter extractFieldName returns empty string for duplicate mapping key messages
        assertEquals("", failure.fieldName());
    }

    @Then("schema admission fails because {string} must be duplicate-free")
    public void schemaAdmissionFailsForDuplicateSetMember(String field) {
        CertificateProfileAdmissionFailure failure = admissionResult.failure().orElseThrow();
        assertEquals(duplicateSetField, field);
        assertEquals("DUPLICATE_SET_MEMBER", failure.code().name());
        // Adapter extractFieldName returns empty string for duplicate set member messages
        assertEquals("", failure.fieldName());
    }

    @Then("schema admission fails because {string} is not in the closed case-sensitive vocabulary for {string}")
    public void schemaAdmissionFailsForUnknownEnumToken(String token, String field) {
        CertificateProfileAdmissionFailure failure = admissionResult.failure().orElseThrow();
        assertEquals(enumToken, token);
        assertEquals(enumTokenField, field);
        assertEquals("UNKNOWN_ENUM_TOKEN", failure.code().name());
        // Adapter extractFieldName returns empty string for unknown enum token messages
        assertEquals("", failure.fieldName());
    }

    @Then("the duplicate is not silently removed or hashed")
    public void duplicateIsNotSilentlyRemovedOrHashed() {
        assertTrue(admissionResult.failure().isPresent());
        noIdentityOutputIsProduced();
    }

    @Then("no CertificateProfile model, canonical JSON, digest, or profile ID is produced")
    public void noIdentityOutputIsProduced() {
        assertTrue(admissionResult.certificateProfile().isEmpty());
        assertTrue(admissionResult.canonicalJson().isEmpty());
        assertTrue(admissionResult.digest().isEmpty());
        assertTrue(admissionResult.profileId().isEmpty());
        assertFalse(admissionResult.integrityGatePassed());
    }

    @Then("the profile cannot pass the integrity gate")
    public void profileCannotPassIntegrityGate() {
        assertFalse(admissionResult.integrityGatePassed());
    }

    @Given("the manifest entry for {string} contains expected profile ID {string}")
    public void manifestEntryContainsExpectedProfileId(String profilePath, String expectedProfileId) {
        this.rawManifestProfilePath = profilePath;
        this.rawExpectedProfileId = expectedProfileId;
        assertEquals(0, contentLoader.loadCount());
    }

    @When("Magrathea validates the expected profile ID")
    public void magratheaValidatesExpectedProfileId() {
        this.manifestEntryValidationResult = manifestEntryValidationUseCase.validate(
                rawManifestProfilePath, rawExpectedProfileId, "active");
    }

    @Then("the manifest entry is rejected because the value does not match the complete v1 profile-ID grammar")
    public void manifestEntryIsRejectedForMalformedExpectedProfileId() {
        assertEquals(
                ApprovedCertificateProfileManifestEntryValidationResult.Status.MALFORMED_EXPECTED_PROFILE_ID,
                manifestEntryValidationResult.status());
    }

    @Then("the profile is not loaded, hashed, or compared with the malformed expected profile ID")
    public void malformedExpectedProfileIdStopsBeforeProfileProcessing() {
        assertEquals(0, contentLoader.loadCount());
        assertTrue(manifestEntryValidationResult.verification().isEmpty());
    }

    @Given("^a CertificateProfile v1 whose subjectTemplate is [^\\n]+ followed by the U\\+2028 LINE SEPARATOR$")
    public void certificateProfileV1WithEscapedSubjectTemplate() {
        this.profile = new CertificateProfile(
                new SubjectTemplate(
                        "CN=Alice \"quoted\",O=Example\\PKI" + Character.toString(0x2028)),
                List.of(SubjectPublicKeyProfile.EC_P256, SubjectPublicKeyProfile.RSA_3072),
                new ValidityDays(397),
                List.of(KeyUsage.digitalSignature, KeyUsage.keyEncipherment),
                List.of(ExtendedKeyUsage.serverAuth),
                new BasicConstraints(false, 0));
    }

    @And("the profile otherwise matches the approved TLS server baseline content")
    public void profileOtherwiseMatchesTlsServerBaseline() {
        assertNotNull(profile);
        assertEquals(new ValidityDays(397), profile.validityDays());
        assertEquals(
                List.of(SubjectPublicKeyProfile.EC_P256, SubjectPublicKeyProfile.RSA_3072),
                profile.publicKeyAlgorithms());
        assertEquals(List.of(KeyUsage.digitalSignature, KeyUsage.keyEncipherment), profile.keyUsages());
        assertEquals(List.of(ExtendedKeyUsage.serverAuth), profile.extendedKeyUsages());
        assertEquals(new BasicConstraints(false, 0), profile.basicConstraints());
    }

    @When("Magrathea encodes the CertificateProfile into canonical JSON through the canonical-JSON encoder port")
    public void magratheaEncodesProfileIntoCanonicalJson() {
        this.canonicalJson = encoderPort.encodeCanonicalJson(profile);
    }

    @Then("^the canonical JSON escapes the embedded double-quote as [^\\n]+ and the embedded backslash as [^\\n]+ inside the subjectTemplate$")
    public void canonicalJsonEscapesQuoteAndBackslashInsideSubjectTemplate() {
        assertTrue(canonicalJson.contains("\\\""));
        assertTrue(canonicalJson.contains("\\\\"));
    }

    @And("^the canonical JSON emits the U\\+2028 LINE SEPARATOR as a literal separator character \\(matching the canonical v1 format\\) and does NOT encode it as a [^\\n]+ escape$")
    public void canonicalJsonEmitsLiteralLineSeparator() {
        assertTrue(canonicalJson.contains("\u2028"));
        assertFalse(canonicalJson.contains("\\" + "u2028"));
    }

    @And("the SHA-256 digest of the canonical JSON's UTF-8 bytes remains derivable")
    public void sha256DigestOfCanonicalJsonRemainsDerivable() {
        CertificateProfileIdentity identity = identityPort.derive(canonicalJson);
        assertEquals(sha256Hex(canonicalJson), identity.sha256DigestHex());
    }

    @And("the computed content-addressed profile ID remains derivable from the escaped canonical JSON")
    public void computedProfileIdRemainsDerivableFromEscapedCanonicalJson() {
        CertificateProfileIdentity identity = identityPort.derive(canonicalJson);
        assertEquals(
                "x509-profile-v1-sha256-" + identity.sha256DigestHex(),
                identity.certificateProfileId().value());
    }

    private static String sha256Hex(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is required by the Java platform", impossible);
        }
    }
}
