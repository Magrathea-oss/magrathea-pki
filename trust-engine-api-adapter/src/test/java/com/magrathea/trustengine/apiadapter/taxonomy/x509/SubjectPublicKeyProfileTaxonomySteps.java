package com.magrathea.trustengine.apiadapter.taxonomy.x509;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.x509.profile.AdmitCertificateProfileForIdentityFormationUseCase;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileAdmissionFailure;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileAdmissionFailureCode;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileAdmissionResult;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;
import io.cucumber.datatable.DataTable;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Autowired;

public class SubjectPublicKeyProfileTaxonomySteps {
    private static final String GOLDEN_CANONICAL_JSON =
            "{\"basicConstraints\":{\"ca\":false},\"extendedKeyUsages\":[\"serverAuth\"],"
                    + "\"keyUsages\":[\"digitalSignature\",\"keyEncipherment\"],"
                    + "\"publicKeyAlgorithms\":[\"EC_P256\",\"RSA_3072\"],"
                    + "\"subjectTemplate\":\"CN=${commonName},O=Example PKI\",\"validityDays\":397}";

    private final AdmitCertificateProfileForIdentityFormationUseCase admissionUseCase;
    private List<SubjectPublicKeyProfile> values;
    private Field wireTokenField;
    private Map<SubjectPublicKeyProfile, String> inspectedWireTokens;
    private String parsedToken;
    private CertificateProfileAdmissionResult admissionResult;
    private byte[] goldenFixtureYaml;
    private List<String> goldenWireTokens;
    private String approvedProfileId;

    @Autowired
    public SubjectPublicKeyProfileTaxonomySteps(
            AdmitCertificateProfileForIdentityFormationUseCase admissionUseCase) {
        this.admissionUseCase = admissionUseCase;
    }

    @Given("the closed X.509 subject public-key profile taxonomy")
    public void closedSubjectPublicKeyProfileTaxonomy() {
        assertTrue(SubjectPublicKeyProfile.class.isEnum());
        values = List.copyOf(Arrays.asList(SubjectPublicKeyProfile.values()));
        assertFalse(values.isEmpty());
    }

    @When("its enriched-enum values are inspected")
    public void inspectEnrichedEnumValues() throws ReflectiveOperationException {
        wireTokenField = SubjectPublicKeyProfile.class.getDeclaredField("wireToken");
        assertTrue(wireTokenField.trySetAccessible());
        inspectedWireTokens = new LinkedHashMap<>();
        for (SubjectPublicKeyProfile value : values) {
            inspectedWireTokens.put(value, (String) wireTokenField.get(value));
        }
    }

    @Then("the complete wire-token vocabulary is:")
    public void completeWireTokenVocabulary(DataTable expectedVocabulary) {
        List<String> expectedTokens = expectedVocabulary.asMaps().stream()
                .map(row -> row.get("wireToken"))
                .toList();
        Set<String> actualTokens = Set.copyOf(inspectedWireTokens.values());

        assertEquals(expectedTokens.size(), values.size());
        assertEquals(Set.copyOf(expectedTokens), actualTokens);
    }

    @Then("each value exposes its wire token as explicit immutable data")
    public void eachValueExposesExplicitImmutableWireToken() throws IllegalAccessException {
        int modifiers = wireTokenField.getModifiers();
        assertTrue(Modifier.isPrivate(modifiers));
        assertTrue(Modifier.isFinal(modifiers));
        assertFalse(Modifier.isStatic(modifiers));
        assertEquals(String.class, wireTokenField.getType());
        assertEquals(values.size(), inspectedWireTokens.values().stream().collect(Collectors.toSet()).size());
        for (SubjectPublicKeyProfile value : values) {
            assertEquals(wireTokenField.get(value), value.wireToken());
        }
    }

    @Given("the closed X.509 subject public-key profile wire-token vocabulary contains {string} and {string}")
    public void closedWireTokenVocabularyContains(String firstWireToken, String secondWireToken) {
        Set<String> actualWireTokens = Arrays.stream(SubjectPublicKeyProfile.values())
                .map(SubjectPublicKeyProfile::wireToken)
                .collect(Collectors.toSet());
        assertEquals(Set.of(firstWireToken, secondWireToken), actualWireTokens);
    }

    @When("a CertificateProfile v1 reader parses the YAML string scalar {string}")
    public void readerParsesYamlStringScalar(String yamlScalar) {
        parsedToken = yamlScalar.replace("\\t", "\t");
        String profileYaml = """
                subjectTemplate: "CN=Story"
                publicKeyAlgorithms:
                  - "%s"
                validityDays: 1
                keyUsages:
                  - "digitalSignature"
                """.formatted(yamlScalar);

        admissionResult = admissionUseCase.admit(profileYaml.getBytes(StandardCharsets.UTF_8));
    }

    @Then("subject public-key profile parsing is rejected")
    public void subjectPublicKeyProfileParsingIsRejected() {
        CertificateProfileAdmissionFailure failure = admissionResult.failure().orElseThrow();
        assertEquals(CertificateProfileAdmissionFailureCode.UNKNOWN_ENUM_TOKEN, failure.code());
        assertEquals("publicKeyAlgorithms[" + parsedToken + "]", failure.fieldName());
        assertTrue(admissionResult.certificateProfile().isEmpty());
        assertTrue(admissionResult.canonicalJson().isEmpty());
        assertTrue(admissionResult.digest().isEmpty());
        assertTrue(admissionResult.profileId().isEmpty());
        assertFalse(admissionResult.integrityGatePassed());
    }

    @Then("the reader does not trim whitespace or fold case before comparison")
    public void readerDoesNotTrimWhitespaceOrFoldCase() {
        assertTrue(SubjectPublicKeyProfile.findByWireToken(parsedToken).isEmpty());
        assertTrue(
                SubjectPublicKeyProfile.findByWireToken(parsedToken.trim()).isPresent()
                        || SubjectPublicKeyProfile.findByWireToken(parsedToken.toUpperCase(Locale.ROOT)).isPresent());
        assertEquals(
                "publicKeyAlgorithms[" + parsedToken + "]",
                admissionResult.failure().orElseThrow().fieldName());
    }

    @Then("serialization uses the wire token rather than the Java enum name or ordinal")
    public void serializationUsesWireTokenRatherThanEnumIdentity() throws IllegalAccessException {
        SubjectPublicKeyProfile value = SubjectPublicKeyProfile.EC_P256;
        String originalWireToken = value.wireToken();
        String independentWireToken = "subject-public-key-profile-story-token";
        assertFalse(independentWireToken.equals(value.name()));
        assertFalse(independentWireToken.equals(Integer.toString(value.ordinal())));

        try {
            wireTokenField.set(value, independentWireToken);
            CertificateProfile profile = new CertificateProfile(
                    new SubjectTemplate("CN=Story"),
                    List.of(value),
                    new ValidityDays(1),
                    List.of(KeyUsage.digitalSignature));

            assertEquals(independentWireToken, value.wireToken());
            assertEquals(
                    "{\"basicConstraints\":{\"ca\":false},\"extendedKeyUsages\":[],"
                            + "\"keyUsages\":[\"digitalSignature\"],"
                            + "\"publicKeyAlgorithms\":[\"subject-public-key-profile-story-token\"],"
                            + "\"subjectTemplate\":\"CN=Story\",\"validityDays\":1}",
                    new String(profile.canonicalJson(), StandardCharsets.UTF_8));
        } finally {
            wireTokenField.set(value, originalWireToken);
        }
        assertEquals(originalWireToken, value.wireToken());
    }

    @Given("the normative CertificateProfile v1 golden fixture has subject public-key profile tokens {string} and {string}")
    public void goldenFixtureHasSubjectPublicKeyProfileTokens(String firstToken, String secondToken) {
        goldenWireTokens = List.of(firstToken, secondToken);
        goldenFixtureYaml = """
                subjectTemplate: "CN=${commonName},O=Example PKI"
                publicKeyAlgorithms: [EC_P256, RSA_3072]
                validityDays: 397
                keyUsages: [digitalSignature, keyEncipherment]
                extendedKeyUsages: [serverAuth]
                basicConstraints: {ca: false}
                """.getBytes(StandardCharsets.UTF_8);

        assertEquals(List.of("EC_P256", "RSA_3072"), goldenWireTokens);
        assertTrue(new String(goldenFixtureYaml, StandardCharsets.UTF_8)
                .contains("publicKeyAlgorithms: [" + firstToken + ", " + secondToken + "]"));
    }

    @Given("its approved profile ID is {string}")
    public void approvedProfileIdIs(String profileId) {
        approvedProfileId = profileId;
        assertEquals(
                "x509-profile-v1-sha256-d40ed2a8c1f61164e3f540e7623608c9a8797a7ad1a657d4dffbb661cd1999ee",
                approvedProfileId);
    }

    @When("the Java type {string} is renamed to {string}")
    public void javaTypeIsRenamed(String legacyTypeName, String renamedTypeName) {
        assertEquals("PublicKeyAlgorithm", legacyTypeName);
        assertEquals(renamedTypeName, SubjectPublicKeyProfile.class.getSimpleName());
        assertThrows(
                ClassNotFoundException.class,
                () -> Class.forName(SubjectPublicKeyProfile.class.getPackageName() + "." + legacyTypeName));
        assertEquals(SubjectPublicKeyProfile.class, CertificateProfile.class.getRecordComponents()[1].getGenericType()
                instanceof java.lang.reflect.ParameterizedType parameterizedType
                        ? parameterizedType.getActualTypeArguments()[0]
                        : null);
    }

    @When("the golden fixture identity is formed using the renamed type")
    public void goldenFixtureIdentityIsFormedUsingRenamedType() {
        admissionResult = admissionUseCase.admit(goldenFixtureYaml);
        CertificateProfile profile = admissionResult.certificateProfile().orElseThrow();
        assertTrue(admissionResult.failure().isEmpty());
        assertEquals(
                List.of(SubjectPublicKeyProfile.EC_P256, SubjectPublicKeyProfile.RSA_3072),
                profile.publicKeyAlgorithms());
        assertTrue(profile.publicKeyAlgorithms().stream()
                .allMatch(value -> value.getClass().equals(SubjectPublicKeyProfile.class)));
    }

    @Then("the YAML field remains {string}")
    public void yamlFieldRemains(String expectedFieldName) {
        assertEquals("publicKeyAlgorithms", expectedFieldName);
        String yaml = new String(goldenFixtureYaml, StandardCharsets.UTF_8);
        assertEquals(1, yaml.lines().filter(line -> line.startsWith(expectedFieldName + ":")).count());
        assertFalse(yaml.contains("subjectPublicKeyProfiles:"));
    }

    @Then("both wire tokens remain unchanged")
    public void bothWireTokensRemainUnchanged() {
        List<String> admittedWireTokens = admissionResult.certificateProfile().orElseThrow()
                .publicKeyAlgorithms().stream()
                .map(SubjectPublicKeyProfile::wireToken)
                .toList();
        assertEquals(goldenWireTokens, admittedWireTokens);
    }

    @Then("the canonical bytes are byte-for-byte equal to the approved CertificateProfile v1 golden bytes")
    public void canonicalBytesEqualApprovedGoldenBytes() {
        byte[] approvedGoldenBytes = GOLDEN_CANONICAL_JSON.getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(
                approvedGoldenBytes,
                admissionResult.certificateProfile().orElseThrow().canonicalJson());
        assertArrayEquals(
                approvedGoldenBytes,
                admissionResult.canonicalJson().orElseThrow().getBytes(StandardCharsets.UTF_8));
    }

    @Then("the SHA-{int} digest remains {string}")
    public void shaDigestRemains(int digestBits, String expectedDigest) {
        assertEquals(256, digestBits);
        assertEquals(expectedDigest, admissionResult.digest().orElseThrow());
    }

    @Then("the profile ID remains {string}")
    public void profileIdRemains(String expectedProfileId) {
        assertEquals(approvedProfileId, expectedProfileId);
        assertEquals(expectedProfileId, admissionResult.profileId().orElseThrow());
    }
}
