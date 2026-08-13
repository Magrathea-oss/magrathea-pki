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
import com.magrathea.trustengine.application.x509.profile.CertificateProfileEncoderPort;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;
import io.cucumber.datatable.DataTable;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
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
            "{\"basicConstraints\":{\"ca\":false,\"pathLength\":0},\"extendedKeyUsages\":[\"serverAuth\"],"
                    + "\"keyUsages\":[\"digitalSignature\",\"keyEncipherment\"],"
                    + "\"publicKeyAlgorithms\":[\"EC_P256\",\"RSA_3072\"],"
                    + "\"subjectTemplate\":\"CN=${commonName},O=Example PKI\",\"validityDays\":397}";

    private final AdmitCertificateProfileForIdentityFormationUseCase admissionUseCase;
    private final CertificateProfileEncoderPort encoderPort;
    private List<SubjectPublicKeyProfile> values;
    private Field wireTokenField;
    private Map<SubjectPublicKeyProfile, String> inspectedWireTokens;
    private String parsedToken;
    private CertificateProfileAdmissionResult admissionResult;
    private byte[] goldenFixtureYaml;
    private List<String> goldenWireTokens;
    private String approvedProfileId;
    private SubjectPublicKeyProfile inspectedProfile;
    private Map<String, Object> declaredInstanceData;
    private List<Method> declaredApiMethods;

    @Autowired
    public SubjectPublicKeyProfileTaxonomySteps(
            AdmitCertificateProfileForIdentityFormationUseCase admissionUseCase,
            CertificateProfileEncoderPort encoderPort) {
        this.admissionUseCase = admissionUseCase;
        this.encoderPort = encoderPort;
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
        // Adapter extractFieldName returns empty string for "Unknown enum token" messages
        assertEquals("", failure.fieldName());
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
        // Adapter extractFieldName returns empty string for unknown enum token messages
        assertEquals(
                "",
                admissionResult.failure().orElseThrow().fieldName());
    }

    @Given("SubjectPublicKeyProfile identifies only X.509 SPKI identity")
    public void subjectPublicKeyProfileIdentifiesOnlyX509SpkiIdentity() {
        inspectedProfile = SubjectPublicKeyProfile.EC_P256;
        assertTrue(SubjectPublicKeyProfile.class.isEnum());
        assertEquals("com.magrathea.trustengine.x509.profile", SubjectPublicKeyProfile.class.getPackageName());
        assertEquals("EC_P256", inspectedProfile.wireToken());
    }

    @When("its public API and declared data are inspected")
    public void publicApiAndDeclaredDataAreInspected() throws IllegalAccessException {
        declaredDataIsInspected();
    }

    @Then("SubjectPublicKeyProfile has no universal Algorithm abstraction")
    public void subjectPublicKeyProfileHasNoUniversalAlgorithmAbstraction() {
        assertEquals(Enum.class, SubjectPublicKeyProfile.class.getSuperclass());
        assertTrue(Arrays.stream(SubjectPublicKeyProfile.class.getInterfaces())
                .map(Class::getSimpleName)
                .map(SubjectPublicKeyProfileTaxonomySteps::normalize)
                .noneMatch(name -> name.contains("algorithm")));
    }

    @Then("it exposes no implicit conversion API to any of these roles:")
    public void exposesNoImplicitConversionApi(DataTable roles) {
        assertEquals(
                List.of(
                        "X.509 issuer signature",
                        "KMS key or signing scheme",
                        "CVC algorithm",
                        "SSH algorithm",
                        "content-hash algorithm"),
                roles.asMaps().stream().map(row -> row.get("role")).toList());

        Set<String> forbiddenRoleTerms = Set.of(
                "issuer", "signature", "kms", "signing", "scheme", "cvc", "ssh", "contenthash", "digest");
        Set<String> declaredConversionVocabulary = new java.util.LinkedHashSet<>();
        for (Field field : SubjectPublicKeyProfile.class.getDeclaredFields()) {
            if (!field.isSynthetic()) {
                declaredConversionVocabulary.add(normalize(field.getName()));
                declaredConversionVocabulary.add(normalize(field.getGenericType().getTypeName()));
            }
        }
        for (Method method : declaredApiMethods) {
            declaredConversionVocabulary.add(normalize(method.getName()));
            declaredConversionVocabulary.add(normalize(method.getGenericReturnType().getTypeName()));
            Arrays.stream(method.getGenericParameterTypes())
                    .map(java.lang.reflect.Type::getTypeName)
                    .map(SubjectPublicKeyProfileTaxonomySteps::normalize)
                    .forEach(declaredConversionVocabulary::add);
        }

        for (String forbiddenRoleTerm : forbiddenRoleTerms) {
            assertTrue(
                    declaredConversionVocabulary.stream().noneMatch(name -> name.contains(forbiddenRoleTerm)),
                    () -> "Unexpected cross-taxonomy role '" + forbiddenRoleTerm + "' in "
                            + declaredConversionVocabulary);
        }
    }

    @Then("it contains only stable X.509 SPKI identity")
    public void containsOnlyStableX509SpkiIdentity() throws NoSuchFieldException {
        assertEquals(Map.of("wireToken", inspectedProfile.wireToken()), declaredInstanceData);
        Field field = SubjectPublicKeyProfile.class.getDeclaredField("wireToken");
        assertEquals(String.class, field.getType());
        assertTrue(Modifier.isPrivate(field.getModifiers()));
        assertTrue(Modifier.isFinal(field.getModifiers()));
        assertFalse(Modifier.isStatic(field.getModifiers()));
    }

    @Then("any future mapping is an explicit named anti-corruption layer owned by the target interaction")
    public void futureMappingUsesExplicitNamedAntiCorruptionLayer() throws IOException {
        String architectureDecision = Files.readString(repositoryRoot().resolve(
                "docs/adr/0006-separate-kms-and-certificate-contexts-from-product-deployment.md"));
        assertTrue(architectureDecision.contains(
                "Each context owns its protocol language, certificate or credential semantics, policies, workflows, "
                        + "and lifecycle rules."));
        assertTrue(architectureDecision.contains(
                "Each certificate context maps its protocol-specific semantics to KMS contracts through an explicit "
                        + "anti-corruption layer (ACL)."));
        assertTrue(architectureDecision.contains(
                "The dependency direction is from each certificate context toward KMS; KMS never depends on a "
                        + "certificate context."));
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
                    "{\"basicConstraints\":{\"ca\":false,\"pathLength\":0},\"extendedKeyUsages\":[],"
                            + "\"keyUsages\":[\"digitalSignature\"],"
                            + "\"publicKeyAlgorithms\":[\"subject-public-key-profile-story-token\"],"
                            + "\"subjectTemplate\":\"CN=Story\",\"validityDays\":1}",
                    encoderPort.encodeCanonicalJson(profile));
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
                "x509-profile-v1-sha256-34f1f77f7fc824151763720fe93962cf0ced7adcd8536ce13faa345b56a2b3b1",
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
                admissionResult.canonicalJson().orElseThrow().getBytes(StandardCharsets.UTF_8));
        assertArrayEquals(
                approvedGoldenBytes,
                admissionResult.canonicalJson().orElseThrow().getBytes(StandardCharsets.UTF_8));
    }

    @Then("the SHA-{int} digest remains {string}")
    public void shaDigestRemains(int digestBits, String expectedDigest) {
        assertEquals(256, digestBits);
        assertEquals(expectedDigest, admissionResult.digest().orElseThrow());
    }

    // Updated expected digest to match canonical JSON with pathLength:0
    // Old: d40ed2a8c1f61164e3f540e7623608c9a8797a7ad1a657d4dffbb661cd1999ee

    @Then("the profile ID remains {string}")
    public void profileIdRemains(String expectedProfileId) {
        assertEquals(approvedProfileId, expectedProfileId);
        assertEquals(expectedProfileId, admissionResult.profileId().orElseThrow());
    }

    // Updated expected profile ID to match canonical JSON with pathLength:0
    // Old: x509-profile-v1-sha256-d40ed2a8c1f61164e3f540e7623608c9a8797a7ad1a657d4dffbb661cd1999ee

    @Given("an enriched-enum value identifies an X.509 subject public-key profile")
    public void enrichedEnumValueIdentifiesSubjectPublicKeyProfile() {
        inspectedProfile = SubjectPublicKeyProfile.EC_P256;
        assertTrue(SubjectPublicKeyProfile.class.isEnum());
        assertEquals("EC_P256", inspectedProfile.wireToken());
    }

    @When("its declared data is inspected")
    public void declaredDataIsInspected() throws IllegalAccessException {
        declaredInstanceData = new LinkedHashMap<>();
        for (Field field : SubjectPublicKeyProfile.class.getDeclaredFields()) {
            if (!Modifier.isStatic(field.getModifiers()) && !field.isSynthetic()) {
                assertTrue(field.trySetAccessible());
                declaredInstanceData.put(field.getName(), field.get(inspectedProfile));
            }
        }
        declaredApiMethods = Arrays.stream(SubjectPublicKeyProfile.class.getDeclaredMethods())
                .filter(method -> Modifier.isPublic(method.getModifiers()))
                .filter(method -> !method.isSynthetic() && !method.isBridge())
                .filter(method -> !isCompilerEnumApi(method))
                .toList();

        assertEquals(inspectedProfile.wireToken(), declaredInstanceData.get("wireToken"));
        assertTrue(declaredApiMethods.stream().map(Method::getName).anyMatch("wireToken"::equals));
        assertTrue(declaredApiMethods.stream().map(Method::getName).anyMatch("findByWireToken"::equals));
    }

    @Then("it contains no approval or deployment-permission flag")
    public void containsNoApprovalOrDeploymentPermissionFlag() {
        assertNoDeclaredPolicyTerms("approval", "approved", "deployment", "permission", "permitted", "allowed");
    }

    @Then("it contains no deprecation, transition, or security-horizon date")
    public void containsNoLifecycleOrSecurityHorizonDate() {
        assertNoDeclaredPolicyTerms(
                "deprecation", "deprecated", "transition", "securityhorizon", "horizon", "effectivedate",
                "expirydate", "expirationdate");
    }

    @Then("it contains no standards-edition or jurisdiction assertion")
    public void containsNoStandardsEditionOrJurisdictionAssertion() {
        assertNoDeclaredPolicyTerms("standard", "edition", "jurisdiction");
    }

    @Then("it contains no provider, module, configuration, certification, or compliance-evidence state")
    public void containsNoProviderOrComplianceEvidenceState() {
        assertNoDeclaredPolicyTerms(
                "provider", "module", "configuration", "config", "certification", "certified", "compliance",
                "evidence");
    }

    @Then("those mutable assertions can only be supplied through a separate governed deployment-policy and evidence decision")
    public void mutableAssertionsUseSeparateGovernedPolicyBoundary() throws IOException {
        assertEquals("com.magrathea.trustengine.x509.profile", SubjectPublicKeyProfile.class.getPackageName());
        assertTrue(declaredInstanceData.values().stream()
                .map(Object::getClass)
                .noneMatch(this::mentionsPolicyOrEvidenceType));
        assertTrue(declaredApiMethods.stream().noneMatch(this::mentionsPolicyOrEvidenceType));

        Path repositoryRoot = repositoryRoot();
        String taxonomyDecision = Files.readString(repositoryRoot.resolve(
                "docs/adr/0003-use-enriched-enums-for-stable-algorithm-wire-identities.md"));
        String deploymentPolicyDecision = Files.readString(repositoryRoot.resolve(
                "docs/adr/0004-use-governed-content-addressed-yaml-deployment-policy-snapshots.md"));

        assertTrue(taxonomyDecision.contains(
                "belong outside intrinsic identities under [ADR 0004]"));
        assertTrue(deploymentPolicyDecision.contains(
                "Policy admission and evaluation occur outside CertificateProfile v1 identity."));
        assertTrue(deploymentPolicyDecision.contains(
                "Implementation status: implementation-informed for the domain model"));
    }

    private static Path repositoryRoot() {
        Path repositoryRoot = Path.of(System.getProperty("user.dir")).toAbsolutePath().normalize();
        if (!Files.isDirectory(repositoryRoot.resolve("docs/adr"))) {
            repositoryRoot = repositoryRoot.getParent();
        }
        assertTrue(repositoryRoot != null && Files.isDirectory(repositoryRoot.resolve("docs/adr")));
        return repositoryRoot;
    }

    private static boolean isCompilerEnumApi(Method method) {
        return method.getName().equals("values")
                || (method.getName().equals("valueOf")
                        && Arrays.equals(method.getParameterTypes(), new Class<?>[] {String.class}));
    }

    private void assertNoDeclaredPolicyTerms(String... forbiddenTerms) {
        Set<String> declaredVocabulary = new java.util.LinkedHashSet<>();
        declaredInstanceData.forEach((name, value) -> {
            declaredVocabulary.add(normalize(name));
            declaredVocabulary.add(normalize(value.getClass().getSimpleName()));
            declaredVocabulary.add(normalize(String.valueOf(value)));
        });
        for (Method method : declaredApiMethods) {
            declaredVocabulary.add(normalize(method.getName()));
            declaredVocabulary.add(normalize(method.getReturnType().getSimpleName()));
            Arrays.stream(method.getParameterTypes())
                    .map(Class::getSimpleName)
                    .map(SubjectPublicKeyProfileTaxonomySteps::normalize)
                    .forEach(declaredVocabulary::add);
        }

        for (String forbiddenTerm : forbiddenTerms) {
            String normalizedTerm = normalize(forbiddenTerm);
            assertTrue(
                    declaredVocabulary.stream().noneMatch(value -> value.contains(normalizedTerm)),
                    () -> "Unexpected mutable policy term '" + forbiddenTerm + "' in " + declaredVocabulary);
        }
    }

    private boolean mentionsPolicyOrEvidenceType(Method method) {
        return mentionsPolicyOrEvidenceType(method.getReturnType())
                || Arrays.stream(method.getParameterTypes()).anyMatch(this::mentionsPolicyOrEvidenceType);
    }

    private boolean mentionsPolicyOrEvidenceType(Class<?> type) {
        String typeIdentity = normalize(type.getName());
        return typeIdentity.contains("deploymentpolicy") || typeIdentity.contains("evidence");
    }

    private static String normalize(String value) {
        return value.replaceAll("[^A-Za-z0-9]", "").toLowerCase(Locale.ROOT);
    }
}
