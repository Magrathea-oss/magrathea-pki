package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.key.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.key.GenerateKeyResult;
import com.magrathea.trustengine.application.kms.key.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.key.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.key.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.key.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.apiadapter.kms.KmsKeyLifecycleCucumberConfiguration.RecordingKeyAuditPort;
import com.magrathea.trustengine.infrastructure.kms.key.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.key.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import io.cucumber.datatable.DataTable;
import io.cucumber.java.After;
import io.cucumber.java.en.And;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.lang.reflect.RecordComponent;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public class KmsKeyLifecycleSteps {
    private static final Instant EXPECTED_CREATED_AT = Instant.parse("2026-02-03T04:05:06Z");

    private final RecordingKeyAuditPort auditPort;
    private final Clock kmsClock;
    private final Path custodyDirectory = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-restricted-plain-key-custody-" + UUID.randomUUID());
    private GenerateKeyUseCase useCase;
    private String caller;
    private boolean restrictedAdapterSelected;
    private boolean noComplianceClaim;
    private GenerateKeyResult result;
    private Path storedPrivateKey;

    public KmsKeyLifecycleSteps(RecordingKeyAuditPort auditPort, Clock kmsClock) {
        this.auditPort = auditPort;
        this.kmsClock = kmsClock;
    }

    @Given("caller {string} is authenticated to KMS")
    public void authenticatedCaller(String caller) {
        this.caller = caller;
    }

    @And("PlainFileKeyStoreAdapter is explicitly selected for a development or bootstrap environment")
    public void restrictedAdapterIsSelected() {
        restrictedAdapterSelected = true;
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        useCase = new GenerateKeyUseCase(PlainFileKeyStoreAdapter.selected(configuration), auditPort, kmsClock);
    }

    @And("that environment makes no regulated-production custody or compliance claim")
    public void noRegulatedProductionClaim() {
        noComplianceClaim = true;
    }

    @When("the caller requests key generation with:")
    public void generateKey(DataTable table) throws IOException {
        assertTrue(restrictedAdapterSelected);
        assertTrue(noComplianceClaim);
        Map<String, String> request = table.asMap(String.class, String.class);
        result = useCase.generate(new GenerateKeyCommand(
                caller,
                KmsKeyAlgorithm.findByWireToken(request.get("algorithm")).orElseThrow(),
                Set.of(KmsKeyUsage.findByWireToken(request.get("usages")).orElseThrow()),
                request.get("label")));
        try (var files = Files.list(custodyDirectory)) {
            List<Path> storedKeyFiles = files
                    .filter(path -> path.getFileName().toString().endsWith(".pk8"))
                    .toList();
            assertEquals(1, storedKeyFiles.size(), "exactly one private key must be stored");
            storedPrivateKey = storedKeyFiles.getFirst();
        }
    }

    @Then("the KMS returns an opaque KeyHandle")
    public void opaqueKeyHandle() {
        String token = result.keyHandle().token();
        assertTrue(token.matches("[A-Za-z0-9_-]{22}"));
        assertEquals(16, Base64.getUrlDecoder().decode(token).length);
        assertFalse(token.contains(custodyDirectory.toString()));
        assertEquals(token + ".pk8", storedPrivateKey.getFileName().toString());
    }

    @And("the KMS returns the public key encoded as DER SubjectPublicKeyInfo")
    public void derSubjectPublicKeyInfo() throws Exception {
        PublicKey publicKey = KeyFactory.getInstance("EC")
                .generatePublic(new X509EncodedKeySpec(result.subjectPublicKeyInfo()));
        assertTrue(publicKey instanceof ECPublicKey);
        assertArrayEquals(publicKey.getEncoded(), result.subjectPublicKeyInfo());
    }

    @And("the key metadata includes:")
    public void expectedMetadata(DataTable table) {
        Map<String, String> expected = table.asMap(String.class, String.class);
        assertEquals(KmsKeyAlgorithm.findByWireToken(expected.get("algorithm")).orElseThrow(), result.metadata().algorithm());
        assertEquals(Set.of(KmsKeyUsage.findByWireToken(expected.get("usages")).orElseThrow()), result.metadata().usages());
        assertEquals(expected.get("label"), result.metadata().label());
        assertEquals(KeyLifecycleState.findByWireToken(expected.get("state")).orElseThrow(), result.metadata().state());
        assertEquals(KeyOrigin.findByWireToken(expected.get("origin")).orElseThrow(), result.metadata().origin());
    }

    @And("the key metadata includes a createdAt timestamp")
    public void timestampFromInjectedClock() {
        assertEquals(EXPECTED_CREATED_AT, result.metadata().createdAt());
    }

    @And("the KMS response does not contain private key material")
    public void noPrivateMaterialInResponse() throws Exception {
        assertEquals(List.of("keyHandle", "subjectPublicKeyInfo", "metadata"),
                Arrays.stream(GenerateKeyResult.class.getRecordComponents()).map(RecordComponent::getName).toList());
        byte[] storedBytes = Files.readAllBytes(storedPrivateKey);
        assertNotNull(KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(storedBytes)));
        assertFalse(Arrays.equals(storedBytes, result.subjectPublicKeyInfo()));
        if (Files.getFileStore(storedPrivateKey).supportsFileAttributeView("posix")) {
            assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
                    Files.getPosixFilePermissions(storedPrivateKey));
            assertEquals(Set.of(
                            PosixFilePermission.OWNER_READ,
                            PosixFilePermission.OWNER_WRITE,
                            PosixFilePermission.OWNER_EXECUTE),
                    Files.getPosixFilePermissions(custodyDirectory));
        }
    }

    @And("a KEY_CREATED audit event records the KeyHandle and caller identity {string}")
    public void keyCreatedAudit(String expectedCaller) {
        assertEquals(1, auditPort.events().size());
        KeyAuditEvent event = auditPort.events().getFirst();
        assertEquals(KeyAuditEventType.KEY_CREATED, event.type());
        assertEquals(result.keyHandle(), event.keyHandle());
        assertEquals(expectedCaller, event.callerIdentity());
        assertEquals(EXPECTED_CREATED_AT, event.occurredAt());
    }

    @After
    public void removeRestrictedPlaintextCustodyFixture() throws IOException {
        if (Files.exists(custodyDirectory)) {
            try (var files = Files.walk(custodyDirectory)) {
                for (Path path : files.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }
}
