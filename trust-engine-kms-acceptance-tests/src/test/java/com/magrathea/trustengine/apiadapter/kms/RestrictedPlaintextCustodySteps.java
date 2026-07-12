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
import com.magrathea.trustengine.infrastructure.kms.key.OpaqueHandleTokenGenerator;
import com.magrathea.trustengine.infrastructure.kms.key.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.key.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.key.PlaintextCustodyConfigurationFailure;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import io.cucumber.java.After;
import io.cucumber.java.en.And;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Clock;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

public class RestrictedPlaintextCustodySteps {
    private static final String ACKNOWLEDGEMENT_CONFIGURATION_KEY =
            "magrathea.kms.plain-file.acknowledge-unencrypted-private-keys";
    private static final String FRESH_HANDLE = "AQIDBAUGBwgJCgsMDQ4PEA";
    private static final byte[] OCCUPIED_KEY_BYTES =
            "pre-existing-custody-value".getBytes(java.nio.charset.StandardCharsets.UTF_8);

    private final RecordingKeyAuditPort auditPort;
    private final Clock kmsClock;
    private final Path custodyDirectory = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-unacknowledged-plain-key-custody-" + UUID.randomUUID());
    private boolean adapterSelected;
    private boolean plaintextAcknowledged;
    private boolean plaintextPrivateKeyCustodyProhibited;
    private PlaintextCustodyConfigurationFailure startupFailure;
    private Path occupiedKeyPath;
    private byte[] occupiedKeyBytesBeforeGeneration;
    private BasicFileAttributes occupiedKeyAttributesBeforeGeneration;
    private String collidedHandle;
    private AtomicInteger generatedHandleCount;
    private OpaqueHandleTokenGenerator deterministicHandleTokenGenerator;
    private int auditEventCountBeforeGeneration;
    private GenerateKeyResult generationResult;

    public RestrictedPlaintextCustodySteps(RecordingKeyAuditPort auditPort, Clock kmsClock) {
        this.auditPort = auditPort;
        this.kmsClock = kmsClock;
    }

    @Given("active KMS custody constraints prohibit plaintext private-key material")
    public void prohibitPlaintextPrivateKeyMaterial() {
        plaintextPrivateKeyCustodyProhibited = true;
    }

    @Given("the KMS configuration explicitly selects PlainFileKeyStoreAdapter")
    public void explicitlySelectPlainFileKeyStoreAdapter() {
        adapterSelected = true;
    }

    @And("the configuration does not acknowledge that private keys will be stored unencrypted")
    public void omitPlaintextAcknowledgement() {
        plaintextAcknowledged = false;
    }

    @And("the configuration acknowledges that private keys will be stored unencrypted")
    public void acknowledgePlaintextPrivateKeys() {
        plaintextAcknowledged = true;
    }

    @When("the KMS validates its startup configuration")
    public void validateStartupConfiguration() {
        assertTrue(adapterSelected);
        PlaintextPrivateKeyCustodyConstraint constraint = plaintextPrivateKeyCustodyProhibited
                ? PlaintextPrivateKeyCustodyConstraint.PROHIBITED
                : PlaintextPrivateKeyCustodyConstraint.PERMITTED;
        PlainFileKeyStoreConfiguration configuration =
                new PlainFileKeyStoreConfiguration(custodyDirectory, plaintextAcknowledged, constraint);
        try {
            PlainFileKeyStoreAdapter.selected(configuration);
        } catch (PlaintextCustodyConfigurationFailure failure) {
            startupFailure = failure;
        }
    }

    @Then("startup is refused with a configuration error identifying the missing plaintext-custody acknowledgement")
    public void startupIsRefusedWithTypedConfigurationError() {
        assertNotNull(startupFailure, "startup must refuse an unacknowledged plaintext custody adapter");
        assertEquals(ACKNOWLEDGEMENT_CONFIGURATION_KEY, startupFailure.configurationKey());
        assertTrue(startupFailure.getMessage().contains(ACKNOWLEDGEMENT_CONFIGURATION_KEY));
    }

    @Then("selecting PlainFileKeyStoreAdapter is refused before creating custody artifacts")
    public void prohibitedPlaintextCustodyIsRefused() {
        assertNotNull(startupFailure, "startup must refuse plaintext custody prohibited by an active constraint");
        assertEquals(
                PlaintextCustodyConfigurationFailure.Reason.PLAINTEXT_PRIVATE_KEY_CUSTODY_PROHIBITED,
                startupFailure.reason());
        assertEquals(PlaintextPrivateKeyCustodyConstraint.PROHIBITED, startupFailure.custodyConstraint());
        assertTrue(startupFailure.getMessage().contains("PROHIBITED"));
        assertTrue(startupFailure.getMessage().contains("plaintext private-key custody"));
    }

    @And("no plaintext custody directory or key file is created")
    public void noPlaintextCustodyArtifactsAreCreated() {
        assertFalse(Files.exists(custodyDirectory));
    }

    @Given("restricted plaintext custody already contains a key at handle {string}")
    public void custodyContainsExistingKey(String handle) throws IOException {
        Files.createDirectories(custodyDirectory);
        occupiedKeyPath = custodyDirectory.resolve(handle + ".pk8");
        Files.write(occupiedKeyPath, OCCUPIED_KEY_BYTES);
        occupiedKeyBytesBeforeGeneration = Files.readAllBytes(occupiedKeyPath);
        occupiedKeyAttributesBeforeGeneration =
                Files.readAttributes(occupiedKeyPath, BasicFileAttributes.class);
    }

    @Given("the next generated handle would be {string}")
    public void nextGeneratedHandleWouldCollide(String handle) {
        collidedHandle = handle;
        generatedHandleCount = new AtomicInteger();
        List<String> deterministicTokens = List.of(handle, FRESH_HANDLE);
        deterministicHandleTokenGenerator = () -> {
            int tokenIndex = generatedHandleCount.getAndIncrement();
            if (tokenIndex >= deterministicTokens.size()) {
                throw new IllegalStateException("Unexpected additional handle-token request");
            }
            return deterministicTokens.get(tokenIndex);
        };
        auditEventCountBeforeGeneration = auditPort.events().size();
    }

    @When("an authenticated caller generates another EC_P256 signing key")
    public void authenticatedCallerGeneratesAnotherKey() {
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory, true, PlaintextPrivateKeyCustodyConstraint.PERMITTED);
        PlainFileKeyStoreAdapter adapter = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration, deterministicHandleTokenGenerator);
        GenerateKeyUseCase useCase = new GenerateKeyUseCase(adapter, auditPort, kmsClock);
        generationResult = useCase.generate(new GenerateKeyCommand(
                "certificate-service",
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "collision-retry-signing-key"));
    }

    @Then("the key at handle {string} remains byte-for-byte unchanged")
    public void occupiedKeyRemainsUnchanged(String handle) throws IOException {
        assertEquals(occupiedKeyPath, custodyDirectory.resolve(handle + ".pk8"));
        assertArrayEquals(occupiedKeyBytesBeforeGeneration, Files.readAllBytes(occupiedKeyPath));
        BasicFileAttributes attributesAfterGeneration =
                Files.readAttributes(occupiedKeyPath, BasicFileAttributes.class);
        assertEquals(occupiedKeyAttributesBeforeGeneration.fileKey(), attributesAfterGeneration.fileKey());
        assertEquals(
                occupiedKeyAttributesBeforeGeneration.lastModifiedTime(),
                attributesAfterGeneration.lastModifiedTime());
    }

    @Then("publication continues with a fresh opaque handle without applying a domain retry limit")
    public void publicationContinuesWithFreshHandle() throws IOException {
        assertEquals(2, generatedHandleCount.get(), "one collision must cause exactly one fresh-token request");
        assertTrue(FRESH_HANDLE.matches("[A-Za-z0-9_-]{22}"));
        assertEquals(16, Base64.getUrlDecoder().decode(FRESH_HANDLE).length);
        assertTrue(Files.isRegularFile(custodyDirectory.resolve(FRESH_HANDLE + ".pk8")));
        try (var files = Files.list(custodyDirectory)) {
            List<Path> custodyFiles = files.toList();
            assertEquals(2, custodyFiles.size(), "the collision must leave only occupied and fresh final files");
            assertFalse(custodyFiles.stream()
                    .anyMatch(path -> path.getFileName().toString().startsWith(".pending-key-")));
        }
    }

    @Then("the caller receives only the freshly published handle")
    public void callerReceivesOnlyFreshHandle() {
        assertEquals(FRESH_HANDLE, generationResult.keyHandle().token());
        assertFalse(collidedHandle.equals(generationResult.keyHandle().token()));
    }

    @Then("no KEY_CREATED event exists for the collided publication attempt")
    public void noAuditEventForCollision() {
        assertEquals(0, scenarioAuditEvents().stream()
                .filter(event -> event.type() == KeyAuditEventType.KEY_CREATED)
                .filter(event -> event.keyHandle().token().equals(collidedHandle))
                .count());
    }

    @Then("exactly one KEY_CREATED event identifies the freshly published handle")
    public void exactlyOneAuditEventIdentifiesFreshHandle() {
        List<KeyAuditEvent> scenarioEvents = scenarioAuditEvents();
        assertEquals(1, scenarioEvents.size(), "generation must record one event after successful publication");
        assertEquals(1, scenarioEvents.stream()
                .filter(event -> event.type() == KeyAuditEventType.KEY_CREATED)
                .filter(event -> event.keyHandle().equals(generationResult.keyHandle()))
                .count());
    }

    private List<KeyAuditEvent> scenarioAuditEvents() {
        return auditPort.events().subList(auditEventCountBeforeGeneration, auditPort.events().size());
    }

    @After
    public void removeUnexpectedCustodyArtifacts() throws IOException {
        if (Files.exists(custodyDirectory)) {
            try (var files = Files.walk(custodyDirectory)) {
                for (Path path : files.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }
}
