package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.lifecycle.CompletePendingKeyAdmissionUseCase;
import com.magrathea.trustengine.application.kms.custody.CustodiedKey;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyResult;
import com.magrathea.trustengine.application.kms.lifecycle.GeneratedAsymmetricKey;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.audit.KeyAuditPort;
import com.magrathea.trustengine.application.kms.lifecycle.KeyClientAccessUseCase;
import com.magrathea.trustengine.application.kms.custody.KeyCustodyPort;
import com.magrathea.trustengine.application.kms.lifecycle.KeyNotUsableException;
import com.magrathea.trustengine.application.kms.lifecycle.PendingKeyAdmissionReport;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.lifecycle.ReconcilePendingKeyAdmissionUseCase;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.apiadapter.kms.KmsKeyLifecycleCucumberConfiguration.RecordingKeyAuditPort;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.CommittedKeyAuditRecord;
import com.magrathea.trustengine.infrastructure.kms.custody.CustodyFilesystemCapabilityProbe;
import com.magrathea.trustengine.infrastructure.kms.custody.CustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.KeyCustodyFailure;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.OpaqueHandleTokenGenerator;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.custody.PlaintextCustodyConfigurationFailure;
import com.magrathea.trustengine.infrastructure.kms.custody.RecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import io.cucumber.java.After;
import io.cucumber.java.en.And;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

public class RestrictedPlaintextCustodySteps {
    private static final String ACKNOWLEDGEMENT_CONFIGURATION_KEY =
            "magrathea.kms.plain-file.acknowledge-unencrypted-private-keys";
    private static final String FRESH_HANDLE = "AQIDBAUGBwgJCgsMDQ4PEA";
    private static final String PUBLICATION_HANDLE = "ERITFBUWFxgZGhscHR4fIA";
    private static final String FAILED_PUBLICATION_HANDLE = "ISIjJCUmJygpKissLS4vMA";
    private static final String INTERRUPTED_PUBLICATION_HANDLE = "MTIzNDU2Nzg5Ojs8PT4_QA";
    private static final String OWNERSHIP_PUBLICATION_HANDLE = "QUJDREVGR0hJSktMTU5PUA";
    private static final String UNSAFE_PUBLICATION_HANDLE = "UVJTVFVWV1hZWltcXV5fYA";
    private static final String UNSAFE_PENDING_TOKEN = "YWJjZGVmZ2hpamtsbW5vcA";
    private static final String RECOVERY_PENDING_NAME = ".pending-key-incomplete-restart-attempt.pk8";
    private static final String DURABLE_AUDIT_HANDLE = "c3VjY2Vzcy1hdWRpdC0xMA";
    private static final String FAILED_ADMISSION_HANDLE = "ZmFpbGVkLWFkbWlzc2lvbg";
    private static final byte[] OCCUPIED_KEY_BYTES =
            "pre-existing-custody-value".getBytes(java.nio.charset.StandardCharsets.UTF_8);

    private final RecordingKeyAuditPort auditPort;
    private final Clock kmsClock;
    private final Path custodyDirectory = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-unacknowledged-plain-key-custody-" + UUID.randomUUID());
    private final Path auditOutboxDirectory = custodyDirectory.resolveSibling(
            custodyDirectory.getFileName() + "-audit-outbox");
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
    private final List<String> publicationSequence = new ArrayList<>();
    private ObservingCustodyPublicationDurability observingDurability;
    private Path failedCustodyDirectory;
    private WriteThenInterruptDurability interruptedDurability;
    private KeyCustodyFailure interruptedGenerationFailure;
    private String configuredExpectedFilesystemOwner;
    private UserPrincipal configuredExpectedOwner;
    private UserPrincipal effectiveProcessOwner;
    private Path ownershipPublishedKey;
    private PosixFileAttributes custodyDirectoryPosixAttributes;
    private PosixFileAttributes publishedKeyPosixAttributes;
    private OwnershipObservingDurability ownershipObservingDurability;
    private String unsafePathRole;
    private String unsafeType;
    private Path unsafePath;
    private Path unsafeTargetPath;
    private Path unsafeContentPath;
    private byte[] unsafeContentBeforeValidation;
    private BasicFileAttributes unsafePathAttributesBeforeValidation;
    private BasicFileAttributes unsafeContentAttributesBeforeValidation;
    private PosixFileAttributes unsafePathPosixAttributesBeforeValidation;
    private PosixFileAttributes unsafeContentPosixAttributesBeforeValidation;
    private KeyCustodyFailure unsafeBoundaryFailure;
    private int unsafeAuditEventCountBeforeValidation;
    private CustodyFilesystemCapabilityProbe unsupportedFilesystemProbe;
    private AtomicInteger unsupportedFilesystemProbeCalls;
    private PlaintextCustodyConfigurationFailure unsupportedFilesystemFailure;
    private String restartHandle;
    private GenerateKeyResult originalRestartResult;
    private byte[] originalRestartPrivateKey;
    private Path restartKeyPath;
    private Path recoveryPendingPath;
    private byte[] recoveryPendingBytes;
    private BasicFileAttributes recoveryPendingAttributes;
    private PlainFileKeyStoreAdapter restartedAdapter;
    private RecoveredCustodiedKey recoveredRestartKey;
    private String durableAuditCaller;
    private PlainFileKeyStoreConfiguration durableAuditConfiguration;
    private PlainFileKeyStoreAdapter durableAuditCustody;
    private RestrictedLocalKeyAuditOutboxAdapter durableAuditOutbox;
    private GenerateKeyUseCase durableAuditUseCase;
    private GenerateKeyResult durableAuditResult;
    private RecoveredCustodiedKey pendingRecoveredBeforeOutbox;
    private RecoveredCustodiedKey pendingRecoveredAfterOutbox;
    private RecoveredCustodiedKey enabledRecoveredAfterRestart;
    private final List<String> durableSuccessSequence = new ArrayList<>();
    private ObservingAuditOutboxDurability observingAuditDurability;
    private String failedAdmissionCaller;
    private PlainFileKeyStoreConfiguration failedAdmissionConfiguration;
    private PlainFileKeyStoreAdapter failedAdmissionCustody;
    private RestrictedLocalKeyAuditOutboxAdapter failedAdmissionOutbox;
    private RecoveredCustodiedKey failedPendingKey;
    private GenerateKeyResult failedAdmissionResult;
    private AdmissionCommitFailure orderedAdmissionFailure;
    private KeyNotUsableException directReadDenial;
    private KeyNotUsableException cryptographicUseDenial;
    private PlainFileKeyStoreAdapter restartedFailedAdmissionCustody;
    private RestrictedLocalKeyAuditOutboxAdapter restartedFailedAdmissionOutbox;
    private RecoveredCustodiedKey restartedFailedPendingKey;
    private PendingKeyAdmissionReport reconciliationReport;
    private Map<String, byte[]> custodyEvidenceAfterFailure;
    private Map<String, byte[]> outboxEvidenceAfterFailure;
    private String crashWindow;
    private RuntimeException simulatedProcessCrash;
    private CrashTearingRecoveryIndexDurability crashRecoveryIndexDurability;
    private long committedPendingIndexBytes;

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
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory, plaintextAcknowledged, constraint, effectiveProcessOwnerName());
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
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                effectiveProcessOwnerName());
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
            assertEquals(2L, custodyFiles.stream()
                    .filter(path -> path.getFileName().toString().endsWith(".pk8"))
                    .count(), "the collision must leave only occupied and fresh final key files");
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

    @Given("an authenticated caller is generating an EC_P256 signing key with restricted plaintext custody")
    public void authenticatedCallerIsGeneratingWithRestrictedCustody() {
        deterministicHandleTokenGenerator = () -> PUBLICATION_HANDLE;
        auditEventCountBeforeGeneration = auditPort.events().size();
    }

    @Given("a custody observer checks final handle paths throughout publication")
    public void observeCustodyPublication() {
        observingDurability = new ObservingCustodyPublicationDurability(
                new FileChannelCustodyPublicationDurability(), publicationSequence);
    }

    @When("the adapter completes the required custody publication sequence")
    public void completeCustodyPublicationSequence() {
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                effectiveProcessOwnerName());
        PlainFileKeyStoreAdapter adapter = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration, deterministicHandleTokenGenerator, observingDurability);
        GenerateKeyUseCase useCase = new GenerateKeyUseCase(adapter, auditPort, kmsClock);
        generationResult = useCase.generate(new GenerateKeyCommand(
                "certificate-service",
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "durable-publication-signing-key"));
        publicationSequence.add("GENERATION_SUCCESS_RELEASED");
    }

    @Then("the complete PKCS#{int} value is written to a pending file and that file is fsynced before publication")
    public void completePkcs8IsForcedBeforePublication(int encodingVersion) {
        assertEquals(8, encodingVersion);
        assertTrue(observingDurability.pendingWasExclusivelyCreatedEmpty());
        assertArrayEquals(observingDurability.completeContent(), observingDurability.forcedPendingContent());
        assertTrue(precedes("PENDING_FILE_FORCED", "FINAL_PATH_PUBLISHED"));
    }

    @Then("the pending file is atomically published at an absent final handle path without replacing any existing path")
    public void pendingIsPublishedWithoutReplacement() {
        assertTrue(observingDurability.finalPathWasAbsent());
        assertEquals(custodyDirectory.resolve(PUBLICATION_HANDLE + ".pk8"), observingDurability.finalPath());
        assertFalse(Files.exists(observingDurability.pendingPath()));
    }

    @Then("from the first visibility of the final handle path, it contains the complete PKCS#{int} value")
    public void firstFinalVisibilityContainsCompletePkcs8(int encodingVersion) {
        assertEquals(8, encodingVersion);
        assertArrayEquals(observingDurability.completeContent(), observingDurability.firstVisibleFinalContent());
        assertArrayEquals(observingDurability.completeContent(), readBytes(observingDurability.finalPath()));
    }

    @Then("the custody directory is fsynced after publication")
    public void custodyDirectoryIsForcedAfterPublication() {
        assertTrue(precedes("FINAL_PATH_PUBLISHED", "CUSTODY_DIRECTORY_FORCED"));
        assertEquals(custodyDirectory.toAbsolutePath().normalize(), observingDurability.forcedDirectory());
    }

    @Then("key-generation success is released only after the custody directory fsync succeeds")
    public void successIsReleasedOnlyAfterDirectoryForce() {
        assertNotNull(generationResult);
        assertEquals(PUBLICATION_HANDLE, generationResult.keyHandle().token());
        assertTrue(precedes("CUSTODY_DIRECTORY_FORCED", "GENERATION_SUCCESS_RELEASED"));
        assertEquals(1, scenarioAuditEvents().size());
        verifyDirectoryForceFailurePreventsSuccess();
    }

    private void verifyDirectoryForceFailurePreventsSuccess() {
        failedCustodyDirectory = custodyDirectory.resolveSibling(custodyDirectory.getFileName() + "-force-failure");
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                failedCustodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                effectiveProcessOwnerName());
        CustodyPublicationDurability faultingDurability = new DirectoryForceFailingDurability(
                new FileChannelCustodyPublicationDurability());
        PlainFileKeyStoreAdapter adapter = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration, () -> FAILED_PUBLICATION_HANDLE, faultingDurability);
        GenerateKeyUseCase useCase = new GenerateKeyUseCase(adapter, auditPort, kmsClock);
        int eventsBeforeFailure = auditPort.events().size();

        assertThrows(KeyCustodyFailure.class, () -> useCase.generate(new GenerateKeyCommand(
                "certificate-service",
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "directory-force-failure-signing-key")));
        assertEquals(eventsBeforeFailure, auditPort.events().size(), "failure must prevent success-side audit release");
        assertTrue(Files.isRegularFile(failedCustodyDirectory.resolve(FAILED_PUBLICATION_HANDLE + ".pk8")));
    }

    @Given("restricted plaintext key publication has an exclusively created pending file")
    public void configureInterruptionAfterPendingFileForce() {
        deterministicHandleTokenGenerator = () -> INTERRUPTED_PUBLICATION_HANDLE;
        auditEventCountBeforeGeneration = auditPort.events().size();
        interruptedDurability = new WriteThenInterruptDurability(
                new FileChannelCustodyPublicationDurability());
    }

    @When("publication is interrupted before the final handle path is durably published")
    public void interruptBeforeFinalPublication() {
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                effectiveProcessOwnerName());
        PlainFileKeyStoreAdapter adapter = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration, deterministicHandleTokenGenerator, interruptedDurability);
        GenerateKeyUseCase useCase = new GenerateKeyUseCase(adapter, auditPort, kmsClock);

        interruptedGenerationFailure = assertThrows(KeyCustodyFailure.class, () -> useCase.generate(
                new GenerateKeyCommand(
                        "certificate-service",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "interrupted-publication-signing-key")));
    }

    @Then("key generation does not succeed")
    public void interruptedGenerationDoesNotSucceed() {
        assertNotNull(interruptedGenerationFailure);
        assertTrue(interruptedGenerationFailure.getCause() instanceof IOException);
        assertEquals(auditEventCountBeforeGeneration, auditPort.events().size(),
                "an interrupted publication must release neither success nor KEY_CREATED");
        assertNull(generationResult, "an interrupted publication must not return a success response");
    }

    @Then("no partial key is visible at a final handle path")
    public void noPartialKeyIsVisibleAtFinalPath() {
        assertTrue(interruptedDurability.pendingWasForcedBeforeInterruption());
        assertFalse(interruptedDurability.publicationWasAttempted());
        assertFalse(Files.exists(custodyDirectory.resolve(INTERRUPTED_PUBLICATION_HANDLE + ".pk8")));
    }

    @Then("any remaining pending artifact is identifiable as pending rather than as a usable key")
    public void pendingArtifactIsNonFinalAndCleaned() {
        String pendingName = interruptedDurability.pendingPath().getFileName().toString();
        assertTrue(pendingName.startsWith(".pending-key-"));
        assertTrue(pendingName.endsWith(".pk8"));
        assertFalse(pendingName.equals(INTERRUPTED_PUBLICATION_HANDLE + ".pk8"));
        assertFalse(Files.exists(interruptedDurability.pendingPath()),
                "the interrupted pending artifact should be cleaned immediately");
    }

    @Then("restart recovery can safely ignore or recover that pending artifact")
    public void restartHasNoInterruptedArtifactToRecover() throws IOException {
        try (var files = Files.list(custodyDirectory)) {
            List<Path> artifacts = files.toList();
            assertEquals(1, artifacts.size(),
                    "immediate cleanup must leave only the reserved recovery journal");
            assertTrue(artifacts.getFirst().getFileName().toString().startsWith(".custody-recovery-index-"));
        }
    }

    @Given("PlainFileKeyStoreAdapter is acknowledged and selected on a POSIX filesystem")
    public void selectAcknowledgedAdapterOnPosixFilesystem() throws IOException {
        assertTrue(Files.getFileStore(custodyDirectory.getParent()).supportsFileAttributeView("posix"));
        plaintextAcknowledged = true;
        adapterSelected = true;
    }

    @Given("the configured expected filesystem owner resolves to the effective KMS process owner")
    public void configuredOwnerResolvesToEffectiveProcessOwner() throws IOException {
        configuredExpectedFilesystemOwner = effectiveProcessOwnerName();
        var lookupService = custodyDirectory.getFileSystem().getUserPrincipalLookupService();
        configuredExpectedOwner = lookupService.lookupPrincipalByName(configuredExpectedFilesystemOwner);
        effectiveProcessOwner = lookupService.lookupPrincipalByName(effectiveProcessOwnerName());
        assertEquals(effectiveProcessOwner, configuredExpectedOwner);
        assertFalse(Files.exists(custodyDirectory), "ownership must resolve before creating custody artifacts");
    }

    @When("restricted plaintext custody is initialized and a key is successfully published")
    public void initializeCustodyAndPublishKey() throws IOException {
        assertTrue(adapterSelected);
        assertTrue(plaintextAcknowledged);
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                configuredExpectedFilesystemOwner);
        ownershipObservingDurability = new OwnershipObservingDurability(
                new FileChannelCustodyPublicationDurability());
        PlainFileKeyStoreAdapter adapter = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration, () -> OWNERSHIP_PUBLICATION_HANDLE, ownershipObservingDurability);

        CustodiedKey published = adapter.generateAndStore(new KeyMetadata(
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "ownership-signing-key",
                KeyLifecycleState.ENABLED,
                KeyOrigin.GENERATED,
                kmsClock.instant()));
        assertEquals(OWNERSHIP_PUBLICATION_HANDLE, published.keyHandle().token());
        ownershipPublishedKey = custodyDirectory.resolve(OWNERSHIP_PUBLICATION_HANDLE + ".pk8");
        custodyDirectoryPosixAttributes = Files.readAttributes(
                custodyDirectory, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        publishedKeyPosixAttributes = Files.readAttributes(
                ownershipPublishedKey, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    }

    @Then("the custody directory POSIX attributes report mode {int}")
    public void custodyDirectoryHasPosixMode(int expectedMode) {
        assertEquals(0700, expectedMode);
        assertEquals(PosixFilePermissions.fromString("rwx------"),
                custodyDirectoryPosixAttributes.permissions());
    }

    @Then("the published key file POSIX attributes report mode {int}")
    public void publishedKeyHasPosixMode(int expectedMode) {
        assertEquals(0600, expectedMode);
        assertEquals(PosixFilePermissions.fromString("rw-------"),
                publishedKeyPosixAttributes.permissions());
        assertEquals(PosixFilePermissions.fromString("rw-------"),
                ownershipObservingDurability.pendingAttributes().permissions());
    }

    @Then("the custody directory and published key file POSIX attributes report the configured expected filesystem owner as owner")
    public void custodyArtifactsHaveConfiguredOwner() {
        assertEquals(configuredExpectedOwner, custodyDirectoryPosixAttributes.owner());
        assertEquals(configuredExpectedOwner, publishedKeyPosixAttributes.owner());
        assertEquals(configuredExpectedOwner, ownershipObservingDurability.pendingAttributes().owner());
    }

    @Then("that owner is the effective KMS process owner")
    public void custodyOwnerIsEffectiveProcessOwner() {
        assertEquals(effectiveProcessOwner, custodyDirectoryPosixAttributes.owner());
        assertEquals(effectiveProcessOwner, publishedKeyPosixAttributes.owner());
    }

    @Then("no group or other identity can read, write, or traverse custody content")
    public void noGroupOrOtherPermissionsExist() {
        Set<PosixFilePermission> nonOwnerPermissions = Set.of(
                PosixFilePermission.GROUP_READ,
                PosixFilePermission.GROUP_WRITE,
                PosixFilePermission.GROUP_EXECUTE,
                PosixFilePermission.OTHERS_READ,
                PosixFilePermission.OTHERS_WRITE,
                PosixFilePermission.OTHERS_EXECUTE);
        assertTrue(java.util.Collections.disjoint(
                custodyDirectoryPosixAttributes.permissions(), nonOwnerPermissions));
        assertTrue(java.util.Collections.disjoint(
                publishedKeyPosixAttributes.permissions(), nonOwnerPermissions));
        assertTrue(java.util.Collections.disjoint(
                ownershipObservingDurability.pendingAttributes().permissions(), nonOwnerPermissions));
    }

    @Given("acknowledged restricted plaintext custody resolves its {string} to {string}")
    public void createUnsafeCustodyPath(String pathRole, String pathType) throws IOException {
        unsafePathRole = pathRole;
        unsafeType = pathType;
        unsafeAuditEventCountBeforeValidation = auditPort.events().size();

        if (pathRole.equals("custody directory")) {
            unsafePath = custodyDirectory;
        } else {
            Files.createDirectories(custodyDirectory);
            unsafePath = pathRole.equals("pending key")
                    ? custodyDirectory.resolve(".pending-key-" + UNSAFE_PENDING_TOKEN + ".pk8")
                    : custodyDirectory.resolve(UNSAFE_PUBLICATION_HANDLE + ".pk8");
        }

        if (pathType.equals("symbolic link")) {
            unsafeTargetPath = custodyDirectory.resolveSibling(
                    custodyDirectory.getFileName() + "-unsafe-target-" + UUID.randomUUID());
            if (pathRole.equals("custody directory")) {
                Files.createDirectories(unsafeTargetPath);
                unsafeContentPath = unsafeTargetPath.resolve("must-not-be-followed.txt");
            } else {
                unsafeContentPath = unsafeTargetPath;
            }
            Files.writeString(unsafeContentPath, "unsafe target must remain unchanged");
            Files.createSymbolicLink(unsafePath, unsafeTargetPath.toAbsolutePath());
        } else {
            assertEquals("non-regular file", pathType);
            Files.createDirectory(unsafePath);
            unsafeContentPath = unsafePath.resolve("must-not-be-modified.txt");
            Files.writeString(unsafeContentPath, "non-regular path must remain unchanged");
        }

        unsafePathAttributesBeforeValidation = Files.readAttributes(
                unsafePath, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        unsafeContentBeforeValidation = Files.readAllBytes(unsafeContentPath);
        unsafeContentAttributesBeforeValidation = Files.readAttributes(
                unsafeContentPath, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        unsafePathPosixAttributesBeforeValidation = Files.readAttributes(
                unsafePath, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        unsafeContentPosixAttributesBeforeValidation = Files.readAttributes(
                unsafeContentPath, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    }

    @When("the adapter validates the custody boundary without following the unsafe path")
    public void validateUnsafeCustodyBoundaryWithoutFollowing() {
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                effectiveProcessOwnerName());
        try {
            PlainFileKeyStoreAdapter adapter = PlainFileKeyStoreAdapter.selectedForAcceptance(
                    configuration,
                    () -> UNSAFE_PUBLICATION_HANDLE,
                    () -> UNSAFE_PENDING_TOKEN,
                    new FileChannelCustodyPublicationDurability());
            GenerateKeyUseCase useCase = new GenerateKeyUseCase(adapter, auditPort, kmsClock);
            generationResult = useCase.generate(new GenerateKeyCommand(
                    "certificate-service",
                    KmsKeyAlgorithm.EC_P256,
                    Set.of(KmsKeyUsage.SIGN),
                    "unsafe-boundary-signing-key"));
        } catch (KeyCustodyFailure failure) {
            unsafeBoundaryFailure = failure;
        }
    }

    @Then("custody initialization or key publication is refused")
    public void unsafeCustodyBoundaryIsRefused() {
        assertNotNull(unsafeBoundaryFailure, unsafePathRole + " " + unsafeType + " must be refused");
        assertTrue(unsafeBoundaryFailure.getCause() instanceof IOException);
    }

    @Then("the unsafe path is neither followed, replaced, nor modified")
    public void unsafePathIsUntouched() throws IOException {
        BasicFileAttributes pathAfter = Files.readAttributes(
                unsafePath, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        assertEquals(unsafePathAttributesBeforeValidation.fileKey(), pathAfter.fileKey());
        assertEquals(unsafePathAttributesBeforeValidation.isSymbolicLink(), pathAfter.isSymbolicLink());
        assertEquals(unsafePathAttributesBeforeValidation.isDirectory(), pathAfter.isDirectory());
        assertEquals(unsafePathAttributesBeforeValidation.size(), pathAfter.size());
        assertEquals(unsafePathAttributesBeforeValidation.lastModifiedTime(), pathAfter.lastModifiedTime());

        PosixFileAttributes pathPosixAfter = Files.readAttributes(
                unsafePath, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        assertEquals(unsafePathPosixAttributesBeforeValidation.owner(), pathPosixAfter.owner());
        assertEquals(unsafePathPosixAttributesBeforeValidation.group(), pathPosixAfter.group());
        assertEquals(unsafePathPosixAttributesBeforeValidation.permissions(), pathPosixAfter.permissions());

        assertArrayEquals(unsafeContentBeforeValidation, Files.readAllBytes(unsafeContentPath));
        BasicFileAttributes contentAfter = Files.readAttributes(
                unsafeContentPath, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        assertEquals(unsafeContentAttributesBeforeValidation.fileKey(), contentAfter.fileKey());
        assertEquals(unsafeContentAttributesBeforeValidation.size(), contentAfter.size());
        assertEquals(unsafeContentAttributesBeforeValidation.lastModifiedTime(), contentAfter.lastModifiedTime());
        PosixFileAttributes contentPosixAfter = Files.readAttributes(
                unsafeContentPath, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        assertEquals(unsafeContentPosixAttributesBeforeValidation.owner(), contentPosixAfter.owner());
        assertEquals(unsafeContentPosixAttributesBeforeValidation.group(), contentPosixAfter.group());
        assertEquals(unsafeContentPosixAttributesBeforeValidation.permissions(), contentPosixAfter.permissions());

        if (unsafeType.equals("symbolic link")) {
            assertEquals(unsafeTargetPath.toAbsolutePath(), Files.readSymbolicLink(unsafePath));
        }
    }

    @Then("no key-generation success is reported")
    public void noSuccessOrAuditIsReportedForUnsafePath() {
        assertNull(generationResult);
        assertEquals(unsafeAuditEventCountBeforeValidation, auditPort.events().size(),
                "unsafe custody refusal must not record KEY_CREATED");
    }

    @Given("PlainFileKeyStoreAdapter is acknowledged and selected")
    public void selectAcknowledgedPlainFileKeyStoreAdapter() {
        plaintextAcknowledged = true;
        adapterSelected = true;
    }

    @Given("the configured custody filesystem cannot enforce the required POSIX permissions and ownership")
    public void reportUnsupportedCustodyFilesystem() {
        unsupportedFilesystemProbeCalls = new AtomicInteger();
        unsupportedFilesystemProbe = ignored -> {
            unsupportedFilesystemProbeCalls.incrementAndGet();
            return false;
        };
    }

    @When("the adapter validates the custody boundary")
    public void validateUnsupportedFilesystemBoundary() {
        assertTrue(adapterSelected);
        assertTrue(plaintextAcknowledged);
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                effectiveProcessOwnerName());
        unsupportedFilesystemFailure = assertThrows(
                PlaintextCustodyConfigurationFailure.class,
                () -> PlainFileKeyStoreAdapter.selectedForAcceptance(
                        configuration,
                        () -> "unused-handle",
                        () -> "unused-pending",
                        new FileChannelCustodyPublicationDurability(),
                        unsupportedFilesystemProbe));
    }

    @Then("custody initialization is refused with an unsupported-filesystem error")
    public void unsupportedFilesystemIsRefused() {
        assertEquals(
                PlaintextCustodyConfigurationFailure.Reason.UNSUPPORTED_FILESYSTEM,
                unsupportedFilesystemFailure.reason());
        assertTrue(unsupportedFilesystemFailure.getMessage().contains("POSIX permissions and ownership"));
    }

    @Then("the adapter does not apply a weaker permission fallback")
    public void noWeakerPermissionFallbackIsApplied() {
        assertEquals(1, unsupportedFilesystemProbeCalls.get());
        assertFalse(Files.exists(custodyDirectory, LinkOption.NOFOLLOW_LINKS),
                "unsupported filesystems must be refused before any fallback or artifact creation");
    }

    @Given("a key with handle {string} was completely and durably published")
    public void publishRestartRecoveryKey(String handle) throws IOException {
        restartHandle = handle;
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                effectiveProcessOwnerName());
        PlainFileKeyStoreAdapter adapter = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration, () -> handle);
        GenerateKeyUseCase useCase = new GenerateKeyUseCase(adapter, auditPort, kmsClock);
        originalRestartResult = useCase.generate(new GenerateKeyCommand(
                "certificate-service",
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "restart-signing-key"));
        restartKeyPath = custodyDirectory.resolve(handle + ".pk8");
        originalRestartPrivateKey = Files.readAllBytes(restartKeyPath);
        assertEquals(handle, originalRestartResult.keyHandle().token());
        assertTrue(originalRestartPrivateKey.length > 0);
    }

    @Given("its metadata records algorithm EC_P256, usage SIGN, label {string}, state ENABLED, origin GENERATED, and its original createdAt")
    public void restartMetadataWasDurablyPublished(String label) {
        KeyMetadata metadata = originalRestartResult.metadata();
        assertEquals(KmsKeyAlgorithm.EC_P256, metadata.algorithm());
        assertEquals(Set.of(KmsKeyUsage.SIGN), metadata.usages());
        assertEquals(label, metadata.label());
        assertEquals(KeyLifecycleState.ENABLED, metadata.state());
        assertEquals(KeyOrigin.GENERATED, metadata.origin());
        assertEquals(kmsClock.instant(), metadata.createdAt());
    }

    @Given("an incomplete pending file from another generation attempt remains in custody")
    public void leaveIncompletePendingFile() throws IOException {
        recoveryPendingPath = custodyDirectory.resolve(RECOVERY_PENDING_NAME);
        recoveryPendingBytes = "not a PKCS#8 key and never a committed record"
                .getBytes(java.nio.charset.StandardCharsets.UTF_8);
        Files.write(
                recoveryPendingPath,
                recoveryPendingBytes,
                java.nio.file.StandardOpenOption.CREATE_NEW,
                java.nio.file.StandardOpenOption.WRITE);
        Files.setPosixFilePermissions(recoveryPendingPath, PosixFilePermissions.fromString("rw-------"));
        recoveryPendingAttributes = Files.readAttributes(
                recoveryPendingPath, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    }

    @When("the KMS restarts and recovers restricted plaintext custody")
    public void restartAndRecoverRestrictedCustody() {
        if (crashWindow != null) {
            restartedFailedAdmissionCustody = PlainFileKeyStoreAdapter.selected(failedAdmissionConfiguration);
            restartedFailedAdmissionOutbox = new RestrictedLocalKeyAuditOutboxAdapter(auditOutboxDirectory);
            restartedFailedPendingKey = restartedFailedAdmissionCustody.recoverCommitted(
                    failedPendingKey.keyHandle());
            return;
        }
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                effectiveProcessOwnerName());
        restartedAdapter = PlainFileKeyStoreAdapter.selected(configuration);
        recoveredRestartKey = restartedAdapter.recoverCommitted(new KeyHandle(restartHandle));
    }

    @Then("handle {string} identifies the same private and public key pair as before restart")
    public void restartPreservesKeyPairIdentity(String handle) throws Exception {
        assertEquals(handle, recoveredRestartKey.keyHandle().token());
        assertArrayEquals(originalRestartPrivateKey, Files.readAllBytes(restartKeyPath));
        assertArrayEquals(
                ((GeneratedAsymmetricKey) originalRestartResult).subjectPublicKeyInfo(),
                recoveredRestartKey.subjectPublicKeyInfo());

        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        PrivateKey privateKey = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(originalRestartPrivateKey));
        PublicKey publicKey = keyFactory.generatePublic(
                new X509EncodedKeySpec(recoveredRestartKey.subjectPublicKeyInfo()));
        byte[] challenge = "restart-identity-proof".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(privateKey);
        signer.update(challenge);
        byte[] signature = signer.sign();
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(publicKey);
        verifier.update(challenge);
        assertTrue(verifier.verify(signature), "recovered public key must correspond to the original private key");
    }

    @Then("its recovered metadata is identical, including the original createdAt")
    public void restartPreservesExactMetadata() {
        assertEquals(originalRestartResult.metadata(), recoveredRestartKey.metadata());
        assertEquals(kmsClock.instant(), recoveredRestartKey.metadata().createdAt());
    }

    @Then("the incomplete pending file is not listed, read, or used as a key")
    public void pendingFileIsIgnoredDuringRecovery() throws IOException {
        assertArrayEquals(recoveryPendingBytes, Files.readAllBytes(recoveryPendingPath));
        BasicFileAttributes attributesAfter = Files.readAttributes(
                recoveryPendingPath, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        assertEquals(recoveryPendingAttributes.fileKey(), attributesAfter.fileKey());
        assertEquals(recoveryPendingAttributes.size(), attributesAfter.size());
        assertEquals(recoveryPendingAttributes.lastModifiedTime(), attributesAfter.lastModifiedTime());
        assertThrows(
                KeyCustodyFailure.class,
                () -> restartedAdapter.recoverCommitted(new KeyHandle("incomplete-restart-attempt")));
        assertFalse(recoveredRestartKey.keyHandle().token().startsWith(".pending-"));
    }

    @Given("an authenticated caller {string} requests an EC_P256 signing key")
    public void requestDurablyAuditedKey(String callerIdentity) {
        durableAuditCaller = callerIdentity;
    }

    @Given("restricted plaintext custody and the KEY_CREATED audit\\/outbox store are available")
    public void prepareDurableCustodyAndAuditOutbox() {
        durableAuditConfiguration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                effectiveProcessOwnerName());
        durableAuditCustody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                durableAuditConfiguration, () -> DURABLE_AUDIT_HANDLE);
        observingAuditDurability = new ObservingAuditOutboxDurability(
                new FileChannelAuditOutboxDurability(), durableSuccessSequence);
        durableAuditOutbox = new RestrictedLocalKeyAuditOutboxAdapter(
                auditOutboxDirectory, observingAuditDurability);
        KeyCustodyPort orderedCustodyBoundary = new KeyCustodyPort() {
            @Override
            public CustodiedKey generateAndStore(KeyMetadata metadata) {
                CustodiedKey generated = durableAuditCustody.generateAndStore(metadata);
                PlainFileKeyStoreAdapter restarted = PlainFileKeyStoreAdapter.selected(durableAuditConfiguration);
                pendingRecoveredBeforeOutbox = restarted.recoverCommitted(generated.keyHandle());
                durableSuccessSequence.add("PENDING_AUDIT_CUSTODY_AND_INDEX_COMMITTED");
                return generated;
            }

            @Override
            public void commitMetadataTransition(KeyHandle keyHandle, KeyMetadata metadata) {
                pendingRecoveredAfterOutbox = PlainFileKeyStoreAdapter.selected(durableAuditConfiguration)
                        .recoverCommitted(keyHandle);
                durableSuccessSequence.add("PENDING_AUDIT_RECOVERED_AFTER_OUTBOX");
                durableAuditCustody.commitMetadataTransition(keyHandle, metadata);
                enabledRecoveredAfterRestart = PlainFileKeyStoreAdapter.selected(durableAuditConfiguration)
                        .recoverCommitted(keyHandle);
                durableSuccessSequence.add("ENABLED_RECOVERY_INDEX_COMMITTED");
            }
        };
        KeyAuditPort orderedAuditBoundary = event -> {
            durableAuditOutbox.record(event);
            durableSuccessSequence.add("AUDIT_OUTBOX_COMMITTED");
        };
        durableAuditUseCase = new GenerateKeyUseCase(orderedCustodyBoundary, orderedAuditBoundary, kmsClock);
    }

    @When("key generation succeeds")
    public void generateDurablyAuditedKey() {
        durableAuditResult = durableAuditUseCase.generate(new GenerateKeyCommand(
                durableAuditCaller,
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "durably-audited-signing-key"));
        durableSuccessSequence.add("SUCCESS_RESPONSE_RELEASED");
    }

    @Then("the key and its recovery-index record are durably committed with lifecycle state PENDING_AUDIT")
    public void pendingAuditCustodyAndIndexAreDurablyCommitted() throws IOException {
        Path privateKeyPath = custodyDirectory.resolve(durableAuditResult.keyHandle().token() + ".pk8");
        assertTrue(Files.readAllBytes(privateKeyPath).length > 0);
        assertEquals(durableAuditResult.keyHandle(), pendingRecoveredBeforeOutbox.keyHandle());
        assertEquals(KeyLifecycleState.PENDING_AUDIT, pendingRecoveredBeforeOutbox.metadata().state());
        assertArrayEquals(
                ((GeneratedAsymmetricKey) durableAuditResult).subjectPublicKeyInfo(),
                pendingRecoveredBeforeOutbox.subjectPublicKeyInfo());
        assertEquals(
                durableAuditResult.metadata(),
                pendingRecoveredBeforeOutbox.metadata().completeAuditBackedActivation());
        assertTrue(precedes(
                durableSuccessSequence,
                "PENDING_AUDIT_CUSTODY_AND_INDEX_COMMITTED",
                "AUDIT_OUTBOX_FILE_FORCED"));
        assertFalse(auditOutboxDirectory.startsWith(custodyDirectory));
    }

    @Then("a durable KEY_CREATED audit\\/outbox record identifies the same handle and caller {string}")
    public void durableAuditRecordMatchesResult(String expectedCaller) throws IOException {
        List<CommittedKeyAuditRecord> records = durableAuditOutbox.readCommitted();
        assertEquals(1, records.size());
        CommittedKeyAuditRecord record = records.getFirst();
        assertEquals(KeyAuditEventType.KEY_CREATED, record.type());
        assertEquals(durableAuditResult.keyHandle(), record.keyHandle());
        assertEquals(expectedCaller, record.callerIdentity());
        assertEquals(kmsClock.instant(), record.occurredAt());
        assertTrue(observingAuditDurability.eventFrameWasForced());
        assertTrue(Files.size(durableAuditOutbox.outboxPath()) <= RestrictedLocalKeyAuditOutboxAdapter.MAX_OUTBOX_BYTES);
        byte[] outboxBytes = Files.readAllBytes(durableAuditOutbox.outboxPath());
        byte[] privateKey = Files.readAllBytes(
                custodyDirectory.resolve(durableAuditResult.keyHandle().token() + ".pk8"));
        assertFalse(contains(outboxBytes, privateKey), "audit outbox must not contain PKCS#8 private material");
        assertEquals(PosixFilePermissions.fromString("rw-------"),
                Files.getPosixFilePermissions(durableAuditOutbox.outboxPath()));
    }

    @Then("the lifecycle transition for the same handle from PENDING_AUDIT to ENABLED is durably committed after the matching outbox record")
    public void enabledTransitionIsCommittedAfterMatchingOutbox() {
        assertEquals(durableAuditResult.keyHandle(), pendingRecoveredAfterOutbox.keyHandle());
        assertEquals(KeyLifecycleState.PENDING_AUDIT, pendingRecoveredAfterOutbox.metadata().state(),
                "outbox presence must not infer activation");
        assertEquals(durableAuditResult.keyHandle(), enabledRecoveredAfterRestart.keyHandle());
        assertEquals(KeyLifecycleState.ENABLED, enabledRecoveredAfterRestart.metadata().state());
        assertEquals(durableAuditResult.metadata(), enabledRecoveredAfterRestart.metadata());
        assertArrayEquals(
                pendingRecoveredBeforeOutbox.subjectPublicKeyInfo(),
                enabledRecoveredAfterRestart.subjectPublicKeyInfo());
        assertEquals(
                pendingRecoveredBeforeOutbox.metadata().completeAuditBackedActivation(),
                enabledRecoveredAfterRestart.metadata());
        assertTrue(precedes(
                durableSuccessSequence,
                "AUDIT_OUTBOX_COMMITTED",
                "PENDING_AUDIT_RECOVERED_AFTER_OUTBOX"));
        assertTrue(precedes(
                durableSuccessSequence,
                "PENDING_AUDIT_RECOVERED_AFTER_OUTBOX",
                "ENABLED_RECOVERY_INDEX_COMMITTED"));
    }

    @Then("the success response is released only after all three durable outcomes are committed in that order")
    public void successFollowsAllThreeDurableCommits() {
        assertNotNull(durableAuditResult);
        assertEquals(KeyLifecycleState.ENABLED, durableAuditResult.metadata().state());
        assertTrue(precedes(
                durableSuccessSequence,
                "PENDING_AUDIT_CUSTODY_AND_INDEX_COMMITTED",
                "AUDIT_OUTBOX_FILE_FORCED"));
        assertTrue(precedes(durableSuccessSequence, "AUDIT_OUTBOX_FILE_FORCED", "AUDIT_OUTBOX_COMMITTED"));
        assertTrue(precedes(
                durableSuccessSequence,
                "AUDIT_OUTBOX_COMMITTED",
                "ENABLED_RECOVERY_INDEX_COMMITTED"));
        assertTrue(precedes(
                durableSuccessSequence,
                "ENABLED_RECOVERY_INDEX_COMMITTED",
                "SUCCESS_RESPONSE_RELEASED"));
    }

    @Given("an authenticated caller requests an EC_P256 signing key")
    public void requestKeyWhoseAdmissionWillFail() {
        failedAdmissionCaller = "certificate-service";
    }

    @Given("restricted plaintext custody has durably committed the key and its recovery-index record as PENDING_AUDIT")
    public void commitPendingKeyBeforeRemainingAdmission() {
        preparePendingAdmission(new FileChannelRecoveryIndexDurability());
    }

    @Given("restricted plaintext custody has durably committed a generated key and its recovery-index record as PENDING_AUDIT")
    public void commitGeneratedPendingKeyBeforeCrash() throws IOException {
        failedAdmissionCaller = "certificate-service";
        crashRecoveryIndexDurability = new CrashTearingRecoveryIndexDurability(
                new FileChannelRecoveryIndexDurability());
        preparePendingAdmission(crashRecoveryIndexDurability);
        committedPendingIndexBytes = Files.size(custodyDirectory.resolve(".custody-recovery-index-v1"));
    }

    private void preparePendingAdmission(RecoveryIndexDurability recoveryIndexDurability) {
        failedAdmissionConfiguration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                effectiveProcessOwnerName());
        failedAdmissionCustody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                failedAdmissionConfiguration,
                () -> FAILED_ADMISSION_HANDLE,
                new FileChannelCustodyPublicationDurability(),
                recoveryIndexDurability);
        KeyMetadata pendingMetadata = new KeyMetadata(
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "failed-admission-signing-key",
                KeyLifecycleState.PENDING_AUDIT,
                KeyOrigin.GENERATED,
                kmsClock.instant());
        CustodiedKey generated = failedAdmissionCustody.generateAndStore(pendingMetadata);
        failedPendingKey = PlainFileKeyStoreAdapter.selected(failedAdmissionConfiguration)
                .recoverCommitted(generated.keyHandle());
        failedAdmissionOutbox = new RestrictedLocalKeyAuditOutboxAdapter(auditOutboxDirectory);

        assertEquals(FAILED_ADMISSION_HANDLE, failedPendingKey.keyHandle().token());
        assertEquals(KeyLifecycleState.PENDING_AUDIT, failedPendingKey.metadata().state());
        assertArrayEquals(generated.subjectPublicKeyInfo(), failedPendingKey.subjectPublicKeyInfo());
    }

    @When("ordered admission fails because {string}")
    public void failOneOrderedAdmissionCommit(String commitFailure) throws IOException {
        boolean failOutboxCommit = commitFailure.equals(
                "the matching KEY_CREATED outbox record cannot be durably committed");
        boolean failEnabledCommit = commitFailure.equals(
                "the ENABLED lifecycle transition cannot be durably committed after the matching KEY_CREATED outbox record was committed");
        assertTrue(failOutboxCommit || failEnabledCommit, "unexpected admission failure point");

        KeyAuditEvent matchingEvent = new KeyAuditEvent(
                KeyAuditEventType.KEY_CREATED,
                failedPendingKey.keyHandle(),
                failedAdmissionCaller,
                failedPendingKey.metadata().createdAt());
        KeyAuditPort auditBoundary = failOutboxCommit
                ? new FailBeforeMatchingAuditCommit(failedAdmissionOutbox, matchingEvent)
                : failedAdmissionOutbox;
        KeyCustodyPort custodyBoundary = failEnabledCommit
                ? new FailBeforeEnabledTransitionCommit(failedAdmissionCustody, failedPendingKey.keyHandle())
                : failedAdmissionCustody;
        CompletePendingKeyAdmissionUseCase useCase =
                new CompletePendingKeyAdmissionUseCase(custodyBoundary, auditBoundary);

        orderedAdmissionFailure = assertThrows(
                AdmissionCommitFailure.class,
                () -> failedAdmissionResult = useCase.complete(failedAdmissionCaller, failedPendingKey));
        custodyEvidenceAfterFailure = snapshotRegularFiles(custodyDirectory);
        outboxEvidenceAfterFailure = snapshotRegularFiles(auditOutboxDirectory);
    }

    @When("^the KMS crashes \"(before the matching KEY_CREATED outbox commit|after the outbox commit but before activation|during the durable ENABLED lifecycle activation)\"$")
    public void crashDuringOrderedAdmission(String requestedCrashWindow) throws IOException {
        crashWindow = requestedCrashWindow;
        KeyAuditEvent matchingEvent = new KeyAuditEvent(
                KeyAuditEventType.KEY_CREATED,
                failedPendingKey.keyHandle(),
                failedAdmissionCaller,
                failedPendingKey.metadata().createdAt());
        KeyAuditPort auditBoundary = failedAdmissionOutbox;
        KeyCustodyPort custodyBoundary = failedAdmissionCustody;

        switch (requestedCrashWindow) {
            case "before the matching KEY_CREATED outbox commit" ->
                    auditBoundary = new FailBeforeMatchingAuditCommit(failedAdmissionOutbox, matchingEvent);
            case "after the outbox commit but before activation" ->
                    custodyBoundary = new FailBeforeEnabledTransitionCommit(
                            failedAdmissionCustody, failedPendingKey.keyHandle());
            case "during the durable ENABLED lifecycle activation" ->
                    crashRecoveryIndexDurability.tearNextFrame();
            default -> throw new AssertionError("Unexpected crash window: " + requestedCrashWindow);
        }

        CompletePendingKeyAdmissionUseCase useCase =
                new CompletePendingKeyAdmissionUseCase(custodyBoundary, auditBoundary);
        simulatedProcessCrash = assertThrows(
                RuntimeException.class,
                () -> failedAdmissionResult = useCase.complete(failedAdmissionCaller, failedPendingKey));
        if (requestedCrashWindow.equals("during the durable ENABLED lifecycle activation")) {
            assertTrue(simulatedProcessCrash instanceof KeyCustodyFailure);
            assertTrue(crashRecoveryIndexDurability.tornFrameBytes() > Integer.BYTES);
            assertTrue(crashRecoveryIndexDurability.tornFrameBytes()
                    < crashRecoveryIndexDurability.completeFrameBytes());
            assertEquals(
                    committedPendingIndexBytes + crashRecoveryIndexDurability.tornFrameBytes(),
                    Files.size(custodyDirectory.resolve(".custody-recovery-index-v1")));
        } else {
            assertTrue(simulatedProcessCrash instanceof AdmissionCommitFailure);
            assertEquals(
                    committedPendingIndexBytes,
                    Files.size(custodyDirectory.resolve(".custody-recovery-index-v1")));
        }
        custodyEvidenceAfterFailure = snapshotRegularFiles(custodyDirectory);
        outboxEvidenceAfterFailure = snapshotRegularFiles(auditOutboxDirectory);
    }

    @Then("the caller receives no successful key-generation result")
    public void failedAdmissionReturnsNoSuccess() {
        assertNull(failedAdmissionResult);
        assertNotNull(orderedAdmissionFailure);
    }

    @Then("no successful key-generation result has been released")
    public void crashReleasedNoSuccess() {
        assertNull(failedAdmissionResult);
        assertNotNull(simulatedProcessCrash);
    }

    @Then("the key recovers in lifecycle state PENDING_AUDIT")
    public void crashedKeyRecoversPending() {
        assertEquals(KeyLifecycleState.PENDING_AUDIT, restartedFailedPendingKey.metadata().state());
        assertEquals(failedPendingKey.metadata(), restartedFailedPendingKey.metadata());
        assertArrayEquals(failedPendingKey.subjectPublicKeyInfo(), restartedFailedPendingKey.subjectPublicKeyInfo());
    }

    @Then("the key is omitted from ordinary key lists and denied to direct client reads and every cryptographic operation")
    public void crashedPendingKeyIsUnavailableToClients() {
        KeyClientAccessUseCase clientAccess = new KeyClientAccessUseCase(restartedFailedAdmissionCustody);
        assertFalse(clientAccess.isVisibleInOrdinaryKeyList(failedPendingKey.keyHandle()));
        directReadDenial = assertThrows(
                KeyNotUsableException.class,
                () -> clientAccess.authorizeDirectRead(failedPendingKey.keyHandle()));
        cryptographicUseDenial = assertThrows(
                KeyNotUsableException.class,
                () -> clientAccess.authorizeCryptographicUse(failedPendingKey.keyHandle()));
        assertTypedPendingDenial(directReadDenial);
        assertTypedPendingDenial(cryptographicUseDenial);
        assertFalse(restartedFailedPendingKey.metadata().state().permitsCryptographicUse());
    }

    @Then("the key's latest durable lifecycle state is PENDING_AUDIT")
    public void failedAdmissionRemainsDurablyPending() {
        RecoveredCustodiedKey durable = failedAdmissionCustody.recoverCommitted(failedPendingKey.keyHandle());
        assertEquals(KeyLifecycleState.PENDING_AUDIT, durable.metadata().state());
        assertEquals(failedPendingKey.metadata(), durable.metadata());
        assertArrayEquals(failedPendingKey.subjectPublicKeyInfo(), durable.subjectPublicKeyInfo());
    }

    @Then("the key is omitted from ordinary key lists")
    public void pendingKeyIsOmittedFromOrdinaryLists() {
        KeyClientAccessUseCase clientAccess = new KeyClientAccessUseCase(failedAdmissionCustody);
        assertFalse(clientAccess.isVisibleInOrdinaryKeyList(failedPendingKey.keyHandle()));
        assertEquals(
                failedPendingKey.keyHandle(),
                failedAdmissionCustody.recoverCommitted(failedPendingKey.keyHandle()).keyHandle(),
                "the pending key remains visible only through the internal recovery boundary");
    }

    @Then("direct client reads of the key are denied")
    public void pendingKeyDirectReadIsDenied() {
        KeyClientAccessUseCase clientAccess = new KeyClientAccessUseCase(failedAdmissionCustody);
        directReadDenial = assertThrows(
                KeyNotUsableException.class,
                () -> clientAccess.authorizeDirectRead(failedPendingKey.keyHandle()));
        assertTypedPendingDenial(directReadDenial);
    }

    @Then("every cryptographic operation with its handle is denied")
    public void pendingKeyCryptographicUseIsDenied() {
        KeyClientAccessUseCase clientAccess = new KeyClientAccessUseCase(failedAdmissionCustody);
        cryptographicUseDenial = assertThrows(
                KeyNotUsableException.class,
                () -> clientAccess.authorizeCryptographicUse(failedPendingKey.keyHandle()));
        assertTypedPendingDenial(cryptographicUseDenial);
        assertFalse(failedPendingKey.metadata().state().permitsCryptographicUse(),
                "the shared lifecycle authorization gate must deny before any private-key operation");
    }

    @Then("restart recovery preserves the key as PENDING_AUDIT")
    public void restartPreservesFailedAdmissionAsPending() {
        restartedFailedAdmissionCustody = PlainFileKeyStoreAdapter.selected(failedAdmissionConfiguration);
        restartedFailedAdmissionOutbox = new RestrictedLocalKeyAuditOutboxAdapter(auditOutboxDirectory);
        restartedFailedPendingKey = restartedFailedAdmissionCustody.recoverCommitted(failedPendingKey.keyHandle());

        assertEquals(KeyLifecycleState.PENDING_AUDIT, restartedFailedPendingKey.metadata().state());
        assertEquals(failedPendingKey.metadata(), restartedFailedPendingKey.metadata());
        assertArrayEquals(failedPendingKey.subjectPublicKeyInfo(), restartedFailedPendingKey.subjectPublicKeyInfo());
    }

    @Then("read-only internal reconciliation reports that a matching KEY_CREATED outbox event {string}")
    public void reconciliationReportsExactMatchingEvent(String eventExists) {
        ReconcilePendingKeyAdmissionUseCase reconciliation = new ReconcilePendingKeyAdmissionUseCase(
                restartedFailedAdmissionCustody, restartedFailedAdmissionOutbox);
        reconciliationReport = reconciliation.reconcile(failedPendingKey.keyHandle(), failedAdmissionCaller);
        boolean expectedEventExists = switch (eventExists) {
            case "exists" -> true;
            case "does not exist" -> false;
            default -> throw new AssertionError("Unexpected matching-event expectation: " + eventExists);
        };

        KeyAuditEvent exactExpectedEvent = new KeyAuditEvent(
                KeyAuditEventType.KEY_CREATED,
                failedPendingKey.keyHandle(),
                failedAdmissionCaller,
                failedPendingKey.metadata().createdAt());
        assertEquals(failedPendingKey.keyHandle(), reconciliationReport.keyHandle());
        assertEquals(KeyLifecycleState.PENDING_AUDIT, reconciliationReport.lifecycleState());
        assertEquals(expectedEventExists, reconciliationReport.matchingKeyCreatedEventExists());
        assertEquals(expectedEventExists, restartedFailedAdmissionOutbox.containsCommitted(exactExpectedEvent));
        List<CommittedKeyAuditRecord> committedRecords = restartedFailedAdmissionOutbox.readCommitted();
        assertEquals(expectedEventExists ? 1 : 0, committedRecords.size());
        if (expectedEventExists) {
            CommittedKeyAuditRecord exactRecord = committedRecords.getFirst();
            assertEquals(exactExpectedEvent.type(), exactRecord.type());
            assertEquals(exactExpectedEvent.keyHandle(), exactRecord.keyHandle());
            assertEquals(exactExpectedEvent.callerIdentity(), exactRecord.callerIdentity());
            assertEquals(exactExpectedEvent.occurredAt(), exactRecord.occurredAt());
        }
    }

    @Then("recovery and reconciliation do not automatically activate, quarantine, or delete the key")
    public void reconciliationLeavesAllDurableEvidenceUnchanged() throws IOException {
        assertEquals(KeyLifecycleState.PENDING_AUDIT, reconciliationReport.lifecycleState());
        assertEquals(
                failedPendingKey.keyHandle(),
                restartedFailedAdmissionCustody.recoverCommitted(failedPendingKey.keyHandle()).keyHandle());
        assertTrue(Files.isRegularFile(custodyDirectory.resolve(FAILED_ADMISSION_HANDLE + ".pk8")));
        assertSnapshotsEqual(custodyEvidenceAfterFailure, snapshotRegularFiles(custodyDirectory));
        assertSnapshotsEqual(outboxEvidenceAfterFailure, snapshotRegularFiles(auditOutboxDirectory));
        assertFalse(custodyEvidenceAfterFailure.keySet().stream()
                .anyMatch(name -> name.contains("quarantine") || name.contains("delete")));
        if (crashWindow != null) {
            assertEquals(KeyLifecycleState.PENDING_AUDIT,
                    restartedFailedAdmissionCustody.recoverCommitted(failedPendingKey.keyHandle())
                            .metadata().state(),
                    "outbox presence or a torn activation frame must never infer ENABLED");
            if (crashWindow.equals("during the durable ENABLED lifecycle activation")) {
                assertTrue(crashRecoveryIndexDurability.tornFrameBytes() > Integer.BYTES,
                        "the crash fixture must persist a realistic incomplete activation frame");
            }
        }
    }

    private void assertTypedPendingDenial(KeyNotUsableException denial) {
        assertEquals(failedPendingKey.keyHandle(), denial.keyHandle());
        assertEquals(KeyLifecycleState.PENDING_AUDIT, denial.lifecycleState());
        assertTrue(denial.getMessage().contains("PENDING_AUDIT"));
    }

    private static boolean contains(byte[] container, byte[] candidate) {
        outer:
        for (int offset = 0; offset <= container.length - candidate.length; offset++) {
            for (int index = 0; index < candidate.length; index++) {
                if (container[offset + index] != candidate[index]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    private static boolean precedes(List<String> sequence, String earlier, String later) {
        int earlierIndex = sequence.indexOf(earlier);
        return earlierIndex >= 0 && sequence.indexOf(later) > earlierIndex;
    }

    private static String effectiveProcessOwnerName() {
        return ProcessHandle.current().info().user()
                .orElseThrow(() -> new IllegalStateException("Effective KMS process owner is unavailable"));
    }

    private boolean precedes(String earlier, String later) {
        int earlierIndex = publicationSequence.indexOf(earlier);
        int laterIndex = publicationSequence.indexOf(later);
        return earlierIndex >= 0 && laterIndex > earlierIndex;
    }

    private static byte[] readBytes(Path path) {
        try {
            return Files.readAllBytes(path);
        } catch (IOException failure) {
            throw new AssertionError("Cannot read observed custody path", failure);
        }
    }

    @After
    public void removeUnexpectedCustodyArtifacts() throws IOException {
        deleteRecursively(custodyDirectory);
        deleteRecursively(auditOutboxDirectory);
        if (failedCustodyDirectory != null) {
            deleteRecursively(failedCustodyDirectory);
        }
        if (unsafeTargetPath != null) {
            deleteRecursively(unsafeTargetPath);
        }
    }

    private static void deleteRecursively(Path directory) throws IOException {
        if (Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
            try (var files = Files.walk(directory)) {
                for (Path path : files.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private static Map<String, byte[]> snapshotRegularFiles(Path root) throws IOException {
        Map<String, byte[]> snapshot = new LinkedHashMap<>();
        try (var paths = Files.walk(root)) {
            for (Path path : paths.filter(Files::isRegularFile).sorted().toList()) {
                snapshot.put(root.relativize(path).toString(), Files.readAllBytes(path));
            }
        }
        return Map.copyOf(snapshot);
    }

    private static void assertSnapshotsEqual(
            Map<String, byte[]> expected,
            Map<String, byte[]> actual) {
        assertEquals(expected.keySet(), actual.keySet(), "durable evidence paths changed");
        for (String path : expected.keySet()) {
            assertArrayEquals(expected.get(path), actual.get(path), "durable evidence changed: " + path);
        }
    }

    private static final class FailBeforeMatchingAuditCommit implements KeyAuditPort {
        private final KeyAuditPort realOutbox;
        private final KeyAuditEvent expectedEvent;

        private FailBeforeMatchingAuditCommit(KeyAuditPort realOutbox, KeyAuditEvent expectedEvent) {
            this.realOutbox = realOutbox;
            this.expectedEvent = expectedEvent;
        }

        @Override
        public void record(KeyAuditEvent event) {
            assertNotNull(realOutbox);
            assertEquals(expectedEvent, event);
            throw new AdmissionCommitFailure("Acceptance-injected failure before KEY_CREATED outbox commit");
        }
    }

    private static final class FailBeforeEnabledTransitionCommit implements KeyCustodyPort {
        private final KeyCustodyPort realCustody;
        private final KeyHandle expectedHandle;

        private FailBeforeEnabledTransitionCommit(KeyCustodyPort realCustody, KeyHandle expectedHandle) {
            this.realCustody = realCustody;
            this.expectedHandle = expectedHandle;
        }

        @Override
        public CustodiedKey generateAndStore(KeyMetadata metadata) {
            return realCustody.generateAndStore(metadata);
        }

        @Override
        public void commitMetadataTransition(KeyHandle keyHandle, KeyMetadata metadata) {
            assertEquals(expectedHandle, keyHandle);
            assertEquals(KeyLifecycleState.ENABLED, metadata.state());
            throw new AdmissionCommitFailure("Acceptance-injected failure before ENABLED transition commit");
        }
    }

    private static final class CrashTearingRecoveryIndexDurability implements RecoveryIndexDurability {
        private final RecoveryIndexDurability delegate;
        private boolean tearNextFrame;
        private int tornFrameBytes;
        private int completeFrameBytes;

        private CrashTearingRecoveryIndexDurability(RecoveryIndexDurability delegate) {
            this.delegate = delegate;
        }

        @Override
        public void appendAndForce(FileChannel channel, byte[] completeFrame) throws IOException {
            if (!tearNextFrame) {
                delegate.appendAndForce(channel, completeFrame);
                return;
            }
            tearNextFrame = false;
            completeFrameBytes = completeFrame.length;
            tornFrameBytes = Math.max(Integer.BYTES + 1, completeFrame.length / 2);
            ByteBuffer incompleteFrame = ByteBuffer.wrap(completeFrame, 0, tornFrameBytes);
            while (incompleteFrame.hasRemaining()) {
                channel.write(incompleteFrame);
            }
            channel.force(true);
            throw new IOException("Acceptance-injected crash after a torn activation frame reached storage");
        }

        private void tearNextFrame() {
            tearNextFrame = true;
        }

        private int tornFrameBytes() {
            return tornFrameBytes;
        }

        private int completeFrameBytes() {
            return completeFrameBytes;
        }
    }

    private static final class AdmissionCommitFailure extends RuntimeException {
        private AdmissionCommitFailure(String message) {
            super(message);
        }
    }

    private static final class ObservingAuditOutboxDurability implements AuditOutboxDurability {
        private final AuditOutboxDurability delegate;
        private final List<String> sequence;
        private boolean eventFrameWasForced;

        private ObservingAuditOutboxDurability(AuditOutboxDurability delegate, List<String> sequence) {
            this.delegate = delegate;
            this.sequence = sequence;
        }

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
            if (channel.size() > 8L) {
                eventFrameWasForced = true;
                sequence.add("AUDIT_OUTBOX_FILE_FORCED");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }

        private boolean eventFrameWasForced() {
            return eventFrameWasForced;
        }
    }

    private static final class OwnershipObservingDurability implements CustodyPublicationDurability {
        private final CustodyPublicationDurability delegate;
        private PosixFileAttributes pendingAttributes;

        private OwnershipObservingDurability(CustodyPublicationDurability delegate) {
            this.delegate = delegate;
        }

        @Override
        public void writeAndForce(Path pending, byte[] content) throws IOException {
            pendingAttributes = Files.readAttributes(
                    pending, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            delegate.writeAndForce(pending, content);
        }

        @Override
        public void publishAtomicallyWithoutReplacement(Path pending, Path destination) throws IOException {
            delegate.publishAtomicallyWithoutReplacement(pending, destination);
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }

        private PosixFileAttributes pendingAttributes() {
            return pendingAttributes;
        }
    }

    private static final class ObservingCustodyPublicationDurability implements CustodyPublicationDurability {
        private final CustodyPublicationDurability delegate;
        private final List<String> sequence;
        private Path pendingPath;
        private Path finalPath;
        private Path forcedDirectory;
        private byte[] completeContent;
        private byte[] forcedPendingContent;
        private byte[] firstVisibleFinalContent;
        private boolean pendingWasExclusivelyCreatedEmpty;
        private boolean finalPathWasAbsent;

        private ObservingCustodyPublicationDurability(
                CustodyPublicationDurability delegate, List<String> sequence) {
            this.delegate = delegate;
            this.sequence = sequence;
        }

        @Override
        public void writeAndForce(Path pending, byte[] content) throws IOException {
            pendingPath = pending;
            pendingWasExclusivelyCreatedEmpty = Files.isRegularFile(pending) && Files.size(pending) == 0L;
            completeContent = content.clone();
            delegate.writeAndForce(pending, content);
            forcedPendingContent = Files.readAllBytes(pending);
            sequence.add("PENDING_FILE_FORCED");
        }

        @Override
        public void publishAtomicallyWithoutReplacement(Path pending, Path destination) throws IOException {
            finalPath = destination;
            finalPathWasAbsent = Files.notExists(destination);
            delegate.publishAtomicallyWithoutReplacement(pending, destination);
            firstVisibleFinalContent = Files.readAllBytes(destination);
            sequence.add("FINAL_PATH_PUBLISHED");
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
            forcedDirectory = directory;
            sequence.add("CUSTODY_DIRECTORY_FORCED");
        }

        private boolean pendingWasExclusivelyCreatedEmpty() {
            return pendingWasExclusivelyCreatedEmpty;
        }

        private boolean finalPathWasAbsent() {
            return finalPathWasAbsent;
        }

        private Path pendingPath() {
            return pendingPath;
        }

        private Path finalPath() {
            return finalPath;
        }

        private Path forcedDirectory() {
            return forcedDirectory;
        }

        private byte[] completeContent() {
            return completeContent.clone();
        }

        private byte[] forcedPendingContent() {
            return forcedPendingContent.clone();
        }

        private byte[] firstVisibleFinalContent() {
            return firstVisibleFinalContent.clone();
        }
    }

    private static final class WriteThenInterruptDurability implements CustodyPublicationDurability {
        private final CustodyPublicationDurability delegate;
        private Path pendingPath;
        private boolean pendingWasForcedBeforeInterruption;
        private boolean publicationWasAttempted;

        private WriteThenInterruptDurability(CustodyPublicationDurability delegate) {
            this.delegate = delegate;
        }

        @Override
        public void writeAndForce(Path pending, byte[] completeContent) throws IOException {
            pendingPath = pending;
            assertTrue(Files.isRegularFile(pending));
            assertEquals(0L, Files.size(pending), "the pending path must be exclusively created empty");
            delegate.writeAndForce(pending, completeContent);
            assertArrayEquals(completeContent, Files.readAllBytes(pending));
            pendingWasForcedBeforeInterruption = true;
            throw new IOException("Acceptance-injected interruption after pending-file fsync");
        }

        @Override
        public void publishAtomicallyWithoutReplacement(Path pending, Path destination) {
            publicationWasAttempted = true;
            throw new AssertionError("final publication must not be attempted after interruption");
        }

        @Override
        public void forceDirectory(Path directory) {
            throw new AssertionError("directory force must not follow an interrupted pending write");
        }

        private Path pendingPath() {
            return pendingPath;
        }

        private boolean pendingWasForcedBeforeInterruption() {
            return pendingWasForcedBeforeInterruption;
        }

        private boolean publicationWasAttempted() {
            return publicationWasAttempted;
        }
    }

    private static final class DirectoryForceFailingDurability implements CustodyPublicationDurability {
        private final CustodyPublicationDurability delegate;

        private DirectoryForceFailingDurability(CustodyPublicationDurability delegate) {
            this.delegate = delegate;
        }

        @Override
        public void writeAndForce(Path pending, byte[] completeContent) throws IOException {
            delegate.writeAndForce(pending, completeContent);
        }

        @Override
        public void publishAtomicallyWithoutReplacement(Path pending, Path destination) throws IOException {
            delegate.publishAtomicallyWithoutReplacement(pending, destination);
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            throw new IOException("Acceptance-injected custody-directory fsync failure");
        }
    }
}
