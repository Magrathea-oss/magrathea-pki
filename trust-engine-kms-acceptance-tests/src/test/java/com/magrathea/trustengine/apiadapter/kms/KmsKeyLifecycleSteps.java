package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.lifecycle.DisableKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyResult;
import com.magrathea.trustengine.application.kms.lifecycle.GeneratedAsymmetricKey;
import com.magrathea.trustengine.application.kms.lifecycle.GeneratedSecretKey;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.lifecycle.KeyClientAccessUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.KeyListEntry;
import com.magrathea.trustengine.application.kms.lifecycle.KeyNotUsableException;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.apiadapter.kms.KmsKeyLifecycleCucumberConfiguration.RecordingKeyAuditPort;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.CommittedKeyAuditRecord;
import com.magrathea.trustengine.infrastructure.kms.custody.CustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation;
import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation.DeploymentScope;
import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation.OperatingSystemIdentity;
import com.magrathea.trustengine.infrastructure.kms.nonce.KmsOsAccountIdentity;
import com.magrathea.trustengine.infrastructure.kms.nonce.LinuxRenameat2NonceTransitionDurability;
import com.magrathea.trustengine.infrastructure.kms.nonce.NonceStorageQualification;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.custody.PlaintextCustodyConfigurationFailure;
import com.magrathea.trustengine.infrastructure.kms.custody.RecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.nonce.RestrictedLocalNonceAuthorityAdapter;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import io.cucumber.datatable.DataTable;
import io.cucumber.java.After;
import io.cucumber.java.Before;
import io.cucumber.java.en.And;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.lang.reflect.RecordComponent;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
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
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.UUID;

public class KmsKeyLifecycleSteps {
    private static final Instant EXPECTED_CREATED_AT = Instant.parse("2026-02-03T04:05:06Z");

    private final RecordingKeyAuditPort auditPort;
    private final Clock kmsClock;
    private final Path custodyDirectory = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-restricted-plain-key-custody-" + UUID.randomUUID());
    private final Path auditOutboxDirectory = custodyDirectory.resolveSibling(
            custodyDirectory.getFileName() + "-audit-outbox");
    private final Path aesNonceAuthorityRoot = custodyDirectory.resolveSibling(
            custodyDirectory.getFileName() + "-nonce-authority-v1-test-only");
    private GenerateKeyUseCase useCase;
    private String caller;
    private boolean restrictedAdapterSelected;
    private boolean noComplianceClaim;
    private GenerateKeyResult result;
    private Path storedPrivateKey;
    private PlainFileKeyStoreConfiguration listConfiguration;
    private List<GenerateKeyResult> generatedListKeys = List.of();
    private List<KeyListEntry> returnedKeys = List.of();
    private List<CommittedKeyAuditRecord> listAuditRecords = List.of();
    private PlainFileKeyStoreConfiguration metadataLookupConfiguration;
    private GenerateKeyResult generatedMetadataLookupKey;
    private KeyMetadata returnedMetadata;
    private PlainFileKeyStoreConfiguration disableConfiguration;
    private GenerateKeyResult generatedKeyToDisable;
    private KeyMetadata disabledMetadata;
    private PlainFileKeyStoreAdapter restartedDisabledCustody;
    private RecoveredCustodiedKey recoveredDisabledKey;
    private KeyNotUsableException disabledUseDenial;
    private int privateKeyProviderInvocationCount;
    private final List<String> aesDurabilityOrder = new ArrayList<>();
    private PlainFileKeyStoreConfiguration aesConfiguration;
    private RestrictedLocalKeyAuditOutboxAdapter aesOutbox;
    private RecordingSecureRandom aesSecureRandom;
    private Path storedAesKey;
    private AesIndexFrame pendingAesFrame;
    private AesIndexFrame enabledAesFrame;
    private boolean privateAndSecretAcknowledgementEnabled;
    private boolean oldPrivateOnlyAcknowledgementProvedInsufficient;
    private boolean noAesComplianceClaim;
    private GeneratedAsymmetricKey ecRegressionResult;

    public KmsKeyLifecycleSteps(RecordingKeyAuditPort auditPort, Clock kmsClock) {
        this.auditPort = auditPort;
        this.kmsClock = kmsClock;
    }

    @Before
    public void resetScenarioAuditFixture() {
        auditPort.reset();
    }

    @Given("the KMS contains keys with labels {string}, {string}, and {string}")
    public void kmsContainsSuccessfullyGeneratedKeys(String firstLabel, String secondLabel, String thirdLabel) {
        Set<String> labels = Set.of(firstLabel, secondLabel, thirdLabel);
        assertEquals(3, labels.size(), "the scenario requires three distinct labels");
        listConfiguration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        PlainFileKeyStoreAdapter custody = PlainFileKeyStoreAdapter.selected(listConfiguration);
        RestrictedLocalKeyAuditOutboxAdapter outbox =
                new RestrictedLocalKeyAuditOutboxAdapter(auditOutboxDirectory);
        GenerateKeyUseCase generator = new GenerateKeyUseCase(custody, outbox, kmsClock);
        generatedListKeys = labels.stream()
                .map(label -> generator.generate(new GenerateKeyCommand(
                        "key-list-fixture",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        label)))
                .toList();
        assertTrue(generatedListKeys.stream()
                .allMatch(generated -> generated.metadata().state() == KeyLifecycleState.ENABLED));
        listAuditRecords = outbox.readCommitted();
        assertEquals(3, listAuditRecords.size(), "every generated fixture key must have a committed audit record");
    }

    @When("the client lists all keys")
    public void clientListsAllKeys() {
        PlainFileKeyStoreAdapter restartedCustody = PlainFileKeyStoreAdapter.selected(listConfiguration);
        RestrictedLocalKeyAuditOutboxAdapter restartedOutbox =
                new RestrictedLocalKeyAuditOutboxAdapter(auditOutboxDirectory);
        listAuditRecords = restartedOutbox.readCommitted();
        returnedKeys = new KeyClientAccessUseCase(restartedCustody).listKeys();
    }

    @Then("the returned list contains {int} entries")
    public void returnedListContainsEntries(int expectedCount) {
        assertEquals(expectedCount, returnedKeys.size());
    }

    @And("each entry has a KeyHandle and metadata")
    public void eachEntryHasAHandleAndCompleteMetadata() {
        Set<String> expectedLabels = Set.copyOf(generatedListKeys.stream()
                .map(generated -> generated.metadata().label())
                .toList());
        Set<String> actualLabels = Set.copyOf(returnedKeys.stream()
                .map(entry -> entry.metadata().label())
                .toList());
        assertEquals(expectedLabels, actualLabels, "ordinary listing has no scenario-defined order");
        assertEquals(
                Set.copyOf(generatedListKeys.stream().map(GenerateKeyResult::keyHandle).toList()),
                Set.copyOf(returnedKeys.stream().map(KeyListEntry::keyHandle).toList()));
        for (KeyListEntry entry : returnedKeys) {
            assertNotNull(entry.keyHandle());
            assertNotNull(entry.metadata());
            assertEquals(KmsKeyAlgorithm.EC_P256, entry.metadata().algorithm());
            assertEquals(Set.of(KmsKeyUsage.SIGN), entry.metadata().usages());
            assertTrue(expectedLabels.contains(entry.metadata().label()));
            assertEquals(KeyLifecycleState.ENABLED, entry.metadata().state());
            assertEquals(KeyOrigin.GENERATED, entry.metadata().origin());
            assertEquals(EXPECTED_CREATED_AT, entry.metadata().createdAt());
            assertTrue(listAuditRecords.stream().anyMatch(audit ->
                    audit.type() == KeyAuditEventType.KEY_CREATED
                            && audit.keyHandle().equals(entry.keyHandle())
                            && audit.callerIdentity().equals("key-list-fixture")
                            && audit.occurredAt().equals(EXPECTED_CREATED_AT)));
        }
    }

    @Given("a key exists with label {string} and algorithm {word}")
    public void keyExistsForMetadataLookup(String label, String algorithm) {
        KmsKeyAlgorithm expectedAlgorithm = KmsKeyAlgorithm.findByWireToken(algorithm).orElseThrow();
        metadataLookupConfiguration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        PlainFileKeyStoreAdapter custody = PlainFileKeyStoreAdapter.selected(metadataLookupConfiguration);
        RestrictedLocalKeyAuditOutboxAdapter outbox =
                new RestrictedLocalKeyAuditOutboxAdapter(auditOutboxDirectory);
        generatedMetadataLookupKey = new GenerateKeyUseCase(custody, outbox, kmsClock).generate(
                new GenerateKeyCommand(
                        "key-metadata-lookup-fixture",
                        expectedAlgorithm,
                        Set.of(KmsKeyUsage.SIGN),
                        label));

        assertTrue(generatedMetadataLookupKey.keyHandle().token().matches("[A-Za-z0-9_-]{22}"));
        assertEquals(KeyLifecycleState.ENABLED, generatedMetadataLookupKey.metadata().state());
        List<CommittedKeyAuditRecord> auditRecords = outbox.readCommitted();
        assertEquals(1, auditRecords.size());
        CommittedKeyAuditRecord auditRecord = auditRecords.getFirst();
        assertEquals(KeyAuditEventType.KEY_CREATED, auditRecord.type());
        assertEquals(generatedMetadataLookupKey.keyHandle(), auditRecord.keyHandle());
        assertEquals("key-metadata-lookup-fixture", auditRecord.callerIdentity());
        assertEquals(generatedMetadataLookupKey.metadata().createdAt(), auditRecord.occurredAt());
    }

    @When("the client reads metadata for the key's KeyHandle")
    public void clientReadsMetadataByOpaqueHandle() {
        PlainFileKeyStoreAdapter restartedCustody =
                PlainFileKeyStoreAdapter.selected(metadataLookupConfiguration);
        RestrictedLocalKeyAuditOutboxAdapter restartedOutbox =
                new RestrictedLocalKeyAuditOutboxAdapter(auditOutboxDirectory);
        assertEquals(1, restartedOutbox.readCommitted().size(),
                "the audit outcome must remain committed across adapter restart");
        returnedMetadata = new KeyClientAccessUseCase(restartedCustody)
                .readMetadata(generatedMetadataLookupKey.keyHandle());
    }

    @Then("the returned metadata includes:")
    public void returnedMetadataIncludes(DataTable table) {
        Map<String, String> expected = table.asMap(String.class, String.class);
        assertEquals(
                KmsKeyAlgorithm.findByWireToken(expected.get("algorithm")).orElseThrow(),
                returnedMetadata.algorithm());
        assertEquals(
                Set.of(KmsKeyUsage.findByWireToken(expected.get("usages")).orElseThrow()),
                returnedMetadata.usages());
        assertEquals(withoutDisplayQuotes(expected.get("label")), returnedMetadata.label());
        assertEquals(
                KeyLifecycleState.findByWireToken(expected.get("state")).orElseThrow(),
                returnedMetadata.state());
        assertEquals(KeyOrigin.GENERATED, returnedMetadata.origin());
        assertEquals(EXPECTED_CREATED_AT, returnedMetadata.createdAt());
        assertEquals(generatedMetadataLookupKey.metadata(), returnedMetadata,
                "metadata lookup must return the complete originally committed metadata");
    }

    @Given("a key exists with label {string} in state ENABLED")
    public void enabledKeyExistsForDisable(String label) {
        disableConfiguration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        PlainFileKeyStoreAdapter custody = PlainFileKeyStoreAdapter.selected(disableConfiguration);
        RestrictedLocalKeyAuditOutboxAdapter outbox =
                new RestrictedLocalKeyAuditOutboxAdapter(auditOutboxDirectory);
        generatedKeyToDisable = new GenerateKeyUseCase(custody, outbox, kmsClock).generate(
                new GenerateKeyCommand(
                        "key-disable-fixture",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        label));

        assertEquals(KeyLifecycleState.ENABLED, generatedKeyToDisable.metadata().state());
        assertEquals(generatedKeyToDisable.metadata(), PlainFileKeyStoreAdapter.selected(disableConfiguration)
                .recoverCommitted(generatedKeyToDisable.keyHandle())
                .metadata(), "the three-phase generated key must recover as ENABLED before disable");
        assertEquals(1, outbox.readCommitted().size(),
                "three-phase generation must commit its matching KEY_CREATED record");
    }

    @When("the client disables the key")
    public void clientDisablesKey() {
        PlainFileKeyStoreAdapter restartedCustody = PlainFileKeyStoreAdapter.selected(disableConfiguration);
        disabledMetadata = new DisableKeyUseCase(restartedCustody, restartedCustody)
                .disable(generatedKeyToDisable.keyHandle());

        restartedDisabledCustody = PlainFileKeyStoreAdapter.selected(disableConfiguration);
        recoveredDisabledKey = restartedDisabledCustody.recoverCommitted(generatedKeyToDisable.keyHandle());
        assertEquals(1, new RestrictedLocalKeyAuditOutboxAdapter(auditOutboxDirectory)
                .readCommitted().size(), "disable does not invent an unrequired audit event");
    }

    @Then("the key metadata shows state DISABLED")
    public void keyMetadataShowsDisabled() {
        KeyMetadata enabled = generatedKeyToDisable.metadata();
        assertEquals(KeyLifecycleState.DISABLED, disabledMetadata.state());
        assertEquals(disabledMetadata, recoveredDisabledKey.metadata(),
                "restart must recover the durably appended DISABLED transition");
        assertEquals(enabled.algorithm(), disabledMetadata.algorithm());
        assertEquals(enabled.usages(), disabledMetadata.usages());
        assertEquals(enabled.label(), disabledMetadata.label());
        assertEquals(enabled.origin(), disabledMetadata.origin());
        assertEquals(enabled.createdAt(), disabledMetadata.createdAt());
        assertArrayEquals(asymmetric(generatedKeyToDisable).subjectPublicKeyInfo(),
                recoveredDisabledKey.subjectPublicKeyInfo());
    }

    @And("a sign operation with the disabled key is denied")
    public void signWithDisabledKeyIsDenied() {
        KeyClientAccessUseCase cryptographicUseBoundary =
                new KeyClientAccessUseCase(restartedDisabledCustody);
        disabledUseDenial = assertThrows(KeyNotUsableException.class, () -> {
            cryptographicUseBoundary.authorizeCryptographicUse(generatedKeyToDisable.keyHandle());
            privateKeyProviderInvocationCount++;
        });

        assertEquals(generatedKeyToDisable.keyHandle(), disabledUseDenial.keyHandle());
        assertEquals(KeyLifecycleState.DISABLED, disabledUseDenial.lifecycleState());
        assertEquals(0, privateKeyProviderInvocationCount,
                "lifecycle denial must occur before private-key provider invocation");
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
        Set<KmsKeyUsage> usages = Arrays.stream(request.get("usages").split(","))
                .map(String::trim)
                .map(token -> KmsKeyUsage.findByWireToken(token).orElseThrow())
                .collect(java.util.stream.Collectors.toCollection(LinkedHashSet::new));
        result = useCase.generate(new GenerateKeyCommand(
                caller,
                KmsKeyAlgorithm.findByWireToken(request.get("algorithm")).orElseThrow(),
                usages,
                request.get("label")));
        if (result instanceof GeneratedSecretKey) {
            storedAesKey = custodyDirectory.resolve(result.keyHandle().token() + ".aes256");
            assertTrue(Files.isRegularFile(storedAesKey));
            List<AesIndexFrame> frames = readAesIndexFrames();
            assertEquals(2, frames.size(), "PENDING_AUDIT and ENABLED must each be durable frames");
            pendingAesFrame = frames.get(0);
            enabledAesFrame = frames.get(1);
            aesDurabilityOrder.add("response-released");
            return;
        }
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
        GeneratedAsymmetricKey asymmetric = asymmetric(result);
        PublicKey publicKey = KeyFactory.getInstance("EC")
                .generatePublic(new X509EncodedKeySpec(asymmetric.subjectPublicKeyInfo()));
        assertTrue(publicKey instanceof ECPublicKey);
        assertArrayEquals(publicKey.getEncoded(), asymmetric.subjectPublicKeyInfo());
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
                Arrays.stream(GeneratedAsymmetricKey.class.getRecordComponents())
                        .map(RecordComponent::getName)
                        .toList());
        byte[] storedBytes = Files.readAllBytes(storedPrivateKey);
        assertNotNull(KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(storedBytes)));
        assertFalse(Arrays.equals(storedBytes, asymmetric(result).subjectPublicKeyInfo()));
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

    @Given("caller {string} is authenticated and authorized to generate a key")
    public void authenticatedAndAuthorizedAesCaller(String callerIdentity) {
        caller = callerIdentity;
        assertFalse(callerIdentity.isBlank());
    }

    @And("the new explicit private-and-secret-material acknowledgement is enabled independently of the existing private-key-only acknowledgement")
    public void enablePrivateAndSecretMaterialAcknowledgement() throws IOException {
        privateAndSecretAcknowledgementEnabled = true;
        aesConfiguration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        aesSecureRandom = new RecordingSecureRandom();
        CustodyPublicationDurability publication = new ObservingPublicationDurability(aesDurabilityOrder);
        RecoveryIndexDurability index = new ObservingRecoveryIndexDurability(aesDurabilityOrder);
        PlainFileKeyStoreAdapter custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                aesConfiguration,
                () -> "YWVzLTI1Ni1oYW5kbGUtMDAwMDE",
                publication,
                index,
                aesSecureRandom);
        aesOutbox = new RestrictedLocalKeyAuditOutboxAdapter(
                auditOutboxDirectory,
                new ObservingAuditDurability(aesDurabilityOrder));
        Files.createDirectory(
                aesNonceAuthorityRoot,
                java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                        Set.of(
                                PosixFilePermission.OWNER_READ,
                                PosixFilePermission.OWNER_WRITE,
                                PosixFilePermission.OWNER_EXECUTE)));
        LinuxRenameat2NonceTransitionDurability nativeBoundary =
                new LinuxRenameat2NonceTransitionDurability();
        NonceStorageQualification qualification =
                NonceStorageQualification.fromExternalGovernedAttestation(
                        testOnlyNonceAuthorityAttestation(
                                aesNonceAuthorityRoot, nativeBoundary),
                        nativeBoundary);
        RestrictedLocalNonceAuthorityAdapter testOnlyNonceAuthority =
                new RestrictedLocalNonceAuthorityAdapter(
                        aesNonceAuthorityRoot,
                        new KmsOsAccountIdentity(
                                Files.getOwner(aesNonceAuthorityRoot).getName()),
                        nativeBoundary,
                        qualification,
                        UUID::randomUUID,
                        4096);
        aesDurabilityOrder.clear();
        useCase = new GenerateKeyUseCase(
                custody, aesOutbox, custody, testOnlyNonceAuthority, kmsClock);
    }

    @And("the existing private-key-only acknowledgement alone is insufficient and is not reinterpreted as consent to store raw AES secret material")
    public void privateOnlyAcknowledgementIsInsufficientForAes() throws IOException {
        Path privateOnlyDirectory = custodyDirectory.resolve("private-only-acknowledgement");
        PlainFileKeyStoreConfiguration privateOnly = new PlainFileKeyStoreConfiguration(
                privateOnlyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        PlainFileKeyStoreAdapter adapter = PlainFileKeyStoreAdapter.selected(privateOnly);
        PlaintextCustodyConfigurationFailure refusal = assertThrows(
                PlaintextCustodyConfigurationFailure.class,
                () -> adapter.generateAndStore(new KeyMetadata(
                        KmsKeyAlgorithm.AES_256,
                        Set.of(KmsKeyUsage.ENCRYPT, KmsKeyUsage.DECRYPT),
                        "refused-aes-key",
                        KeyLifecycleState.PENDING_AUDIT,
                        KeyOrigin.GENERATED,
                        EXPECTED_CREATED_AT)));
        assertEquals(
                PlainFileKeyStoreConfiguration.PRIVATE_AND_SECRET_ACKNOWLEDGEMENT_CONFIGURATION_KEY,
                refusal.configurationKey());
        try (var files = Files.list(privateOnlyDirectory)) {
            assertFalse(files.anyMatch(path -> path.getFileName().toString().endsWith(".aes256")));
        }
        oldPrivateOnlyAcknowledgementProvedInsufficient = true;
    }

    @And("that environment makes no encrypted-custody, production-custody, HSM, regulatory, or compliance claim")
    public void noAesProductionOrComplianceClaim() {
        noAesComplianceClaim = true;
        noComplianceClaim = true;
    }

    @Then("exactly {int} generated secret bytes are entrusted to restricted-local custody behind an opaque KeyHandle")
    public void exactGeneratedSecretBytesAreCustodied(int expectedBytes) throws IOException {
        assertTrue(privateAndSecretAcknowledgementEnabled);
        assertTrue(oldPrivateOnlyAcknowledgementProvedInsufficient);
        assertTrue(noAesComplianceClaim);
        assertTrue(result instanceof GeneratedSecretKey);
        assertEquals(expectedBytes, Files.size(storedAesKey));
        assertTrue(result.keyHandle().token().matches("[A-Za-z0-9_-]+"));
        assertEquals(result.keyHandle().token() + ".aes256", storedAesKey.getFileName().toString());
        assertTrue(aesSecureRandom.generatedByteLengths().contains(32),
                "the injected SecureRandom must supply Java AES KeyGenerator entropy");
    }

    @And("one exact generated {int}-byte nonce fixedField and initialNextCounter unsigned {int}-bit value {long} are durably bound to that key's single restricted-local encryption context")
    public void exactNonceContextIsDurablyBound(int fixedFieldLength, int counterBits, long counter) {
        assertEquals(64, counterBits);
        assertEquals(fixedFieldLength, pendingAesFrame.nonceFixedField().length);
        assertEquals(counter, pendingAesFrame.initialNextCounter());
        assertArrayEquals(pendingAesFrame.nonceFixedField(), enabledAesFrame.nonceFixedField());
        assertEquals(counter, enabledAesFrame.initialNextCounter());
        assertTrue(aesSecureRandom.generatedValues().stream()
                .filter(bytes -> bytes.length == fixedFieldLength)
                .anyMatch(bytes -> Arrays.equals(bytes, pendingAesFrame.nonceFixedField())),
                "the persisted fixedField must be the exact value produced by the injected SecureRandom");
    }

    @And("the key and typed recovery-index record are durably committed in state PENDING_AUDIT")
    public void pendingAesCustodyAndIndexAreDurable() {
        assertEquals(KeyLifecycleState.PENDING_AUDIT.wireToken(), pendingAesFrame.state());
        assertEquals("custody-directory-force", aesDurabilityOrder.get(1));
        assertEquals("index-force-1", aesDurabilityOrder.get(2));
    }

    @And("that recovery-index frame uses schemaVersion unsigned {int}-bit value {int} and places recordType unsigned {int}-bit value {int} for LIVE_OR_METADATA and then materialKind immediately after sequence")
    public void schemaAndRecordTypeAreExact(int schemaBits, int schema, int recordBits, int recordType) {
        assertEquals(16, schemaBits);
        assertEquals(8, recordBits);
        assertEquals(schema, pendingAesFrame.schemaVersion());
        assertEquals(recordType, pendingAesFrame.recordType());
        assertEquals(1L, pendingAesFrame.sequence());
        assertArrayEquals(pendingAesFrame.frameChecksum(), sha256(pendingAesFrame.checksummedBytes()));
    }

    @And("materialKind is the exact unsigned-{int}-bit-length-prefixed strict case-sensitive ASCII token {string}")
    public void materialKindIsExact(int lengthBits, String token) {
        assertEquals(32, lengthBits);
        assertEquals(token, pendingAesFrame.materialKind());
        assertArrayEquals(token.getBytes(StandardCharsets.US_ASCII), pendingAesFrame.materialKindBytes());
    }

    @And("the schema-{int} body stores exactly once and in order nonceFixedFieldLength unsigned {int}-bit value {int}, the exact generated {int}-byte fixedField, and initialNextCounter unsigned {int}-bit value {long} in network byte order")
    public void nonceFieldsAreExactAndOrdered(
            int schema,
            int lengthBits,
            int expectedLength,
            int fixedFieldBytes,
            int counterBits,
            long initialCounter) {
        assertEquals(3, schema);
        assertEquals(32, lengthBits);
        assertEquals(64, counterBits);
        assertEquals(expectedLength, pendingAesFrame.nonceFixedField().length);
        assertEquals(fixedFieldBytes, pendingAesFrame.nonceFixedField().length);
        assertEquals(initialCounter, pendingAesFrame.initialNextCounter());
        assertTrue(pendingAesFrame.nonceFieldsAreFinalBodyFields());
    }

    @And("the exact {int}-byte custody object uses the distinct {string} suffix selected solely from validated schema {int} and materialKind RAW_AES_{int}")
    public void aesCustodySuffixIsTyped(int size, String suffix, int schema, int bits) throws IOException {
        assertEquals(32, size);
        assertEquals(3, schema);
        assertEquals(256, bits);
        assertEquals("RAW_AES_256", pendingAesFrame.materialKind());
        assertTrue(storedAesKey.getFileName().toString().endsWith(suffix));
        assertEquals(size, Files.size(storedAesKey));
        assertArrayEquals(pendingAesFrame.materialDigest(), sha256(Files.readAllBytes(storedAesKey)));
        assertEquals("SHA-256", pendingAesFrame.digestTag());
    }

    @And("schema-{int} ASYMMETRIC_PKCS8 remains the other exact materialKind token, uses {string}, and schema versions {int} and {int} remain implicit asymmetric PKCS#{int} without a materialKind field")
    public void ecBehaviorRemainsMandatoryAndLegacy(
            int typedSchema,
            String suffix,
            int schemaOne,
            int schemaTwo,
            int pkcsVersion) throws IOException {
        assertEquals(3, typedSchema);
        assertEquals(1, schemaOne);
        assertEquals(2, schemaTwo);
        assertEquals(8, pkcsVersion);
        Path ecDirectory = custodyDirectory.resolve("ec-regression");
        Path ecAudit = auditOutboxDirectory.resolve("ec-regression");
        PlainFileKeyStoreConfiguration ecConfiguration = new PlainFileKeyStoreConfiguration(
                ecDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        GenerateKeyResult ec = new GenerateKeyUseCase(
                        PlainFileKeyStoreAdapter.selected(ecConfiguration),
                        new RestrictedLocalKeyAuditOutboxAdapter(ecAudit),
                        kmsClock)
                .generate(new GenerateKeyCommand(
                        "ec-regression-caller",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "ec-regression"));
        ecRegressionResult = asymmetric(ec);
        assertTrue(ecRegressionResult.subjectPublicKeyInfo().length > 0);
        assertTrue(Files.isRegularFile(
                ecDirectory.resolve(ecRegressionResult.keyHandle().token() + suffix)));
        byte[] typedIndex = Files.readAllBytes(ecDirectory.resolve(".custody-recovery-index-v1"));
        AesIndexFrame typedAsymmetric = parseAesFrame(firstFrame(typedIndex));
        assertEquals(typedSchema, typedAsymmetric.schemaVersion());
        assertEquals("ASYMMETRIC_PKCS8", typedAsymmetric.materialKind());
        assertEquals(0, typedAsymmetric.nonceFixedField().length);
        assertEquals(0L, typedAsymmetric.initialNextCounter());
        assertTrue(TypedCustodyScenarioDriver.legacySchemasRemainImplicit(
                ecDirectory.resolveSibling(ecDirectory.getFileName() + "-legacy-evidence")));
    }

    @And("a durable KEY_CREATED event identifies that KeyHandle and caller {string}")
    public void durableAesCreatedEvent(String expectedCaller) throws IOException {
        List<CommittedKeyAuditRecord> events = aesOutbox.readCommitted();
        assertEquals(1, events.size());
        CommittedKeyAuditRecord event = events.getFirst();
        assertEquals(KeyAuditEventType.KEY_CREATED, event.type());
        assertEquals(result.keyHandle(), event.keyHandle());
        assertEquals(expectedCaller, event.callerIdentity());
        byte[] secret = Files.readAllBytes(storedAesKey);
        byte[] outbox = Files.readAllBytes(aesOutbox.outboxPath());
        assertFalse(containsSubsequence(outbox, secret), "audit outbox must contain no secret key bytes");
    }

    @And("the transition from PENDING_AUDIT to ENABLED is durably committed after KEY_CREATED")
    public void aesActivationFollowsCreatedEvent() {
        assertEquals(KeyLifecycleState.ENABLED.wireToken(), enabledAesFrame.state());
        assertEquals(List.of(
                        "material-file-force",
                        "custody-directory-force",
                        "index-force-1",
                        "key-created-outbox-force",
                        "index-force-2",
                        "response-released"),
                aesDurabilityOrder);
    }

    @And("only after those outcomes occur in order does the KMS return GeneratedSecretKey containing the opaque KeyHandle and metadata:")
    public void generatedSecretResultHasMetadata(DataTable table) {
        assertTrue(result instanceof GeneratedSecretKey);
        Map<String, String> expected = table.asMap(String.class, String.class);
        assertEquals(KmsKeyAlgorithm.findByWireToken(expected.get("algorithm")).orElseThrow(),
                result.metadata().algorithm());
        assertEquals(Set.of(KmsKeyUsage.ENCRYPT, KmsKeyUsage.DECRYPT), result.metadata().usages());
        assertEquals(expected.get("label"), result.metadata().label());
        assertEquals(KeyLifecycleState.findByWireToken(expected.get("state")).orElseThrow(),
                result.metadata().state());
        assertEquals(KeyOrigin.findByWireToken(expected.get("origin")).orElseThrow(),
                result.metadata().origin());
        assertEquals(result.metadata(), PlainFileKeyStoreAdapter.selected(aesConfiguration)
                .recoverCommitted(result.keyHandle()).metadata());
    }

    @And("the metadata includes the original createdAt timestamp")
    public void aesMetadataKeepsOriginalCreatedAt() {
        assertEquals(EXPECTED_CREATED_AT, result.metadata().createdAt());
        assertEquals(EXPECTED_CREATED_AT, aesOutbox.readCommitted().getFirst().occurredAt());
    }

    @And("the result contains no secret bytes, public-key bytes, or SubjectPublicKeyInfo")
    public void secretResultContainsNoMaterial() {
        assertEquals(List.of("keyHandle", "metadata"),
                Arrays.stream(GeneratedSecretKey.class.getRecordComponents())
                        .map(RecordComponent::getName)
                        .toList());
        assertFalse(Arrays.stream(GeneratedSecretKey.class.getMethods())
                .anyMatch(method -> method.getName().equals("subjectPublicKeyInfo")));
        assertFalse(Arrays.stream(GeneratedSecretKey.class.getRecordComponents())
                .anyMatch(component -> component.getType() == byte[].class));
        assertEquals(0, pendingAesFrame.subjectPublicKeyInfo().length);
        assertEquals(0, enabledAesFrame.subjectPublicKeyInfo().length);
        PlainFileKeyStoreConfiguration oldPrivateOnly = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        PlaintextCustodyConfigurationFailure recoveryRefusal = assertThrows(
                PlaintextCustodyConfigurationFailure.class,
                () -> PlainFileKeyStoreAdapter.selected(oldPrivateOnly));
        assertEquals(
                PlainFileKeyStoreConfiguration.PRIVATE_AND_SECRET_ACKNOWLEDGEMENT_CONFIGURATION_KEY,
                recoveryRefusal.configurationKey());
    }

    @And("the asymmetric result variant still requires SubjectPublicKeyInfo rather than using a null or empty value")
    public void asymmetricResultStillRequiresSpki() {
        assertNotNull(ecRegressionResult);
        assertTrue(ecRegressionResult.subjectPublicKeyInfo().length > 0);
        assertThrows(NullPointerException.class, () -> new GeneratedAsymmetricKey(
                ecRegressionResult.keyHandle(), null, ecRegressionResult.metadata()));
        assertThrows(IllegalArgumentException.class, () -> new GeneratedAsymmetricKey(
                ecRegressionResult.keyHandle(), new byte[0], ecRegressionResult.metadata()));
    }

    @After
    public void removeRestrictedPlaintextCustodyFixture() throws IOException {
        removeFixture(custodyDirectory);
        removeFixture(auditOutboxDirectory);
        removeFixture(aesNonceAuthorityRoot);
    }

    private static GeneratedAsymmetricKey asymmetric(GenerateKeyResult generated) {
        assertTrue(generated instanceof GeneratedAsymmetricKey);
        return (GeneratedAsymmetricKey) generated;
    }

    private List<AesIndexFrame> readAesIndexFrames() throws IOException {
        byte[] journal = Files.readAllBytes(custodyDirectory.resolve(".custody-recovery-index-v1"));
        List<AesIndexFrame> frames = new ArrayList<>();
        ByteBuffer cursor = ByteBuffer.wrap(journal);
        while (cursor.hasRemaining()) {
            int frameLength = cursor.getInt();
            byte[] frame = new byte[Integer.BYTES + frameLength];
            ByteBuffer.wrap(frame).putInt(frameLength);
            cursor.get(frame, Integer.BYTES, frameLength);
            frames.add(parseAesFrame(frame));
        }
        return List.copyOf(frames);
    }

    private static AesIndexFrame parseAesFrame(byte[] frame) throws IOException {
        int checksumOffset = frame.length - 32;
        byte[] checksummed = Arrays.copyOf(frame, checksumOffset);
        byte[] checksum = Arrays.copyOfRange(frame, checksumOffset, frame.length);
        try (DataInputStream input = new DataInputStream(new ByteArrayInputStream(
                frame, Integer.BYTES, checksumOffset - Integer.BYTES))) {
            assertEquals(0x4d4b5249, input.readInt());
            int schema = input.readUnsignedShort();
            long sequence = input.readLong();
            int recordType = input.readUnsignedByte();
            byte[] materialKind = input.readNBytes(input.readInt());
            skipLengthPrefixed(input); // handle
            skipLengthPrefixed(input); // algorithm
            int usageCount = input.readInt();
            for (int index = 0; index < usageCount; index++) {
                skipLengthPrefixed(input);
            }
            skipLengthPrefixed(input); // label
            String state = readLengthPrefixed(input);
            skipLengthPrefixed(input); // origin
            input.readLong();
            input.readInt();
            byte[] spki = readBytes(input);
            String digestTag = readLengthPrefixed(input);
            byte[] digest = readBytes(input);
            int nonceStart = checksumOffset - Integer.BYTES - input.available();
            int nonceLength = input.readInt();
            byte[] nonce = input.readNBytes(nonceLength);
            long initialCounter = input.readLong();
            int nonceEnd = checksumOffset - Integer.BYTES - input.available();
            return new AesIndexFrame(
                    schema,
                    sequence,
                    recordType,
                    materialKind,
                    state,
                    spki,
                    digestTag,
                    digest,
                    nonce,
                    initialCounter,
                    nonceStart,
                    nonceEnd,
                    checksumOffset - Integer.BYTES,
                    checksummed,
                    checksum);
        }
    }

    private static byte[] firstFrame(byte[] journal) {
        int frameLength = ByteBuffer.wrap(journal).getInt();
        return Arrays.copyOf(journal, Integer.BYTES + frameLength);
    }

    private static void skipLengthPrefixed(DataInputStream input) throws IOException {
        readBytes(input);
    }

    private static String readLengthPrefixed(DataInputStream input) throws IOException {
        return new String(readBytes(input), StandardCharsets.UTF_8);
    }

    private static byte[] readBytes(DataInputStream input) throws IOException {
        int length = input.readInt();
        assertTrue(length >= 0);
        byte[] value = input.readNBytes(length);
        assertEquals(length, value.length);
        return value;
    }

    private static byte[] sha256(byte[] value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value);
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static boolean containsSubsequence(byte[] value, byte[] subsequence) {
        outer:
        for (int offset = 0; offset <= value.length - subsequence.length; offset++) {
            for (int index = 0; index < subsequence.length; index++) {
                if (value[offset + index] != subsequence[index]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    private record AesIndexFrame(
            int schemaVersion,
            long sequence,
            int recordType,
            byte[] materialKindBytes,
            String state,
            byte[] subjectPublicKeyInfo,
            String digestTag,
            byte[] materialDigest,
            byte[] nonceFixedField,
            long initialNextCounter,
            int nonceFieldsStart,
            int nonceFieldsEnd,
            int bodyEnd,
            byte[] checksummedBytes,
            byte[] frameChecksum) {
        private AesIndexFrame {
            materialKindBytes = materialKindBytes.clone();
            subjectPublicKeyInfo = subjectPublicKeyInfo.clone();
            materialDigest = materialDigest.clone();
            nonceFixedField = nonceFixedField.clone();
            checksummedBytes = checksummedBytes.clone();
            frameChecksum = frameChecksum.clone();
        }

        String materialKind() {
            return new String(materialKindBytes, StandardCharsets.US_ASCII);
        }

        boolean nonceFieldsAreFinalBodyFields() {
            return nonceFieldsEnd == bodyEnd;
        }
    }

    private static final class RecordingSecureRandom extends SecureRandom {
        private final SecureRandom delegate = new SecureRandom();
        private final List<byte[]> generatedValues = new ArrayList<>();

        @Override
        public void nextBytes(byte[] bytes) {
            delegate.nextBytes(bytes);
            generatedValues.add(bytes.clone());
        }

        List<Integer> generatedByteLengths() {
            return generatedValues.stream().map(bytes -> bytes.length).toList();
        }

        List<byte[]> generatedValues() {
            return generatedValues.stream().map(byte[]::clone).toList();
        }
    }

    private static final class ObservingPublicationDurability implements CustodyPublicationDurability {
        private final CustodyPublicationDurability delegate = new FileChannelCustodyPublicationDurability();
        private final List<String> order;

        private ObservingPublicationDurability(List<String> order) {
            this.order = order;
        }

        @Override
        public void writeAndForce(Path pending, byte[] completeContent) throws IOException {
            delegate.writeAndForce(pending, completeContent);
            order.add("material-file-force");
        }

        @Override
        public void publishAtomicallyWithoutReplacement(Path pending, Path destination) throws IOException {
            delegate.publishAtomicallyWithoutReplacement(pending, destination);
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
            order.add("custody-directory-force");
        }
    }

    private static final class ObservingRecoveryIndexDurability implements RecoveryIndexDurability {
        private final RecoveryIndexDurability delegate = new FileChannelRecoveryIndexDurability();
        private final List<String> order;
        private int commits;

        private ObservingRecoveryIndexDurability(List<String> order) {
            this.order = order;
        }

        @Override
        public void appendAndForce(FileChannel channel, byte[] completeFrame) throws IOException {
            delegate.appendAndForce(channel, completeFrame);
            order.add("index-force-" + (++commits));
        }
    }

    private static final class ObservingAuditDurability implements AuditOutboxDurability {
        private final AuditOutboxDurability delegate = new FileChannelAuditOutboxDurability();
        private final List<String> order;

        private ObservingAuditDurability(List<String> order) {
            this.order = order;
        }

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
            if (channel.size() > 8L) {
                order.add("key-created-outbox-force");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }

    private static ExternallyGovernedNonceDeploymentAttestation
            testOnlyNonceAuthorityAttestation(
                    Path exactRoot,
                    LinuxRenameat2NonceTransitionDurability boundary)
                    throws IOException {
        BasicFileAttributes attributes = Files.readAttributes(
                exactRoot, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        long device = ((Number) Files.getAttribute(
                exactRoot, "unix:dev", LinkOption.NOFOLLOW_LINKS)).longValue();
        Instant now = Instant.now();
        return new ExternallyGovernedNonceDeploymentAttestation(
                "TEST-ONLY externally governed Nonce Authority v1 fixture; not deployment assurance",
                exactRoot,
                device,
                attributes.fileKey().toString(),
                new OperatingSystemIdentity(
                        System.getProperty("os.name"),
                        System.getProperty("os.version"),
                        System.getProperty("os.arch")),
                boundary.boundaryIdentity(),
                NonceStorageQualification.currentMountIdentity(exactRoot),
                NonceStorageQualification.currentStorageStackIdentity(exactRoot),
                DeploymentScope.HOST_LOCAL_ONE_PROCESS,
                true,
                true,
                now.minusSeconds(1),
                now.plusSeconds(3600));
    }

    private static String withoutDisplayQuotes(String value) {
        if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
            return value.substring(1, value.length() - 1);
        }
        return value;
    }

    private static void removeFixture(Path directory) throws IOException {
        if (Files.exists(directory)) {
            try (var files = Files.walk(directory)) {
                for (Path path : files.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }
}
