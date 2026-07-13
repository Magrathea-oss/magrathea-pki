package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.key.DisableKeyUseCase;
import com.magrathea.trustengine.application.kms.key.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.key.GenerateKeyResult;
import com.magrathea.trustengine.application.kms.key.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.key.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.key.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.key.KeyClientAccessUseCase;
import com.magrathea.trustengine.application.kms.key.KeyListEntry;
import com.magrathea.trustengine.application.kms.key.KeyNotUsableException;
import com.magrathea.trustengine.application.kms.key.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.key.RecoveredCustodiedKey;
import com.magrathea.trustengine.apiadapter.kms.KmsKeyLifecycleCucumberConfiguration.RecordingKeyAuditPort;
import com.magrathea.trustengine.infrastructure.kms.key.CommittedKeyAuditRecord;
import com.magrathea.trustengine.infrastructure.kms.key.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.key.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.key.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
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
    private final Path auditOutboxDirectory = custodyDirectory.resolveSibling(
            custodyDirectory.getFileName() + "-audit-outbox");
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

    public KmsKeyLifecycleSteps(RecordingKeyAuditPort auditPort, Clock kmsClock) {
        this.auditPort = auditPort;
        this.kmsClock = kmsClock;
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
        assertArrayEquals(generatedKeyToDisable.subjectPublicKeyInfo(),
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
        removeFixture(custodyDirectory);
        removeFixture(auditOutboxDirectory);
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
