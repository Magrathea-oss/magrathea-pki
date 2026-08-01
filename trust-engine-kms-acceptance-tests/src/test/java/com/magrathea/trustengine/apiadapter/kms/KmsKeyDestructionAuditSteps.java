package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.custody.CustodiedKey;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyCommand;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyResult;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyResult;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.audit.InProcessKeyUseAdmissionCoordinator;
import com.magrathea.trustengine.application.kms.custody.KeyCustodyPort;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionAuditOutcome;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.apiadapter.kms.KmsKeyLifecycleCucumberConfiguration.TrustedCallerContext;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.CommittedKeyAuditRecord;
import com.magrathea.trustengine.infrastructure.kms.audit.events.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.custody.RecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import io.cucumber.datatable.DataTable;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public class KmsKeyDestructionAuditSteps {
    private static final Instant CREATED_AT = Instant.parse("2026-02-03T04:05:06Z");
    private static final Instant DESTROYED_AT = Instant.parse("2026-02-03T04:05:07Z");
    private static final String CREATION_AUDIT_HANDLE = "YXVkaXQtY3JlYXRpb24tMDE";
    private static final String ASSURANCE_SCOPE =
            "logical KMS destruction and provider-scoped namespace removal";

    private final TrustedCallerContext trustedCallerContext;
    private final Path custodyDirectory = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-key-audit-003-" + UUID.randomUUID());
    private final Path outboxDirectory = custodyDirectory.resolveSibling(
            custodyDirectory.getFileName() + "-outbox");
    private final List<String> generationOrder = new ArrayList<>();
    private final List<String> destructionOrder = new ArrayList<>();

    private PlainFileKeyStoreConfiguration configuration;
    private PlainFileKeyStoreAdapter custody;
    private RestrictedLocalKeyAuditOutboxAdapter outbox;
    private GenerateKeyUseCase generationUseCase;
    private GenerateKeyResult generated;
    private RecoveredCustodiedKey pendingBeforeCreatedEvent;
    private RecoveredCustodiedKey pendingAfterCreatedEvent;
    private RecoveredCustodiedKey enabledAfterCreatedEvent;
    private byte[] generatedPrivateKeyMaterial;
    private DestroyKeyResult destructionResult;
    private CommittedKeyAuditRecord createdEvent;
    private CommittedKeyAuditRecord destroyedEvent;
    private String callerIdentity;
    private KeyHandle expectedHandle;
    private DestructionOperationId operationId;
    private boolean generationInProgress;
    private boolean destructionInProgress;
    private boolean authorizationInvoked;
    private int generationIndexForces;
    private int destructionIndexForces;

    public KmsKeyDestructionAuditSteps(TrustedCallerContext trustedCallerContext) {
        this.trustedCallerContext = trustedCallerContext;
    }

    @Given("caller identity {string} is supplied by the trusted inbound application context")
    public void trustedInboundContextSuppliesCaller(String caller) {
        assertEquals("certificate-service", caller);
        callerIdentity = caller;
        trustedCallerContext.supply(caller);
    }

    @Given("a new restricted plaintext custody store and a new durable local audit outbox")
    public void prepareCreationAuditStores() {
        expectedHandle = new KeyHandle(CREATION_AUDIT_HANDLE);
        configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration,
                expectedHandle::token,
                new FileChannelCustodyPublicationDurability(),
                observingRecoveryIndexDurability());
        outbox = new RestrictedLocalKeyAuditOutboxAdapter(
                outboxDirectory, observingAuditOutboxDurability());

        KeyCustodyPort observedCustody = new KeyCustodyPort() {
            @Override
            public CustodiedKey generateAndStore(KeyMetadata metadata) {
                CustodiedKey custodiedKey = custody.generateAndStore(metadata);
                pendingBeforeCreatedEvent = PlainFileKeyStoreAdapter.selected(configuration)
                        .recoverCommitted(custodiedKey.keyHandle());
                generationOrder.add("pending-audit-reopened-before-key-created");
                return custodiedKey;
            }

            @Override
            public void commitMetadataTransition(KeyHandle keyHandle, KeyMetadata metadata) {
                pendingAfterCreatedEvent = PlainFileKeyStoreAdapter.selected(configuration)
                        .recoverCommitted(keyHandle);
                generationOrder.add("pending-audit-reopened-after-key-created");
                custody.commitMetadataTransition(keyHandle, metadata);
                enabledAfterCreatedEvent = PlainFileKeyStoreAdapter.selected(configuration)
                        .recoverCommitted(keyHandle);
                generationOrder.add("enabled-reopened");
            }
        };
        generationUseCase = new GenerateKeyUseCase(
                observedCustody,
                outbox,
                Clock.fixed(CREATED_AT, ZoneOffset.UTC));
    }

    @When("the caller generates a key with:")
    public void callerGeneratesKey(DataTable requestedKey) throws IOException {
        Map<String, String> values = requestedKey.asMap(String.class, String.class);
        generationInProgress = true;
        generated = generationUseCase.generate(new GenerateKeyCommand(
                callerIdentity,
                KmsKeyAlgorithm.valueOf(values.get("algorithm")),
                Set.of(KmsKeyUsage.valueOf(values.get("usages"))),
                values.get("label")));
        generationInProgress = false;
        generationOrder.add("generation-success");
        generatedPrivateKeyMaterial = Files.readAllBytes(
                custodyDirectory.resolve(generated.keyHandle().token() + ".pk8"));
    }

    @Then("exactly one durable local KEY_CREATED event identifies the returned opaque KeyHandle and caller {string}")
    public void exactlyOneCreationEventIdentifiesResult(String expectedCaller) {
        List<CommittedKeyAuditRecord> committed = durableOutboxRecords();
        List<CommittedKeyAuditRecord> creationEvents = committed.stream()
                .filter(record -> record.type().name().equals("KEY_CREATED"))
                .toList();
        assertEquals(1, committed.size());
        assertEquals(1, creationEvents.size());
        createdEvent = creationEvents.getFirst();
        assertEquals(expectedHandle, generated.keyHandle());
        assertEquals(generated.keyHandle(), createdEvent.keyHandle());
        assertEquals(expectedCaller, createdEvent.callerIdentity());
    }

    @Then("the event timestamp equals the generated key metadata createdAt timestamp")
    public void creationEventTimestampEqualsMetadataCreatedAt() {
        assertNotNull(createdEvent);
        assertEquals(generated.metadata().createdAt(), createdEvent.occurredAt());
        assertEquals(CREATED_AT, createdEvent.occurredAt());
    }

    @Then("the PENDING_AUDIT custody and recovery-index state is durably committed before the KEY_CREATED event")
    public void pendingCustodyPrecedesCreationEvent() {
        assertEquals(expectedHandle, pendingBeforeCreatedEvent.keyHandle());
        assertEquals(KeyLifecycleState.PENDING_AUDIT, pendingBeforeCreatedEvent.metadata().state());
        assertTrue(Files.isRegularFile(custodyDirectory.resolve(expectedHandle.token() + ".pk8")));
        assertTrue(generatedPrivateKeyMaterial.length > 0);
        assertGenerationOrdered(
                "pending-audit-durable",
                "pending-audit-reopened-before-key-created",
                "key-created-durable");
    }

    @Then("the KEY_CREATED event is durably committed before the key state becomes ENABLED")
    public void creationEventPrecedesEnabledState() {
        assertEquals(KeyLifecycleState.PENDING_AUDIT, pendingAfterCreatedEvent.metadata().state());
        assertEquals(KeyLifecycleState.ENABLED, enabledAfterCreatedEvent.metadata().state());
        assertEquals(generated.metadata(), enabledAfterCreatedEvent.metadata());
        assertGenerationOrdered(
                "key-created-durable",
                "pending-audit-reopened-after-key-created",
                "enabled-durable",
                "enabled-reopened");
    }

    @Then("generation success is released only after the ENABLED transition is durably committed")
    public void successFollowsEnabledCommit() {
        assertEquals(KeyLifecycleState.ENABLED, generated.metadata().state());
        assertGenerationOrdered("enabled-durable", "enabled-reopened", "generation-success");
    }

    @Then("reopening the durable local audit outbox yields the same KEY_CREATED event unchanged")
    public void reopenedOutboxYieldsSameCreationEvent() throws IOException {
        List<CommittedKeyAuditRecord> beforeReopen = outbox.readCommitted();
        byte[] rawBeforeReopen = Files.readAllBytes(outbox.outboxPath());
        RestrictedLocalKeyAuditOutboxAdapter reopened =
                new RestrictedLocalKeyAuditOutboxAdapter(outboxDirectory);
        assertEquals(beforeReopen, reopened.readCommitted());
        assertEquals(createdEvent, reopened.readCommitted().getFirst());
        assertArrayEquals(rawBeforeReopen, Files.readAllBytes(reopened.outboxPath()));
    }

    @Given("authenticated caller {string} is authorized to destroy a key with KeyHandle {string}")
    public void authorizedCallerHasDeterministicAcceptanceKey(String caller, String handle) throws IOException {
        assertEquals("kms-operator", caller);
        assertEquals("KH-001", handle);
        callerIdentity = caller;
        expectedHandle = new KeyHandle(handle);
        configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());

        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration,
                expectedHandle::token,
                new FileChannelCustodyPublicationDurability(),
                observingRecoveryIndexDurability());
        outbox = new RestrictedLocalKeyAuditOutboxAdapter(
                outboxDirectory, observingAuditOutboxDurability());

        generationInProgress = true;
        generated = new GenerateKeyUseCase(
                custody,
                outbox,
                Clock.fixed(CREATED_AT, ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        "acceptance-key-generator",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "audit-destruction-key"));
        generationInProgress = false;
        generationOrder.add("generation-success");

        assertEquals(expectedHandle, generated.keyHandle());
        assertEquals(KeyLifecycleState.ENABLED, generated.metadata().state());
        assertEquals(
                List.of(
                        "pending-audit-durable",
                        "key-created-durable",
                        "enabled-durable",
                        "generation-success"),
                generationOrder);
        generatedPrivateKeyMaterial = Files.readAllBytes(
                custodyDirectory.resolve(generated.keyHandle().token() + ".pk8"));
    }

    @Given("the durable audit log contains the KEY_CREATED event for {string}")
    public void durableAuditLogContainsCreatedEvent(String handle) {
        assertEquals(expectedHandle, new KeyHandle(handle));
        PlainFileKeyStoreAdapter restartedCustody = PlainFileKeyStoreAdapter.selected(configuration);
        assertEquals(
                KeyLifecycleState.ENABLED,
                restartedCustody.recoverCommitted(expectedHandle).metadata().state());

        List<CommittedKeyAuditRecord> committed = durableOutboxRecords();
        List<CommittedKeyAuditRecord> creationEvents = committed.stream()
                .filter(record -> record.type().name().equals("KEY_CREATED"))
                .filter(record -> record.keyHandle().equals(expectedHandle))
                .toList();
        assertEquals(1, creationEvents.size());
        createdEvent = creationEvents.getFirst();
        assertEquals(CREATED_AT, createdEvent.occurredAt());
        assertEquals("acceptance-key-generator", createdEvent.callerIdentity());
    }

    @When("the caller destroys the key with destruction operation identity {string}")
    public void callerDestroysWithOperationIdentity(String identity) {
        operationId = new DestructionOperationId(identity);
        destructionInProgress = true;
        DestroyKeyUseCase useCase = new DestroyKeyUseCase(
                (caller, handle) -> {
                    assertEquals(callerIdentity, caller);
                    assertEquals(expectedHandle, handle);
                    authorizationInvoked = true;
                },
                custody,
                (handle, stableOperationId) -> {
                    assertEquals(expectedHandle, handle);
                    assertEquals(operationId, stableOperationId);
                    destructionOrder.add("provider-destruction-started");
                    var receipt = custody.destroy(handle, stableOperationId);
                    destructionOrder.add("provider-destruction-completed");
                    return receipt;
                },
                outbox,
                new InProcessKeyUseAdmissionCoordinator(),
                Clock.fixed(DESTROYED_AT, ZoneOffset.UTC));

        destructionResult = useCase.destroy(new DestroyKeyCommand(
                callerIdentity, expectedHandle, operationId));
        destructionOrder.add("success-released");
        destructionInProgress = false;
        assertTrue(authorizationInvoked);
    }

    @Then("exactly one durable KEY_DESTROYED event identifies KeyHandle {string}")
    public void exactlyOneDurableDestroyedEventIdentifiesHandle(String handle) {
        assertEquals(expectedHandle, new KeyHandle(handle));
        List<CommittedKeyAuditRecord> committed = durableOutboxRecords();
        List<CommittedKeyAuditRecord> destructionEvents = committed.stream()
                .filter(record -> record.type().name().equals("KEY_DESTROYED"))
                .filter(record -> record.keyHandle().equals(expectedHandle))
                .toList();
        assertEquals(2, committed.size(), "only KEY_CREATED and KEY_DESTROYED are durable");
        assertEquals(1, destructionEvents.size());
        destroyedEvent = destructionEvents.getFirst();
        assertEquals(expectedHandle, destroyedEvent.keyHandle());
    }

    @Then("the event identifies caller {string} and destruction operation identity {string}")
    public void eventIdentifiesCallerAndOperation(String caller, String identity) {
        assertNotNull(destroyedEvent);
        assertEquals(caller, destroyedEvent.callerIdentity());
        assertEquals(new DestructionOperationId(identity), destroyedEvent.destructionOperationId());
    }

    @Then("the event records the logical assurance achieved within the custody provider's declared scope")
    public void eventRecordsProviderScopedAssurance() {
        assertEquals(ASSURANCE_SCOPE, destroyedEvent.assuranceScope());
        assertEquals(destructionResult.assuranceScope(), destroyedEvent.assuranceScope());
    }

    @Then("the event records the destruction completion timestamp and successful terminal outcome")
    public void eventRecordsCompletionAndSuccess() {
        assertEquals(DESTROYED_AT, destroyedEvent.occurredAt());
        assertEquals(destructionResult.completedAt(), destroyedEvent.occurredAt());
        assertEquals(KeyDestructionAuditOutcome.SUCCESS, destroyedEvent.terminalOutcome());
        assertEquals(KeyLifecycleState.DESTROYED, destructionResult.terminalState());
    }

    @Then("the event contains no private or secret key material")
    public void eventContainsNoPrivateOrSecretMaterial() throws IOException {
        assertTrue(Arrays.stream(CommittedKeyAuditRecord.class.getRecordComponents())
                .noneMatch(component -> component.getType() == byte[].class));
        assertTrue(Arrays.stream(CommittedKeyAuditRecord.class.getRecordComponents())
                .map(component -> component.getName().toLowerCase(Locale.ROOT))
                .noneMatch(name -> name.contains("private") || name.contains("secret")));
        String durableBytes = new String(
                        Files.readAllBytes(outbox.outboxPath()), StandardCharsets.ISO_8859_1)
                .toUpperCase(Locale.ROOT);
        assertFalse(durableBytes.contains("PRIVATE KEY"));
        assertFalse(durableBytes.contains("SECRET KEY"));
        assertFalse(durableBytes.contains("PKCS#8"));
        assertNotNull(generatedPrivateKeyMaterial);
        assertFalse(
                contains(Files.readAllBytes(outbox.outboxPath()), generatedPrivateKeyMaterial),
                "raw audit outbox must not contain generated PKCS#8 private-key bytes");
    }

    @Then("the event is committed after provider-scoped destruction and the durable terminal tombstone")
    public void eventFollowsProviderDestructionAndTombstone() {
        assertOrdered(
                "provider-destruction-completed",
                "destroyed-tombstone-durable",
                "key-destroyed-durable",
                "success-released");
        assertEquals(2, destructionIndexForces);
        PlainFileKeyStoreAdapter restartedCustody = PlainFileKeyStoreAdapter.selected(configuration);
        assertEquals(operationId, restartedCustody.findTombstone(expectedHandle).orElseThrow().operationId());
    }

    @Then("the event timestamp is after the KEY_CREATED event timestamp")
    public void destroyedTimestampFollowsCreatedTimestamp() {
        assertNotNull(createdEvent);
        assertTrue(destroyedEvent.occurredAt().isAfter(createdEvent.occurredAt()));
    }

    private RecoveryIndexDurability observingRecoveryIndexDurability() {
        FileChannelRecoveryIndexDurability delegate = new FileChannelRecoveryIndexDurability();
        return (channel, completeFrame) -> {
            delegate.appendAndForce(channel, completeFrame);
            if (generationInProgress) {
                generationIndexForces++;
                generationOrder.add(generationIndexForces == 1
                        ? "pending-audit-durable"
                        : "enabled-durable");
            } else if (destructionInProgress) {
                destructionIndexForces++;
                destructionOrder.add(destructionIndexForces == 1
                        ? "destroying-intent-durable"
                        : "destroyed-tombstone-durable");
            }
        };
    }

    private AuditOutboxDurability observingAuditOutboxDurability() {
        FileChannelAuditOutboxDurability delegate = new FileChannelAuditOutboxDurability();
        return new AuditOutboxDurability() {
            @Override
            public void forceFile(FileChannel channel) throws IOException {
                delegate.forceFile(channel);
                if (generationInProgress) {
                    generationOrder.add("key-created-durable");
                } else if (destructionInProgress) {
                    destructionOrder.add("key-destroyed-durable");
                }
            }

            @Override
            public void forceDirectory(Path directory) throws IOException {
                delegate.forceDirectory(directory);
            }
        };
    }

    private List<CommittedKeyAuditRecord> durableOutboxRecords() {
        return new RestrictedLocalKeyAuditOutboxAdapter(outboxDirectory).readCommitted();
    }

    private void assertOrdered(String... events) {
        int previous = -1;
        for (String event : events) {
            int current = destructionOrder.indexOf(event);
            assertTrue(
                    current > previous,
                    "Expected ordered event " + event + " after index " + previous + ": " + destructionOrder);
            previous = current;
        }
    }

    private void assertGenerationOrdered(String... events) {
        int previous = -1;
        for (String event : events) {
            int current = generationOrder.indexOf(event);
            assertTrue(
                    current > previous,
                    "Expected ordered event " + event + " after index " + previous + ": " + generationOrder);
            previous = current;
        }
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        outer:
        for (int offset = 0; offset <= haystack.length - needle.length; offset++) {
            for (int index = 0; index < needle.length; index++) {
                if (haystack[offset + index] != needle[index]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    @After("@REQ-KMS-KEY-AUDIT-001 or @REQ-KMS-KEY-AUDIT-003")
    public void removeFixtures() throws IOException {
        removeFixture(custodyDirectory);
        removeFixture(outboxDirectory);
    }

    private static void removeFixture(Path directory) throws IOException {
        if (Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
            try (var files = Files.walk(directory)) {
                for (Path path : files.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }
}
