package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.key.DestroyKeyCommand;
import com.magrathea.trustengine.application.kms.key.DestroyKeyResult;
import com.magrathea.trustengine.application.kms.key.DestroyKeyUseCase;
import com.magrathea.trustengine.application.kms.key.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.key.GenerateKeyResult;
import com.magrathea.trustengine.application.kms.key.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.key.InProcessKeyUseAdmissionCoordinator;
import com.magrathea.trustengine.application.kms.key.KeyDestructionAuditOutcome;
import com.magrathea.trustengine.application.kms.key.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.infrastructure.kms.key.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.key.CommittedKeyAuditRecord;
import com.magrathea.trustengine.infrastructure.kms.key.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.key.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.key.FileChannelRecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.key.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.key.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.key.RecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.key.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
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
import java.util.Set;
import java.util.UUID;

public class KmsKeyDestructionAuditSteps {
    private static final Instant CREATED_AT = Instant.parse("2026-02-03T04:05:06Z");
    private static final Instant DESTROYED_AT = Instant.parse("2026-02-03T04:05:07Z");
    private static final String ASSURANCE_SCOPE =
            "logical KMS destruction and provider-scoped namespace removal";

    private final Path custodyDirectory = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-key-audit-003-" + UUID.randomUUID());
    private final Path outboxDirectory = custodyDirectory.resolveSibling(
            custodyDirectory.getFileName() + "-outbox");
    private final List<String> generationOrder = new ArrayList<>();
    private final List<String> destructionOrder = new ArrayList<>();

    private PlainFileKeyStoreConfiguration configuration;
    private PlainFileKeyStoreAdapter custody;
    private RestrictedLocalKeyAuditOutboxAdapter outbox;
    private GenerateKeyResult generated;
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

    @Given("authenticated caller {string} is authorized to destroy a key with KeyHandle {string}")
    public void authorizedCallerHasDeterministicAcceptanceKey(String caller, String handle) {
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

    @After("@REQ-KMS-KEY-AUDIT-003")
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
