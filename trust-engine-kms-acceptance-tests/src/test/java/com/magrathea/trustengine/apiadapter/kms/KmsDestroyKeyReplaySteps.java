package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.destruction.DestructionCallerBindingConflictException;
import com.magrathea.trustengine.application.kms.destruction.DestructionOperationBindingConflictException;
import com.magrathea.trustengine.application.kms.destruction.DestructionReplayUnavailableException;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyCommand;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyResult;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyResult;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.audit.InProcessKeyUseAdmissionCoordinator;
import com.magrathea.trustengine.application.kms.lifecycle.KeyAlreadyDestroyedException;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyDestructionAuditPort;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionTombstone;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.infrastructure.kms.audit.events.CommittedKeyAuditRecord;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.KeyCustodyFailure;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import io.cucumber.datatable.DataTable;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

public class KmsDestroyKeyReplaySteps {
    private static final String ORIGINAL_CALLER = "kms-operator";
    private static final String HANDLE = "KH-001";
    private static final String OPERATION = "destroy-001";
    private static final String PROVIDER = "PlainFileKeyStoreAdapter";
    private static final String ASSURANCE =
            "logical KMS destruction and provider-scoped namespace removal";
    private static final Instant REQUESTED_AT = Instant.parse("2026-02-03T04:05:05Z");
    private static final Instant COMPLETED_AT = Instant.parse("2026-02-03T04:05:06Z");
    private static final int RECOVERY_MAGIC = 0x4d4b5249;

    private final Path custodyDirectory = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-destruction-replay-" + UUID.randomUUID());
    private final Path outboxDirectory = custodyDirectory.resolveSibling(
            custodyDirectory.getFileName() + "-outbox");
    private final Path legacyCustodyDirectory = custodyDirectory.resolveSibling(
            custodyDirectory.getFileName() + "-legacy");
    private final Queue<String> generatedHandles = new ArrayDeque<>(List.of(HANDLE, HANDLE, "KH-002"));
    private final AtomicInteger authorizationInvocations = new AtomicInteger();
    private final AtomicInteger providerInvocations = new AtomicInteger();
    private final AtomicInteger recoveryIndexForces = new AtomicInteger();

    private PlainFileKeyStoreConfiguration configuration;
    private PlainFileKeyStoreAdapter custody;
    private PlainFileKeyStoreAdapter restartedCustody;
    private RestrictedLocalKeyAuditOutboxAdapter outbox;
    private RestrictedLocalKeyAuditOutboxAdapter restartedOutbox;
    private DestroyKeyUseCase retryUseCase;
    private GenerateKeyResult generated;
    private DestroyKeyResult originalResult;
    private List<DestroyKeyResult> replayResults;
    private DestructionOperationId operationId;
    private byte[] originalPrivateKey;
    private int recoveryForcesAfterCompletion;
    private int authorizationBeforeFreshOperation;
    private RuntimeException callerConflict;
    private RuntimeException handleConflict;
    private RuntimeException freshOperationRejection;

    @Given("caller {string} destroyed KeyHandle {string} with DestructionOperationId {string}")
    public void completedDestructionExists(String caller, String handle, String operation) throws IOException {
        assertEquals(ORIGINAL_CALLER, caller);
        assertEquals(HANDLE, handle);
        assertEquals(OPERATION, operation);
        configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        FileChannelRecoveryIndexDurability recoveryDurability =
                new FileChannelRecoveryIndexDurability();
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration,
                generatedHandles::remove,
                new com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability(),
                (channel, completeFrame) -> {
                    recoveryDurability.appendAndForce(channel, completeFrame);
                    recoveryIndexForces.incrementAndGet();
                });
        outbox = new RestrictedLocalKeyAuditOutboxAdapter(outboxDirectory);
        generated = new GenerateKeyUseCase(
                custody,
                outbox,
                Clock.fixed(REQUESTED_AT.minusSeconds(30), ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        "replay-fixture",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "completed-destruction-replay"));
        assertEquals(new KeyHandle(HANDLE), generated.keyHandle());
        Path privateKeyPath = custodyDirectory.resolve(HANDLE + ".pk8");
        originalPrivateKey = Files.readAllBytes(privateKeyPath);
        operationId = new DestructionOperationId(OPERATION);
        int recoveryForcesBeforeDestruction = recoveryIndexForces.get();

        DestroyKeyUseCase initialUseCase = destructionUseCase(
                custody,
                outbox,
                new SequenceClock(REQUESTED_AT, COMPLETED_AT));
        originalResult = initialUseCase.destroy(new DestroyKeyCommand(
                caller,
                generated.keyHandle(),
                operationId,
                "request-001"));
        recoveryForcesAfterCompletion = recoveryIndexForces.get();
        assertEquals(2, recoveryForcesAfterCompletion - recoveryForcesBeforeDestruction,
                "one DESTROYING intent and one DESTROYED tombstone must be forced");
        assertEquals(1, providerInvocations.get());
        assertEquals(1, authorizationInvocations.get());

        restartedCustody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration, generatedHandles::remove);
        restartedOutbox = new RestrictedLocalKeyAuditOutboxAdapter(outboxDirectory);
        retryUseCase = destructionUseCase(
                restartedCustody,
                restartedOutbox,
                Clock.fixed(COMPLETED_AT.plusSeconds(30), ZoneOffset.UTC));
    }

    @Given("its durable terminal tombstone records:")
    public void durableTombstoneRecordsRequiredBinding(DataTable table) {
        Map<String, String> expected = table.asMap(String.class, String.class);
        KeyDestructionTombstone tombstone = restartedCustody
                .findTombstone(generated.keyHandle())
                .orElseThrow();
        assertEquals(expected.get("KeyHandle"), tombstone.keyHandle().token());
        assertEquals(expected.get("DestructionOperationId"), tombstone.operationId().token());
        assertEquals(expected.get("caller identity"), tombstone.callerIdentity());
        assertNotNull(expected.get("completion timestamp"));
        assertEquals(COMPLETED_AT, tombstone.completedAt());
        assertEquals("SUCCESS", expected.get("terminal outcome"));
        assertEquals(KeyLifecycleState.ENABLED, tombstone.priorState());
        assertEquals(KeyLifecycleState.DESTROYED, tombstone.terminalState());
        assertEquals(PROVIDER, tombstone.providerIdentity());
        assertEquals(expected.get("assurance scope"), tombstone.assuranceScope());
        assertEquals(REQUESTED_AT, tombstone.requestedAt());
    }

    @When("the same caller retries that KeyHandle and DestructionOperationId under distinct network request IDs {string} and {string}")
    public void retryUnderDistinctNetworkRequestIds(String firstRequestId, String secondRequestId) {
        assertNotEquals(firstRequestId, secondRequestId);
        replayResults = List.of(
                retryUseCase.destroy(new DestroyKeyCommand(
                        ORIGINAL_CALLER, generated.keyHandle(), operationId, firstRequestId)),
                retryUseCase.destroy(new DestroyKeyCommand(
                        ORIGINAL_CALLER, generated.keyHandle(), operationId, secondRequestId)));
    }

    @Then("each retry receives the exact original completed destruction result reconstructed from the tombstone")
    public void exactOriginalResultIsReconstructed() {
        assertEquals(List.of(originalResult, originalResult), replayResults);
        KeyDestructionTombstone tombstone = restartedCustody
                .findTombstoneByOperationId(operationId)
                .orElseThrow();
        assertEquals(originalResult, DestroyKeyResult.fromTombstone(tombstone));
        assertEquals(ORIGINAL_CALLER, originalResult.originalAuthorizedCallerIdentity());
        assertEquals(REQUESTED_AT, originalResult.requestedAt());
        assertEquals(COMPLETED_AT, originalResult.completedAt());
        assertEquals(KeyLifecycleState.ENABLED, originalResult.priorState());
        assertEquals(KeyLifecycleState.DESTROYED, originalResult.terminalState());
        assertEquals(PROVIDER, originalResult.providerIdentity());
        assertEquals(ASSURANCE, originalResult.assuranceScope());
        assertReplayFailsClosedWithoutMatchingEvent();
    }

    @Then("replay is bound to the exact caller, KeyHandle, and DestructionOperationId rather than either network request ID")
    public void replayBindingExcludesNetworkRequestIdentity() throws Exception {
        assertTrue(Arrays.stream(DestroyKeyResult.class.getRecordComponents())
                .noneMatch(component -> component.getName().equals("networkRequestId")));
        assertEquals(1, authorizationInvocations.get(),
                "completed exact-match replay must bypass fresh authorization");
        assertEquals(recoveryForcesAfterCompletion, recoveryIndexForces.get(),
                "network request identities must not cause lifecycle writes");
        assertLegacyTerminalRecordWithoutReplayBindingFailsClosed();
    }

    @When("either the caller or KeyHandle differs while DestructionOperationId remains {string}")
    public void conflictingCallerOrHandle(String operation) {
        DestructionOperationId requestedOperation = new DestructionOperationId(operation);
        callerConflict = assertThrows(DestructionCallerBindingConflictException.class, () ->
                retryUseCase.destroy(new DestroyKeyCommand(
                        "another-operator",
                        generated.keyHandle(),
                        requestedOperation,
                        "request-caller-conflict")));
        handleConflict = assertThrows(DestructionOperationBindingConflictException.class, () ->
                retryUseCase.destroy(new DestroyKeyCommand(
                        ORIGINAL_CALLER,
                        new KeyHandle("KH-other"),
                        requestedOperation,
                        "request-handle-conflict")));
    }

    @Then("each request is rejected as an operation-binding conflict without replaying the result")
    public void bindingConflictsAreTypedAndDoNotReplay() {
        assertInstanceOf(DestructionCallerBindingConflictException.class, callerConflict);
        assertInstanceOf(DestructionOperationBindingConflictException.class, callerConflict);
        assertInstanceOf(DestructionOperationBindingConflictException.class, handleConflict);
        assertEquals(1, authorizationInvocations.get());
        assertEquals(1, providerInvocations.get());
        assertEquals(recoveryForcesAfterCompletion, recoveryIndexForces.get());
    }

    @When("the same caller submits fresh DestructionOperationId {string} for destroyed KeyHandle {string}")
    public void freshOperationForDestroyedHandle(String freshOperation, String handle) {
        authorizationBeforeFreshOperation = authorizationInvocations.get();
        freshOperationRejection = assertThrows(KeyAlreadyDestroyedException.class, () ->
                retryUseCase.destroy(new DestroyKeyCommand(
                        ORIGINAL_CALLER,
                        new KeyHandle(handle),
                        new DestructionOperationId(freshOperation),
                        "request-new-operation")));
    }

    @Then("fresh destruction authorization is required before the new operation is rejected because the KeyHandle is already destroyed")
    public void freshOperationAuthorizesThenRejectsDestroyedHandle() {
        assertInstanceOf(KeyAlreadyDestroyedException.class, freshOperationRejection);
        assertEquals(authorizationBeforeFreshOperation + 1, authorizationInvocations.get());
        assertEquals(generated.keyHandle(),
                ((KeyAlreadyDestroyedException) freshOperationRejection).keyHandle());
    }

    @Then("across all requests provider destruction is performed exactly once and the durable terminal tombstone and durable KEY_DESTROYED event are each committed exactly once")
    public void exactlyOneProviderTombstoneAndEventEffect() {
        assertEquals(1, providerInvocations.get());
        assertEquals(recoveryForcesAfterCompletion, recoveryIndexForces.get());
        assertEquals(1, restartedOutbox.readCommitted().stream()
                .filter(record -> record.type().name().equals("KEY_DESTROYED"))
                .count());
        List<CommittedKeyAuditRecord> matchingEvents = restartedOutbox.readCommitted().stream()
                .filter(record -> operationId.equals(record.destructionOperationId()))
                .toList();
        assertEquals(1, matchingEvents.size());
        assertEquals(originalResult.keyHandle(), matchingEvents.getFirst().keyHandle());
        assertEquals(originalResult.originalAuthorizedCallerIdentity(),
                matchingEvents.getFirst().callerIdentity());
        assertEquals(originalResult.completedAt(), matchingEvents.getFirst().occurredAt());
        assertEquals(originalResult.assuranceScope(), matchingEvents.getFirst().assuranceScope());
    }

    @Then("neither the tombstone nor any response contains private or secret key material")
    public void noSecretMaterialInTombstoneOrResponses() throws IOException {
        KeyDestructionTombstone tombstone = restartedCustody
                .findTombstone(generated.keyHandle())
                .orElseThrow();
        assertTrue(Arrays.stream(KeyDestructionTombstone.class.getRecordComponents())
                .noneMatch(component -> component.getType() == byte[].class));
        assertTrue(Arrays.stream(DestroyKeyResult.class.getRecordComponents())
                .noneMatch(component -> component.getType() == byte[].class));
        assertFalse(tombstone.toString().contains("PRIVATE KEY"));
        assertFalse(originalResult.toString().contains("PRIVATE KEY"));
        assertFalse(contains(Files.readAllBytes(
                custodyDirectory.resolve(".custody-recovery-index-v1")), originalPrivateKey));
        assertFalse(contains(Files.readAllBytes(restartedOutbox.outboxPath()), originalPrivateKey));
    }

    @Then("destroyed KeyHandle {string} is never allocated to another key or recovered as live")
    public void destroyedHandleIsPermanent(String destroyedHandle) {
        assertEquals(KeyLifecycleState.DESTROYED,
                restartedCustody.recoverCommitted(new KeyHandle(destroyedHandle)).metadata().state());
        assertEquals(0, restartedCustody
                .recoverCommitted(new KeyHandle(destroyedHandle))
                .subjectPublicKeyInfo()
                .length);
        GenerateKeyResult next = new GenerateKeyUseCase(
                restartedCustody,
                restartedOutbox,
                Clock.fixed(COMPLETED_AT.plusSeconds(60), ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        "post-destruction-generator",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "non-reused-handle"));
        assertNotEquals(new KeyHandle(destroyedHandle), next.keyHandle());
        assertEquals(new KeyHandle("KH-002"), next.keyHandle());
    }

    private DestroyKeyUseCase destructionUseCase(
            PlainFileKeyStoreAdapter lifecycle,
            RestrictedLocalKeyAuditOutboxAdapter audit,
            Clock clock) {
        return new DestroyKeyUseCase(
                (caller, handle) -> authorizationInvocations.incrementAndGet(),
                lifecycle,
                (handle, stableOperationId) -> {
                    providerInvocations.incrementAndGet();
                    return lifecycle.destroy(handle, stableOperationId);
                },
                audit,
                new InProcessKeyUseAdmissionCoordinator(),
                clock);
    }

    private void assertReplayFailsClosedWithoutMatchingEvent() {
        KeyDestructionAuditPort missingEventAudit = new KeyDestructionAuditPort() {
            @Override
            public void recordDestructionOnce(KeyAuditEvent event) {
                throw new AssertionError("replay must not repair the outbox");
            }

            @Override
            public boolean containsCommittedDestruction(KeyAuditEvent event) {
                return false;
            }
        };
        DestroyKeyUseCase missingEventUseCase = new DestroyKeyUseCase(
                (caller, handle) -> {
                    throw new AssertionError("replay evidence check must bypass authorization");
                },
                restartedCustody,
                (handle, stableOperationId) -> {
                    throw new AssertionError("replay evidence check must bypass provider destruction");
                },
                missingEventAudit,
                new InProcessKeyUseAdmissionCoordinator(),
                Clock.fixed(COMPLETED_AT.plusSeconds(45), ZoneOffset.UTC));
        assertThrows(DestructionReplayUnavailableException.class, () ->
                missingEventUseCase.destroy(new DestroyKeyCommand(
                        ORIGINAL_CALLER,
                        generated.keyHandle(),
                        operationId,
                        "request-missing-event")));
    }

    private void assertLegacyTerminalRecordWithoutReplayBindingFailsClosed() throws Exception {
        Files.createDirectory(
                legacyCustodyDirectory,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        Path legacyJournal = legacyCustodyDirectory.resolve(".custody-recovery-index-v1");
        Files.createFile(
                legacyJournal,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        Files.write(legacyJournal, legacyDestroyedFrameWithoutReplayBinding());
        PlainFileKeyStoreConfiguration legacyConfiguration = new PlainFileKeyStoreConfiguration(
                legacyCustodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        assertThrows(KeyCustodyFailure.class, () -> PlainFileKeyStoreAdapter.selectedForAcceptance(
                legacyConfiguration, () -> "unused-legacy-handle"));
    }

    private static byte[] legacyDestroyedFrameWithoutReplayBinding() throws Exception {
        ByteArrayOutputStream bodyBytes = new ByteArrayOutputStream();
        try (DataOutputStream body = new DataOutputStream(bodyBytes)) {
            body.writeInt(RECOVERY_MAGIC);
            body.writeShort(1);
            body.writeLong(1L);
            writeLegacyString(body, "legacy-destroyed");
            writeLegacyString(body, "EC_P256");
            body.writeInt(1);
            writeLegacyString(body, "SIGN");
            writeLegacyString(body, "legacy terminal record without replay binding");
            writeLegacyString(body, "DESTROYED");
            writeLegacyString(body, "GENERATED");
            body.writeLong(COMPLETED_AT.getEpochSecond());
            body.writeInt(COMPLETED_AT.getNano());
            writeLegacyBytes(body, new byte[0]);
            writeLegacyString(body, "");
            writeLegacyBytes(body, new byte[0]);
        }
        int frameLength = bodyBytes.size() + 32;
        ByteArrayOutputStream checksummed = new ByteArrayOutputStream();
        try (DataOutputStream frame = new DataOutputStream(checksummed)) {
            frame.writeInt(frameLength);
            frame.write(bodyBytes.toByteArray());
        }
        byte[] prefix = checksummed.toByteArray();
        ByteArrayOutputStream complete = new ByteArrayOutputStream();
        complete.write(prefix);
        complete.write(MessageDigest.getInstance("SHA-256").digest(prefix));
        return complete.toByteArray();
    }

    private static void writeLegacyString(DataOutputStream output, String value) throws IOException {
        writeLegacyBytes(output, value.getBytes(StandardCharsets.UTF_8));
    }

    private static void writeLegacyBytes(DataOutputStream output, byte[] value) throws IOException {
        output.writeInt(value.length);
        output.write(value);
    }

    private static boolean contains(byte[] container, byte[] sought) {
        if (sought.length == 0 || sought.length > container.length) {
            return false;
        }
        outer:
        for (int offset = 0; offset <= container.length - sought.length; offset++) {
            for (int index = 0; index < sought.length; index++) {
                if (container[offset + index] != sought[index]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    @After
    public void removeReplayFixtures() throws IOException {
        removeFixture(custodyDirectory);
        removeFixture(outboxDirectory);
        removeFixture(legacyCustodyDirectory);
        if (originalPrivateKey != null) {
            Arrays.fill(originalPrivateKey, (byte) 0);
        }
    }

    private static void removeFixture(Path directory) throws IOException {
        if (Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
            try (var paths = Files.walk(directory)) {
                for (Path path : paths.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private static final class SequenceClock extends Clock {
        private final Queue<Instant> instants;

        private SequenceClock(Instant... instants) {
            this.instants = new ArrayDeque<>(List.of(instants));
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return instants.remove();
        }
    }
}
