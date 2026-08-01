package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.destruction.DestroyKeyCommand;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyResult;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyResult;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.audit.InProcessKeyUseAdmissionCoordinator;
import com.magrathea.trustengine.application.kms.lifecycle.KeyClientAccessUseCase;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionTombstone;
import com.magrathea.trustengine.application.kms.lifecycle.KeyNotUsableException;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.destruction.RecoverKeyDestructionCommand;
import com.magrathea.trustengine.application.kms.destruction.RecoverKeyDestructionUseCase;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.CommittedKeyAuditRecord;
import com.magrathea.trustengine.infrastructure.kms.custody.CustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.custody.RecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;

public class KmsDestroyKeyRecoverySteps {
    private static final Instant RECOVERY_TIME = Instant.parse("2026-02-03T04:05:06Z");
    private static final String ORIGINAL_CALLER = "kms-operator";
    private static final String RECOVERY_CALLER = "kms-recovery-operator";
    private static final String HANDLE = "destruction-recovery-handle";
    private static final String OPERATION = "destruction-recovery-operation-014";
    private static final String DESTROYED_SCOPE =
            "logical KMS destruction and provider-scoped namespace removal";

    private final Path custodyDirectory = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-destruction-recovery-" + UUID.randomUUID());
    private final Path outboxDirectory = custodyDirectory.resolveSibling(
            custodyDirectory.getFileName() + "-outbox");
    private final Clock clock = Clock.fixed(RECOVERY_TIME, ZoneOffset.UTC);
    private final List<String> durableOrder = new ArrayList<>();
    private final List<DestructionOperationId> providerOperationIds = new ArrayList<>();
    private final List<KeyLifecycleState> recoveredStates = new ArrayList<>();
    private final CrashFilesystemDurability crashFilesystem = new CrashFilesystemDurability();
    private final CrashRecoveryIndexDurability crashRecoveryIndex = new CrashRecoveryIndexDurability();
    private final CrashAuditDurability crashAudit = new CrashAuditDurability();

    private PlainFileKeyStoreConfiguration configuration;
    private PlainFileKeyStoreAdapter custody;
    private RestrictedLocalKeyAuditOutboxAdapter outbox;
    private GenerateKeyResult generated;
    private DestructionOperationId operationId;
    private Path privateKeyPath;
    private String crashWindow;
    private RuntimeException simulatedCrash;
    private KeyLifecycleState restartRecoveredState;
    private PlainFileKeyStoreAdapter restartedCustody;
    private RestrictedLocalKeyAuditOutboxAdapter restartedOutbox;
    private InProcessKeyUseAdmissionCoordinator restartedAdmission;
    private DestroyKeyResult resultBeforeRestart;
    private DestroyKeyResult recoveryResult;
    private boolean recoveryAuthorized;

    @Given("restricted plaintext custody has durably committed DESTROYING for a KeyHandle and stable destruction operation identity")
    public void durableDestroyingIntentExists() throws Exception {
        configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration, () -> HANDLE, crashFilesystem, crashRecoveryIndex);
        outbox = new RestrictedLocalKeyAuditOutboxAdapter(outboxDirectory, crashAudit);
        generated = new GenerateKeyUseCase(custody, outbox, clock).generate(new GenerateKeyCommand(
                ORIGINAL_CALLER,
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "destruction-crash-recovery-key"));
        operationId = new DestructionOperationId(OPERATION);
        privateKeyPath = custodyDirectory.resolve(HANDLE + ".pk8");
        assertNotNull(KeyFactory.getInstance("EC").generatePrivate(
                new PKCS8EncodedKeySpec(Files.readAllBytes(privateKeyPath))));

        InProcessKeyUseAdmissionCoordinator initialAdmission = new InProcessKeyUseAdmissionCoordinator();
        DestroyKeyUseCase establishIntent = new DestroyKeyUseCase(
                (caller, handle) -> {
                    assertEquals(ORIGINAL_CALLER, caller);
                    assertEquals(generated.keyHandle(), handle);
                },
                custody,
                (handle, stableOperationId) -> {
                    throw new SimulatedProcessCrash("fixture stops after durable DESTROYING intent");
                },
                outbox,
                initialAdmission,
                clock);
        assertThrows(SimulatedProcessCrash.class, () -> establishIntent.destroy(
                new DestroyKeyCommand(ORIGINAL_CALLER, generated.keyHandle(), operationId)));

        assertEquals(KeyLifecycleState.DESTROYING,
                custody.recoverCommitted(generated.keyHandle()).metadata().state());
        assertEquals(operationId,
                custody.findDestructionRecovery(generated.keyHandle()).orElseThrow().operationId());
        assertTrue(custody.findTombstone(generated.keyHandle()).isEmpty());
        assertTrue(Files.isRegularFile(privateKeyPath, LinkOption.NOFOLLOW_LINKS));
        durableOrder.clear();
        recoveredStates.add(KeyLifecycleState.DESTROYING);
    }

    @When("^the KMS crashes \"(before private-key unlink|after unlink but before custody-directory fsync|after directory fsync but before tombstone fsync|after tombstone fsync but before audit fsync|after audit fsync but before response delivery)\"$")
    public void crashDuringEstablishedDestruction(String crashWindow) {
        this.crashWindow = crashWindow;
        crashFilesystem.arm(crashWindow);
        crashRecoveryIndex.arm(crashWindow);
        crashAudit.arm(crashWindow);
        RecoverKeyDestructionUseCase interruptedCompletion = recoveryUseCase(
                custody,
                outbox,
                new InProcessKeyUseAdmissionCoordinator(),
                false);

        simulatedCrash = assertThrows(RuntimeException.class, () -> resultBeforeRestart =
                interruptedCompletion.recover(new RecoverKeyDestructionCommand(
                        RECOVERY_CALLER, generated.keyHandle(), operationId)));
        assertNotNull(simulatedCrash);
        assertNull(resultBeforeRestart);
    }

    @When("the KMS restarts with the same custody, lifecycle, and audit stores")
    public void restartWithSameDurableStores() {
        RecordingFilesystemDurability restartedFilesystem =
                new RecordingFilesystemDurability("restart");
        restartedCustody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration,
                () -> "unused-recovery-handle",
                restartedFilesystem,
                new RecordingRecoveryIndexDurability());
        restartedOutbox = new RestrictedLocalKeyAuditOutboxAdapter(
                outboxDirectory, new RecordingAuditDurability());
        restartedAdmission = new InProcessKeyUseAdmissionCoordinator();

        assertNotSame(custody, restartedCustody);
        assertNotSame(outbox, restartedOutbox);
        restartRecoveredState = restartedCustody
                .recoverCommitted(generated.keyHandle())
                .metadata()
                .state();
        recoveredStates.add(restartRecoveredState);
        KeyLifecycleState expectedRestartState = switch (crashWindow) {
            case "after tombstone fsync but before audit fsync",
                    "after audit fsync but before response delivery" -> KeyLifecycleState.DESTROYED;
            default -> KeyLifecycleState.DESTROYING;
        };
        assertEquals(expectedRestartState, restartRecoveredState);
        assertThrows(KeyNotUsableException.class, () -> new KeyClientAccessUseCase(
                restartedCustody, restartedAdmission).authorizeCryptographicUse(generated.keyHandle()));
    }

    @When("authorized recovery completes the established destruction operation")
    public void authorizedRecoveryCompletesOperation() {
        RecoverKeyDestructionUseCase recovery = recoveryUseCase(
                restartedCustody, restartedOutbox, restartedAdmission, true);
        recoveryResult = recovery.recover(new RecoverKeyDestructionCommand(
                RECOVERY_CALLER, generated.keyHandle(), operationId));
        durableOrder.add("success-released");
        recoveredStates.add(restartedCustody
                .recoverCommitted(generated.keyHandle())
                .metadata()
                .state());
    }

    @Then("no cryptographic use of the KeyHandle is admitted after restart")
    public void noCryptographicUseAfterRestart() {
        assertThrows(RuntimeException.class, () -> new KeyClientAccessUseCase(
                restartedCustody, restartedAdmission).authorizeCryptographicUse(generated.keyHandle()));
        assertFalse(restartedCustody.recoverCommitted(generated.keyHandle())
                .metadata().state().permitsCryptographicUse());
    }

    @Then("recovery resumes or recognizes provider destruction with the same destruction operation identity")
    public void recoveryUsesStableOperationIdentity() {
        assertTrue(recoveryAuthorized);
        assertEquals(operationId, recoveryResult.operationId());
        assertTrue(providerOperationIds.stream().allMatch(operationId::equals));
        int expectedProviderAttempts = switch (crashWindow) {
            case "after tombstone fsync but before audit fsync",
                    "after audit fsync but before response delivery" -> 1;
            default -> 2;
        };
        assertEquals(expectedProviderAttempts, providerOperationIds.size());
        assertEquals(DESTROYED_SCOPE, recoveryResult.assuranceScope());
        String normalizedScope = recoveryResult.assuranceScope().toLowerCase(java.util.Locale.ROOT);
        assertFalse(normalizedScope.contains("sanitiz") || normalizedScope.contains("physical erase"));
    }

    @Then("the key never returns to PENDING_AUDIT, ENABLED, or DISABLED")
    public void destructionNeverReopensLifecycle() {
        assertTrue(recoveredStates.stream().allMatch(state ->
                state == KeyLifecycleState.DESTROYING || state == KeyLifecycleState.DESTROYED));
        assertEquals(KeyLifecycleState.DESTROYED, recoveredStates.getLast());
        assertFalse(new KeyClientAccessUseCase(restartedCustody).listKeys().stream()
                .anyMatch(entry -> entry.keyHandle().equals(generated.keyHandle())));
    }

    @Then("the final private-key path is durably absent before the terminal tombstone is committed")
    public void durableAbsencePrecedesTombstone() {
        assertFalse(Files.exists(privateKeyPath, LinkOption.NOFOLLOW_LINKS));
        assertOrdered("directory-fsync", "tombstone-fsync");
        assertEquals(1, durableOrder.stream().filter("unlink"::equals).count());
        long expectedDirectoryForces = crashWindow.equals(
                "after directory fsync but before tombstone fsync") ? 2L : 1L;
        assertEquals(expectedDirectoryForces,
                durableOrder.stream().filter("directory-fsync"::equals).count());
        if (crashWindow.equals("after unlink but before custody-directory fsync")
                || crashWindow.equals("after directory fsync but before tombstone fsync")) {
            assertFalse(durableOrder.contains("restart-unlink"));
            assertTrue(durableOrder.contains("restart-absent-directory-fsync"),
                    "already absent material must cause a fresh directory fsync after restart");
        }
    }

    @Then("completion creates exactly one durable terminal tombstone and exactly one durable KEY_DESTROYED event")
    public void exactlyOneTerminalTombstoneAndEvent() {
        KeyDestructionTombstone tombstone = restartedCustody
                .findTombstone(generated.keyHandle())
                .orElseThrow();
        assertEquals(operationId, tombstone.operationId());
        assertEquals(ORIGINAL_CALLER, tombstone.callerIdentity());
        assertEquals(1, durableOrder.stream().filter("tombstone-fsync"::equals).count());

        List<CommittedKeyAuditRecord> events = restartedOutbox.readCommitted().stream()
                .filter(record -> record.type().name().equals("KEY_DESTROYED"))
                .toList();
        assertEquals(1, events.size());
        assertEquals(operationId, events.getFirst().destructionOperationId());
        assertEquals(generated.keyHandle(), events.getFirst().keyHandle());
        assertEquals(ORIGINAL_CALLER, events.getFirst().callerIdentity());
        assertEquals(tombstone.completedAt(), events.getFirst().occurredAt());
        assertEquals(1, durableOrder.stream().filter("audit-fsync"::equals).count());
        assertOrdered("tombstone-fsync", "audit-fsync");
    }

    @Then("no success is reported until the durable tombstone and KEY_DESTROYED event are established")
    public void successFollowsBothDurableOutcomes() {
        assertNull(resultBeforeRestart);
        assertNotNull(recoveryResult);
        assertOrdered("tombstone-fsync", "audit-fsync", "success-released");
        assertEquals("success-released", durableOrder.getLast());
    }

    private RecoverKeyDestructionUseCase recoveryUseCase(
            PlainFileKeyStoreAdapter lifecycle,
            RestrictedLocalKeyAuditOutboxAdapter audit,
            InProcessKeyUseAdmissionCoordinator admission,
            boolean finalRecovery) {
        return new RecoverKeyDestructionUseCase(
                (recoveryCaller, handle, stableOperationId) -> {
                    assertEquals(RECOVERY_CALLER, recoveryCaller);
                    assertEquals(generated.keyHandle(), handle);
                    assertEquals(operationId, stableOperationId);
                    if (finalRecovery) {
                        recoveryAuthorized = true;
                    }
                },
                lifecycle,
                (handle, stableOperationId) -> {
                    assertEquals(generated.keyHandle(), handle);
                    providerOperationIds.add(stableOperationId);
                    return lifecycle.destroy(handle, stableOperationId);
                },
                audit,
                admission,
                clock);
    }

    private void assertOrdered(String... expected) {
        int previous = -1;
        for (String event : expected) {
            int current = durableOrder.indexOf(event);
            assertTrue(current > previous,
                    "Expected " + event + " after index " + previous + ": " + durableOrder);
            previous = current;
        }
    }

    @After
    public void removeRecoveryFixtures() throws IOException {
        removeFixture(custodyDirectory);
        removeFixture(outboxDirectory);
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

    private class RecordingFilesystemDurability implements CustodyPublicationDurability {
        private final CustodyPublicationDurability delegate = new FileChannelCustodyPublicationDurability();
        private final String phase;

        private RecordingFilesystemDurability(String phase) {
            this.phase = phase;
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
        public void unlinkAfterClosingCapabilities(Path target) throws IOException {
            delegate.unlinkAfterClosingCapabilities(target);
            durableOrder.add("unlink");
            if (phase.equals("restart")) {
                durableOrder.add("restart-unlink");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            boolean absentDestructionPath = privateKeyPath != null
                    && Files.notExists(privateKeyPath, LinkOption.NOFOLLOW_LINKS);
            delegate.forceDirectory(directory);
            if (absentDestructionPath) {
                durableOrder.add("directory-fsync");
                if (phase.equals("restart")) {
                    durableOrder.add("restart-absent-directory-fsync");
                }
            }
        }
    }

    private final class CrashFilesystemDurability extends RecordingFilesystemDurability {
        private String crashWindow;
        private boolean armed;

        private CrashFilesystemDurability() {
            super("initial");
        }

        private void arm(String requestedCrashWindow) {
            crashWindow = requestedCrashWindow;
            armed = true;
        }

        @Override
        public void unlinkAfterClosingCapabilities(Path target) throws IOException {
            if (armed && crashWindow.equals("before private-key unlink")) {
                throw new IOException("Acceptance crash before private-key unlink");
            }
            super.unlinkAfterClosingCapabilities(target);
            if (armed && crashWindow.equals("after unlink but before custody-directory fsync")) {
                durableOrder.add("unlink-before-crash");
                throw new IOException("Acceptance crash after unlink before directory fsync");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            super.forceDirectory(directory);
            if (armed && crashWindow.equals("after directory fsync but before tombstone fsync")) {
                throw new IOException("Acceptance crash after directory fsync before tombstone fsync");
            }
        }
    }

    private class RecordingRecoveryIndexDurability implements RecoveryIndexDurability {
        private final RecoveryIndexDurability delegate = new FileChannelRecoveryIndexDurability();

        @Override
        public void appendAndForce(FileChannel channel, byte[] completeFrame) throws IOException {
            delegate.appendAndForce(channel, completeFrame);
            durableOrder.add("tombstone-fsync");
        }
    }

    private final class CrashRecoveryIndexDurability extends RecordingRecoveryIndexDurability {
        private String crashWindow;
        private boolean armed;

        private void arm(String requestedCrashWindow) {
            crashWindow = requestedCrashWindow;
            armed = true;
        }

        @Override
        public void appendAndForce(FileChannel channel, byte[] completeFrame) throws IOException {
            super.appendAndForce(channel, completeFrame);
            if (armed && crashWindow.equals("after tombstone fsync but before audit fsync")) {
                throw new IOException("Acceptance crash after tombstone fsync before audit fsync");
            }
        }
    }

    private class RecordingAuditDurability implements AuditOutboxDurability {
        private final AuditOutboxDurability delegate = new FileChannelAuditOutboxDurability();

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
            if (channel.size() > 8L) {
                durableOrder.add("audit-fsync");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }

    private final class CrashAuditDurability extends RecordingAuditDurability {
        private String crashWindow;
        private boolean armed;

        private void arm(String requestedCrashWindow) {
            crashWindow = requestedCrashWindow;
            armed = true;
        }

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            super.forceFile(channel);
            if (armed && crashWindow.equals("after audit fsync but before response delivery")) {
                throw new IOException("Acceptance crash after audit fsync before response delivery");
            }
        }
    }

    private static final class SimulatedProcessCrash extends RuntimeException {
        private SimulatedProcessCrash(String message) {
            super(message);
        }
    }
}
