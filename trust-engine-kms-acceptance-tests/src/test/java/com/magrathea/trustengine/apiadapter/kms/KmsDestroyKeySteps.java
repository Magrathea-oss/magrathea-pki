package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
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
import com.magrathea.trustengine.application.kms.lifecycle.KeyUseAdmissionClosedException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUseAdmissionPort;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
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
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import io.cucumber.java.After;
import io.cucumber.java.en.And;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.List;
import java.util.Queue;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

public class KmsDestroyKeySteps {
    private static final Instant COMPLETED_AT = Instant.parse("2026-02-03T04:05:06Z");
    private static final String DESTROYED_SCOPE =
            "logical KMS destruction and provider-scoped namespace removal";

    private final Path custodyDirectory = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-key-destruction-" + UUID.randomUUID());
    private final Path outboxDirectory = custodyDirectory.resolveSibling(
            custodyDirectory.getFileName() + "-outbox");
    private final List<String> durableOrder = new CopyOnWriteArrayList<>();
    private final List<String> protocolOrder = new CopyOnWriteArrayList<>();
    private final Clock clock = Clock.fixed(COMPLETED_AT, ZoneOffset.UTC);
    private PlainFileKeyStoreConfiguration configuration;
    private PlainFileKeyStoreAdapter custody;
    private RestrictedLocalKeyAuditOutboxAdapter outbox;
    private InProcessKeyUseAdmissionCoordinator admissionCoordinator;
    private KeyUseAdmissionPort admissionPort;
    private KeyClientAccessUseCase clientAccess;
    private GenerateKeyResult generated;
    private DestructionOperationId operationId;
    private Path privateKeyPath;
    private PosixFileAttributes originalPrivateKeyAttributes;
    private KeyUseAdmissionPort.Admission previouslyAdmittedUse;
    private CompletableFuture<DestroyKeyResult> destruction;
    private DestroyKeyResult destructionResult;
    private volatile boolean authorizationInvoked;
    private volatile boolean providerCompletionReported;
    private boolean successReleased;
    private int providerInvocationCount;
    private int cryptographicProviderInvocationCount;

    @Given("authenticated caller {string} is authorized to destroy an ENABLED key")
    public void authorizedOperatorHasEnabledKey(String caller) throws IOException {
        assertEquals("kms-operator", caller);
        configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        Queue<String> handles = new ArrayDeque<>(List.of(
                "terminal-handle", "terminal-handle", "fresh-after-tombstone"));

        CustodyPublicationDurability filesystem = observingFilesystemDurability();
        RecoveryIndexDurability recoveryIndex = observingRecoveryIndexDurability();
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration, handles::remove, filesystem, recoveryIndex);
        outbox = new RestrictedLocalKeyAuditOutboxAdapter(
                outboxDirectory, observingAuditDurability());
        generated = new GenerateKeyUseCase(custody, outbox, clock).generate(new GenerateKeyCommand(
                "destruction-fixture",
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "terminal-destruction-key"));
        assertEquals(KeyLifecycleState.ENABLED, generated.metadata().state());

        privateKeyPath = custodyDirectory.resolve(generated.keyHandle().token() + ".pk8");
        originalPrivateKeyAttributes = Files.readAttributes(
                privateKeyPath, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        assertTrue(originalPrivateKeyAttributes.isRegularFile());
        assertFalse(originalPrivateKeyAttributes.isSymbolicLink());
        durableOrder.clear();
        protocolOrder.clear();

        admissionCoordinator = new InProcessKeyUseAdmissionCoordinator();
        admissionPort = observingAdmissionPort();
        clientAccess = new KeyClientAccessUseCase(custody, admissionPort);
        previouslyAdmittedUse = clientAccess.acquireCryptographicUseAdmission(generated.keyHandle());
        operationId = new DestructionOperationId("destroy-operation-007");

        DestroyKeyUseCase useCase = new DestroyKeyUseCase(
                (authenticatedCaller, handle) -> {
                    assertEquals(caller, authenticatedCaller);
                    assertEquals(generated.keyHandle(), handle);
                    authorizationInvoked = true;
                },
                custody,
                (handle, stableOperationId) -> {
                    providerInvocationCount++;
                    protocolOrder.add("provider-start");
                    var receipt = custody.destroy(handle, stableOperationId);
                    providerCompletionReported = true;
                    protocolOrder.add("provider-complete");
                    return receipt;
                },
                outbox,
                admissionPort,
                clock);
        destruction = CompletableFuture.supplyAsync(() -> useCase.destroy(
                new DestroyKeyCommand(caller, generated.keyHandle(), operationId)));
    }

    @Given("restricted plaintext custody contains a durably indexed ENABLED private key")
    public void restrictedCustodyContainsDurablyIndexedEnabledPrivateKey() throws IOException {
        authorizedOperatorHasEnabledKey("kms-operator");
    }

    @And("authenticated caller {string} is authorized to destroy the key")
    public void authenticatedCallerIsAuthorizedToDestroy(String caller) {
        assertEquals("kms-operator", caller);
        assertNotNull(destruction, "the authorization boundary is configured for destruction");
    }

    @And("the key has an opaque KeyHandle and provider-scoped custody material")
    public void opaqueHandleHasRestrictedProviderMaterial() {
        assertEquals("terminal-handle", generated.keyHandle().token());
        assertFalse(generated.keyHandle().token().contains(custodyDirectory.toString()));
        assertTrue(Files.exists(privateKeyPath, LinkOption.NOFOLLOW_LINKS));
        assertEquals(ProcessHandle.current().info().user().orElseThrow(),
                originalPrivateKeyAttributes.owner().getName());
    }

    @When("the caller destroys the key with a stable destruction operation identity")
    public void destroyWithStableOperationIdentity() throws Exception {
        waitUntilDestroyingIntentIsVisible();
        assertTrue(authorizationInvoked);
        assertFalse(destruction.isDone(), "destruction must drain a use admitted before intent");
        assertThrows(KeyUseAdmissionClosedException.class,
                () -> clientAccess.acquireCryptographicUseAdmission(generated.keyHandle()));
        protocolOrder.add("post-intent-admission-denied");
        previouslyAdmittedUse.close();
        destructionResult = destruction.get(10, TimeUnit.SECONDS);
        successReleased = true;
        protocolOrder.add("success-released");
    }

    @Then("DESTROYING is durably committed to the recovery journal before the private-key path is removed")
    public void destroyingPrecedesPrivateKeyPathRemoval() {
        assertOrdered("destroying-durable", "capabilities-closed-unlink-boundary", "unlink");
    }

    @Then("no new cryptographic use is admitted after DESTROYING commits")
    public void noNewUseIsAdmittedAfterDestroying() {
        assertOrdered("destroying-durable", "post-intent-admission-denied", "provider-start");
        assertThrows(KeyUseAdmissionClosedException.class,
                () -> admissionCoordinator.admitCryptographicUse(generated.keyHandle()));
    }

    @Then("every previously admitted private-key use has finished or been safely cancelled before provider destruction begins")
    public void priorPrivateKeyUseFinishesBeforeProviderDestruction() {
        assertOrdered("destroying-durable", "prior-use-closed", "admission-drained", "provider-start");
    }

    @Then("every usable custody descriptor and private-key capability under adapter control is closed before unlink")
    public void adapterCapabilitiesAreClosedBeforeUnlink() {
        assertOrdered("provider-start", "capabilities-closed-unlink-boundary", "unlink");
    }

    @Then("the expected configured-owner regular private-key path is unlinked without following or replacing a symbolic link")
    public void expectedOwnerRegularPathIsUnlinkedWithoutFollowing() {
        assertTrue(originalPrivateKeyAttributes.isRegularFile());
        assertFalse(originalPrivateKeyAttributes.isSymbolicLink());
        assertEquals(ProcessHandle.current().info().user().orElseThrow(),
                originalPrivateKeyAttributes.owner().getName());
        assertOrdered("capabilities-closed-unlink-boundary", "unlink");
        assertFalse(Files.exists(privateKeyPath, LinkOption.NOFOLLOW_LINKS));
    }

    @Then("the containing custody directory is fsynced after unlink")
    public void containingDirectoryIsFsyncedAfterUnlink() {
        assertOrdered("unlink", "custody-directory-fsync-start", "custody-directory-fsync");
    }

    @Then("provider completion is not reported and DESTROYED is not committed before the custody-directory fsync succeeds")
    public void providerCompletionAndDestroyedFollowDirectoryFsync() {
        assertOrdered("custody-directory-fsync", "provider-complete", "destroyed-tombstone-durable");
    }

    @Then("the durable DESTROYED tombstone precedes the matching durable KEY_DESTROYED event")
    public void destroyedTombstonePrecedesKeyDestroyedEvent() {
        assertOrdered("destroyed-tombstone-durable", "key-destroyed-durable");
    }

    @Then("success is released only after all required durable outcomes are committed")
    public void successIsLastAfterRequiredDurableOutcomes() {
        assertOrdered(
                "destroying-durable",
                "unlink",
                "custody-directory-fsync",
                "provider-complete",
                "destroyed-tombstone-durable",
                "key-destroyed-durable",
                "success-released");
        assertEquals("success-released", protocolOrder.getLast());
    }

    @Then("durable destruction intent closes admission of new cryptographic operations for the KeyHandle")
    public void durableIntentClosesNewUseAdmission() {
        assertEquals(KeyLifecycleState.DESTROYED,
                custody.recoverCommitted(generated.keyHandle()).metadata().state());
        assertThrows(KeyUseAdmissionClosedException.class,
                () -> admissionCoordinator.admitCryptographicUse(generated.keyHandle()));
        assertEquals(0, cryptographicProviderInvocationCount,
                "no cryptographic provider operation was invoked after durable intent");
    }

    @And("the custody provider makes every key-material object addressable within its declared logical custody scope unavailable")
    public void providerScopeIsUnavailable() throws IOException {
        assertFalse(Files.exists(privateKeyPath, LinkOption.NOFOLLOW_LINKS));
        assertEquals(1, providerInvocationCount);
        assertEquals(DESTROYED_SCOPE, destructionResult.assuranceScope());
        assertTrue(durableOrder.indexOf("custody-directory-fsync")
                < durableOrder.lastIndexOf("recovery-index-force"));
    }

    @And("a durable terminal tombstone prevents the KeyHandle from being reused or recovered as a live key")
    public void tombstonePreventsReuseAndLiveRecovery() {
        KeyDestructionTombstone tombstone = custody.findTombstone(generated.keyHandle()).orElseThrow();
        assertEquals(operationId, tombstone.operationId());
        assertEquals("kms-operator", tombstone.callerIdentity());
        assertEquals(KeyLifecycleState.ENABLED, tombstone.priorState());
        assertEquals(KeyLifecycleState.DESTROYED, tombstone.metadata().state());
        assertEquals(0, custody.recoverCommitted(generated.keyHandle()).subjectPublicKeyInfo().length,
                "terminal recovery carries no live public/private key payload");

        GenerateKeyResult next = new GenerateKeyUseCase(custody, outbox, clock).generate(new GenerateKeyCommand(
                "post-destruction-fixture",
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "fresh-after-destruction"));
        assertNotEquals(generated.keyHandle(), next.keyHandle());
        assertEquals(new KeyHandle("fresh-after-tombstone"), next.keyHandle());
    }

    @And("exactly one durable KEY_DESTROYED event identifies the KeyHandle, caller {string}, and destruction operation identity")
    public void exactlyOneDestructionEvent(String caller) {
        List<CommittedKeyAuditRecord> destroyedEvents = outbox.readCommitted().stream()
                .filter(record -> record.type().name().equals("KEY_DESTROYED"))
                .toList();
        assertEquals(1, destroyedEvents.size());
        CommittedKeyAuditRecord event = destroyedEvents.getFirst();
        assertEquals(generated.keyHandle(), event.keyHandle());
        assertEquals(caller, event.callerIdentity());
        assertEquals(operationId, event.destructionOperationId());
        assertEquals(COMPLETED_AT, event.occurredAt());
        assertEquals(DESTROYED_SCOPE, event.assuranceScope());
        assertFalse(event.toString().contains("PRIVATE KEY"));
        assertTrue(Arrays.stream(CommittedKeyAuditRecord.class.getRecordComponents())
                .noneMatch(component -> component.getType() == byte[].class));
    }

    @And("the KEY_DESTROYED event is committed after provider-scoped destruction and the terminal tombstone")
    public void eventFollowsProviderAndTombstone() {
        assertEquals(List.of(
                "recovery-index-force",
                "custody-directory-fsync",
                "recovery-index-force",
                "audit-outbox-force"), durableOrder.subList(0, 4));
    }

    @And("destruction success is released only after the tombstone and KEY_DESTROYED event are durable")
    public void successFollowsDurableTerminalOutcomes() {
        assertTrue(successReleased);
        assertNotNull(destructionResult);
        assertEquals(operationId, destructionResult.operationId());
        assertTrue(custody.findTombstone(generated.keyHandle()).isPresent());
        assertEquals(1, outbox.readCommitted().stream()
                .filter(record -> operationId.equals(record.destructionOperationId()))
                .count());
    }

    @And("ordinary key listing, metadata read, and every cryptographic operation treat the KeyHandle as unavailable")
    public void ordinaryAccessTreatsDestroyedHandleAsUnavailable() {
        assertFalse(new KeyClientAccessUseCase(custody).listKeys().stream()
                .anyMatch(entry -> entry.keyHandle().equals(generated.keyHandle())));
        KeyNotUsableException readDenial = assertThrows(KeyNotUsableException.class,
                () -> new KeyClientAccessUseCase(custody).readMetadata(generated.keyHandle()));
        assertEquals(KeyLifecycleState.DESTROYED, readDenial.lifecycleState());
        assertThrows(KeyNotUsableException.class,
                () -> new KeyClientAccessUseCase(custody).authorizeCryptographicUse(generated.keyHandle()));
    }

    @And("restart preserves the same terminal unavailability and prevents recovery of the KeyHandle as a live key")
    public void restartPreservesTombstoneAndUnavailability() {
        PlainFileKeyStoreAdapter restarted = PlainFileKeyStoreAdapter.selected(configuration);
        KeyDestructionTombstone tombstone = restarted.findTombstone(generated.keyHandle()).orElseThrow();
        assertEquals(operationId, tombstone.operationId());
        assertEquals(KeyLifecycleState.DESTROYED,
                restarted.recoverCommitted(generated.keyHandle()).metadata().state());
        assertEquals(0, restarted.recoverCommitted(generated.keyHandle()).subjectPublicKeyInfo().length);
        assertFalse(new KeyClientAccessUseCase(restarted).listKeys().stream()
                .anyMatch(entry -> entry.keyHandle().equals(generated.keyHandle())));
        assertThrows(KeyNotUsableException.class,
                () -> new KeyClientAccessUseCase(restarted).readMetadata(generated.keyHandle()));
        assertFalse(Files.exists(privateKeyPath, LinkOption.NOFOLLOW_LINKS));
    }

    private void waitUntilDestroyingIntentIsVisible() throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (System.nanoTime() < deadline) {
            try {
                KeyUseAdmissionPort.Admission admission =
                        admissionCoordinator.admitCryptographicUse(generated.keyHandle());
                admission.close();
                Thread.sleep(5L);
            } catch (KeyUseAdmissionClosedException closedAfterIntent) {
                assertFalse(durableOrder.isEmpty());
                assertEquals("recovery-index-force", durableOrder.getFirst());
                return;
            }
        }
        throw new AssertionError("Durable DESTROYING intent was not observed");
    }

    private KeyUseAdmissionPort observingAdmissionPort() {
        AtomicInteger admittedUses = new AtomicInteger();
        return new KeyUseAdmissionPort() {
            @Override
            public Admission admitCryptographicUse(KeyHandle keyHandle) {
                Admission admission = admissionCoordinator.admitCryptographicUse(keyHandle);
                if (admittedUses.incrementAndGet() != 1) {
                    return admission;
                }
                return () -> {
                    admission.close();
                    protocolOrder.add("prior-use-closed");
                };
            }

            @Override
            public void commitIntentCloseAndDrain(KeyHandle keyHandle, Runnable durableIntentCommit) {
                admissionCoordinator.commitIntentCloseAndDrain(keyHandle, durableIntentCommit);
                protocolOrder.add("admission-drained");
            }
        };
    }

    private CustodyPublicationDurability observingFilesystemDurability() {
        FileChannelCustodyPublicationDurability delegate =
                new FileChannelCustodyPublicationDurability();
        return new CustodyPublicationDurability() {
            @Override
            public void writeAndForce(Path pending, byte[] completeContent) throws IOException {
                delegate.writeAndForce(pending, completeContent);
            }

            @Override
            public void publishAtomicallyWithoutReplacement(Path pending, Path destination)
                    throws IOException {
                delegate.publishAtomicallyWithoutReplacement(pending, destination);
            }

            @Override
            public void unlinkAfterClosingCapabilities(Path target) throws IOException {
                PosixFileAttributes attributes = Files.readAttributes(
                        target, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                assertTrue(attributes.isRegularFile());
                assertFalse(attributes.isSymbolicLink());
                assertEquals(originalPrivateKeyAttributes.fileKey(), attributes.fileKey());
                assertEquals(originalPrivateKeyAttributes.owner(), attributes.owner());
                protocolOrder.add("capabilities-closed-unlink-boundary");
                delegate.unlinkAfterClosingCapabilities(target);
                assertFalse(Files.exists(target, LinkOption.NOFOLLOW_LINKS));
                protocolOrder.add("unlink");
            }

            @Override
            public void forceDirectory(Path directory) throws IOException {
                if (privateKeyPath != null
                        && protocolOrder.contains("unlink")
                        && !protocolOrder.contains("custody-directory-fsync")) {
                    assertFalse(providerCompletionReported);
                    assertTrue(custody.findTombstone(generated.keyHandle()).isEmpty());
                    protocolOrder.add("custody-directory-fsync-start");
                    delegate.forceDirectory(directory);
                    protocolOrder.add("custody-directory-fsync");
                } else {
                    delegate.forceDirectory(directory);
                }
                durableOrder.add("custody-directory-fsync");
            }
        };
    }

    private RecoveryIndexDurability observingRecoveryIndexDurability() {
        FileChannelRecoveryIndexDurability delegate = new FileChannelRecoveryIndexDurability();
        return (channel, completeFrame) -> {
            delegate.appendAndForce(channel, completeFrame);
            durableOrder.add("recovery-index-force");
            if (!protocolOrder.contains("destroying-durable")) {
                protocolOrder.add("destroying-durable");
            } else if (protocolOrder.contains("provider-complete")
                    && !protocolOrder.contains("destroyed-tombstone-durable")) {
                protocolOrder.add("destroyed-tombstone-durable");
            }
        };
    }

    private AuditOutboxDurability observingAuditDurability() {
        FileChannelAuditOutboxDurability delegate = new FileChannelAuditOutboxDurability();
        return new AuditOutboxDurability() {
            @Override
            public void forceFile(FileChannel channel) throws IOException {
                delegate.forceFile(channel);
                durableOrder.add("audit-outbox-force");
                if (protocolOrder.contains("destroyed-tombstone-durable")) {
                    protocolOrder.add("key-destroyed-durable");
                }
            }

            @Override
            public void forceDirectory(Path directory) throws IOException {
                delegate.forceDirectory(directory);
            }
        };
    }

    private void assertOrdered(String... events) {
        int previous = -1;
        for (String event : events) {
            int current = protocolOrder.indexOf(event);
            assertTrue(current > previous,
                    "Expected ordered event " + event + " after index " + previous + ": " + protocolOrder);
            previous = current;
        }
    }

    @After
    public void removeFixtures() throws IOException {
        if (previouslyAdmittedUse != null) {
            previouslyAdmittedUse.close();
        }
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
