package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.magrathea.trustengine.application.kms.audit.SigningAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningIntentAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningSuccessAuditEvent;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.signing.AuditedSignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.AuditedSigningCheckpoint;
import com.magrathea.trustengine.application.kms.signing.AuditedSigningProtocolLock;
import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.ContentSigningProviderPort;
import com.magrathea.trustengine.application.kms.signing.SigningJournalLockUnavailableException;
import com.magrathea.trustengine.application.kms.signing.SigningOperationIdConflictException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.apiadapter.kms.KmsKeyLifecycleCucumberConfiguration.AuditedSigningScenarioContext;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalSigningAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.FileChannelSigningResultJournalDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedLocalAuditedSigningProtocolLockAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedLocalSigningResultJournalAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.SigningResultJournalDurability;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.application.kms.signing.SigningSuccessResult;
import com.magrathea.trustengine.kms.signing.journal.SigningJournalEvent;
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
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public class KmsSigningResponseLossSteps {
    private static final String CALLER = "certificate-service";
    private static final KeyHandle KEY_HANDLE = new KeyHandle("cmVzcG9uc2UtbG9zcy1rZXk");
    private static final SigningOperationId OPERATION_ID =
            new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ");
    private static final byte[] CONTENT = "hello-world".getBytes(StandardCharsets.UTF_8);
    private static final Instant CREATED_AT = Instant.parse("2026-02-03T04:05:06Z");
    private static final Instant COMPLETED_AT = Instant.parse("2026-02-03T04:05:07Z");

    private final AuditedSigningScenarioContext auditedSigningScenarioContext;
    private final Path fixtureRoot = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-signing-response-loss-" + UUID.randomUUID());
    private final Path custodyDirectory = fixtureRoot.resolve("restricted-custody");
    private final Path generationOutboxDirectory = fixtureRoot.resolve("generation-audit-outbox");
    private final Path signingOutboxDirectory = fixtureRoot.resolve("signing-audit-outbox");
    private final Path journalDirectory = fixtureRoot.resolve("signing-result-journal");
    private final Path protocolLockDirectory = fixtureRoot.resolve("signing-journal-lock");
    private final Path externalKeyDirectory = fixtureRoot.resolve("external-journal-keys");
    private final List<String> protocolOrder = new ArrayList<>();

    private PlainFileKeyStoreConfiguration custodyConfiguration;
    private PlainFileKeyStoreAdapter custody;
    private SigningResultJournalKeyProvider keyProvider;
    private RestrictedLocalSigningResultJournalAdapter journal;
    private RestrictedLocalSigningAuditOutboxAdapter outbox;
    private RestrictedLocalAuditedSigningProtocolLockAdapter protocolLock;
    private SigningJournalEvent.SigningCommitted committedOperation;
    private List<SigningAuditEvent> committedEvents;
    private byte[] lostResponse;
    private Map<String, byte[]> recordedJournalBytes = Map.of();
    private byte[] recordedOutboxBytes;
    private byte[] replayedResponse;
    private int initialProviderInvocations;
    private int retryProviderInvocations;
    private int retryAuthorizations;
    private int journalCommitForces;
    private int auditMetadataForces;
    private int auditCommitForces;
    private int protocolLockAcquisitions;
    private int protocolLockReleases;
    private int responseReleaseCheckpoints;
    private boolean protocolActive;
    private boolean responseLossSimulated;
    private boolean originalResponseDelivered;
    private boolean replayExpected;
    private boolean replayResponseReady;
    private boolean replayResponseDelivered;

    public KmsSigningResponseLossSteps(
            AuditedSigningScenarioContext auditedSigningScenarioContext) {
        this.auditedSigningScenarioContext = auditedSigningScenarioContext;
    }

    @Given("an audited signContent operation has a committed successful result and matching KEY_USED_FOR_SIGN")
    public void successfulAuditedSigningIsCommitted() throws IOException {
        Files.createDirectory(fixtureRoot);
        custodyConfiguration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                custodyConfiguration,
                KEY_HANDLE::token,
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
        new GenerateKeyUseCase(
                        custody,
                        new RestrictedLocalKeyAuditOutboxAdapter(generationOutboxDirectory),
                        Clock.fixed(CREATED_AT, ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        "acceptance-key-generator",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "response-loss-signing-key"));

        Files.createDirectory(
                externalKeyDirectory,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        byte[] encryptionKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] requestBindingKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        for (int index = 0; index < SigningResultJournalKeys.KEY_BYTES; index++) {
            encryptionKey[index] = (byte) (0x31 + index);
            requestBindingKey[index] = (byte) (0x61 + index);
        }
        Path encryptionKeyPath = externalKeyDirectory.resolve("journal-aes.key");
        Path requestBindingKeyPath = externalKeyDirectory.resolve("request-binding-hmac.key");
        Files.write(encryptionKeyPath, encryptionKey, StandardOpenOption.CREATE_NEW);
        Files.write(requestBindingKeyPath, requestBindingKey, StandardOpenOption.CREATE_NEW);
        Files.setPosixFilePermissions(encryptionKeyPath, PosixFilePermissions.fromString("rw-------"));
        Files.setPosixFilePermissions(requestBindingKeyPath, PosixFilePermissions.fromString("rw-------"));

        keyProvider = replayKeyProvider();
        journal = new RestrictedLocalSigningResultJournalAdapter(
                journalDirectory, keyProvider, new ObservingJournalDurability());
        outbox = new RestrictedLocalSigningAuditOutboxAdapter(
                signingOutboxDirectory, new ObservingAuditDurability());
        protocolLock = new RestrictedLocalAuditedSigningProtocolLockAdapter(protocolLockDirectory);

        JcaContentSigningAdapter provider = new JcaContentSigningAdapter(custody);
        protocolActive = true;
        try {
            lostResponse = useCase(
                            (keyHandle, algorithm, content) -> {
                                initialProviderInvocations++;
                                protocolOrder.add("provider-invoked");
                                return provider.signContent(keyHandle, algorithm, content);
                            },
                            false)
                    .signContent(
                            CALLER,
                            OPERATION_ID,
                            KEY_HANDLE,
                            ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                            CONTENT);
        } finally {
            protocolActive = false;
        }

        committedOperation = journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow();
        committedEvents = outbox.readSigningCommitted();
        SigningIntentAuditEvent intent =
                assertInstanceOf(SigningIntentAuditEvent.class, committedEvents.getFirst());
        SigningSuccessAuditEvent terminal =
                assertInstanceOf(SigningSuccessAuditEvent.class, committedEvents.getLast());
        assertEquals(1, initialProviderInvocations);
        assertEquals(2, journalCommitForces);
        assertEquals(2, auditCommitForces);
        assertEquals(4, auditMetadataForces);
        assertEquals(1, responseReleaseCheckpoints);
        assertEquals(1, protocolLockAcquisitions);
        assertEquals(1, protocolLockReleases);
        assertEquals(2, committedEvents.size());
        assertEquals(committedOperation.reservationCommitment(), intent.reservationCommitment());
        assertEquals(
                committedOperation.intentCommitment(),
                outbox.committedFrameCommitment(intent.eventId()));
        assertEquals(committedOperation.terminalResultCommitment(), terminal.terminalResultCommitment());
        assertOrdered(
                "journal-reservation-durable",
                "key-signing-intent-durable",
                "provider-invoked",
                "terminal-result-durable",
                "key-used-for-sign-durable",
                "response-release-ready",
                "response-released",
                "lock-released");
    }

    @Given("the caller did not receive the original response")
    public void callerDidNotReceiveOriginalResponse() {
        assertTrue(lostResponse.length > 0);
        assertFalse(originalResponseDelivered);
        assertOrdered("key-used-for-sign-durable", "response-released", "lock-released");
        responseLossSimulated = true;
        protocolOrder.add("response-lost");
    }

    @Given("the exact DER signature bytes and durable-store bytes are recorded")
    public void exactSignatureAndStoreBytesAreRecorded() throws IOException {
        assertArrayEquals(
                lostResponse,
                assertInstanceOf(SigningSuccessResult.class, committedOperation.terminalResult())
                        .derSignature());
        assertEquals(COMPLETED_AT, committedOperation.initialRequestTime());
        assertEquals(COMPLETED_AT, committedOperation.completionTime());
        recordedJournalBytes = LogicalSigningJournalEvidence.snapshot(journal);
        recordedOutboxBytes = Files.readAllBytes(outbox.outboxPath());
    }

    @When("the same authorized caller retries the exact command with the same SigningOperationId")
    public void sameAuthorizedCallerRetriesAfterReopen() {
        if (journal == null) {
            return;
        }
        assertTrue(responseLossSimulated);
        PlainFileKeyStoreAdapter previousCustody = custody;
        SigningResultJournalKeyProvider previousKeyProvider = keyProvider;
        RestrictedLocalSigningResultJournalAdapter previousJournal = journal;
        RestrictedLocalSigningAuditOutboxAdapter previousOutbox = outbox;
        RestrictedLocalAuditedSigningProtocolLockAdapter previousLock = protocolLock;
        reopenInfrastructure();
        assertNotSame(previousCustody, custody);
        assertNotSame(previousKeyProvider, keyProvider);
        assertNotSame(previousJournal, journal);
        assertNotSame(previousOutbox, outbox);
        assertNotSame(previousLock, protocolLock);

        replayExpected = true;
        replayResponseReady = false;
        replayResponseDelivered = false;
        protocolActive = true;
        try {
            replayedResponse = useCase(
                            (keyHandle, algorithm, content) -> {
                                retryProviderInvocations++;
                                return fail("Response-loss replay must not invoke the signing provider");
                            },
                            true)
                    .signContent(
                            CALLER,
                            OPERATION_ID,
                            KEY_HANDLE,
                            ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                            CONTENT);
        } finally {
            protocolActive = false;
            replayExpected = false;
        }
        assertTrue(replayResponseReady);
        replayResponseDelivered = true;
    }

    @Then("the KMS returns the exact recorded DER signature bytes")
    public void exactRecordedSignatureIsReturned() {
        assertEquals(1, retryAuthorizations, "the retry must be freshly authorized");
        assertTrue(replayResponseReady);
        assertTrue(replayResponseDelivered);
        assertArrayEquals(lostResponse, replayedResponse);
        assertEquals(2, responseReleaseCheckpoints);
        assertEquals(2, protocolLockAcquisitions);
        assertEquals(2, protocolLockReleases);
        assertOrdered("response-lost", "replay-ready", "replay-response-released");
    }

    @Then("the signing provider is not invoked again")
    public void signingProviderIsNotInvokedAgain() {
        assertEquals(1, initialProviderInvocations);
        assertEquals(0, retryProviderInvocations);
    }

    @Then("exactly one KEY_SIGNING_INTENT and one KEY_USED_FOR_SIGN exist")
    public void exactlyOneIntentAndSuccessExist() {
        List<SigningAuditEvent> reopenedEvents = outbox.readSigningCommitted();
        assertEquals(1, reopenedEvents.stream().filter(SigningIntentAuditEvent.class::isInstance).count());
        assertEquals(1, reopenedEvents.stream().filter(SigningSuccessAuditEvent.class::isInstance).count());
        assertEquals(committedEvents, reopenedEvents);
        assertEquals(
                committedOperation,
                journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow());
    }

    @Then("neither durable store is changed")
    public void neitherStoreIsChanged() throws IOException {
        if (journal == null) {
            auditedSigningScenarioContext.assertDurableStoresUnchanged();
            return;
        }
        LogicalSigningJournalEvidence.assertUnchanged(recordedJournalBytes, journal);
        assertArrayEquals(recordedOutboxBytes, Files.readAllBytes(outbox.outboxPath()));
        assertEquals(
                committedOperation,
                journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow());
        assertEquals(2, journalCommitForces);
        assertEquals(2, auditCommitForces);
        assertEquals(4, auditMetadataForces);
    }

    @Then("reopening both stores preserves the same exact replay result")
    public void anotherReopenPreservesExactReplay() throws IOException {
        PlainFileKeyStoreAdapter previousCustody = custody;
        SigningResultJournalKeyProvider previousKeyProvider = keyProvider;
        RestrictedLocalSigningResultJournalAdapter previousJournal = journal;
        RestrictedLocalSigningAuditOutboxAdapter previousOutbox = outbox;
        RestrictedLocalAuditedSigningProtocolLockAdapter previousLock = protocolLock;
        reopenInfrastructure();
        assertNotSame(previousCustody, custody);
        assertNotSame(previousKeyProvider, keyProvider);
        assertNotSame(previousJournal, journal);
        assertNotSame(previousOutbox, outbox);
        assertNotSame(previousLock, protocolLock);

        int authorizationsBefore = retryAuthorizations;
        replayExpected = true;
        replayResponseReady = false;
        replayResponseDelivered = false;
        protocolActive = true;
        byte[] replayAfterAnotherReopen;
        try {
            replayAfterAnotherReopen = useCase(
                            (keyHandle, algorithm, content) -> {
                                retryProviderInvocations++;
                                return fail("Replay after another reopen must not invoke the provider");
                            },
                            true)
                    .signContent(
                            CALLER,
                            OPERATION_ID,
                            KEY_HANDLE,
                            ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                            CONTENT);
        } finally {
            protocolActive = false;
            replayExpected = false;
        }
        assertTrue(replayResponseReady);
        replayResponseDelivered = true;

        assertEquals(authorizationsBefore + 1, retryAuthorizations);
        assertArrayEquals(lostResponse, replayAfterAnotherReopen);
        assertEquals(0, retryProviderInvocations);
        assertEquals(
                committedOperation,
                journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow());
        assertEquals(committedEvents, outbox.readSigningCommitted());
        LogicalSigningJournalEvidence.assertUnchanged(recordedJournalBytes, journal);
        assertArrayEquals(recordedOutboxBytes, Files.readAllBytes(outbox.outboxPath()));
        assertEquals(2, journalCommitForces);
        assertEquals(2, auditCommitForces);
        assertEquals(4, auditMetadataForces);
        assertEquals(3, responseReleaseCheckpoints);
        assertEquals(3, protocolLockAcquisitions);
        assertEquals(3, protocolLockReleases);

        int releasesBeforeConflict = responseReleaseCheckpoints;
        int authorizationsBeforeConflict = retryAuthorizations;
        replayExpected = true;
        replayResponseReady = false;
        replayResponseDelivered = false;
        protocolActive = true;
        SigningOperationIdConflictException conflict;
        try {
            conflict = assertThrows(
                    SigningOperationIdConflictException.class,
                    () -> useCase(
                                    (keyHandle, algorithm, content) -> {
                                        retryProviderInvocations++;
                                        return fail("A conflicting replay must not invoke the provider");
                                    },
                                    true)
                            .signContent(
                                    CALLER,
                                    OPERATION_ID,
                                    KEY_HANDLE,
                                    ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                                    "conflicting-response-loss-retry".getBytes(StandardCharsets.UTF_8)));
        } finally {
            protocolActive = false;
            replayExpected = false;
        }
        assertEquals(SigningOperationIdConflictException.REASON, conflict.reason());
        assertEquals(authorizationsBeforeConflict + 1, retryAuthorizations);
        assertFalse(replayResponseReady);
        assertFalse(replayResponseDelivered);
        assertEquals(releasesBeforeConflict, responseReleaseCheckpoints);
        assertEquals(0, retryProviderInvocations);
        assertEquals(4, protocolLockAcquisitions);
        assertEquals(4, protocolLockReleases);
        assertEquals(2, journalCommitForces);
        assertEquals(2, auditCommitForces);
        assertEquals(4, auditMetadataForces);
        LogicalSigningJournalEvidence.assertUnchanged(recordedJournalBytes, journal);
        assertArrayEquals(recordedOutboxBytes, Files.readAllBytes(outbox.outboxPath()));
        assertEquals(
                committedOperation,
                journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow());
        assertEquals(committedEvents, outbox.readSigningCommitted());
        try (AuditedSigningProtocolLock.Lease ignored = protocolLock.acquire()) {
            assertTrue(Files.isRegularFile(protocolLock.lockFilePath(), LinkOption.NOFOLLOW_LINKS));
        }
    }

    private AuditedSignContentUseCase useCase(
            ContentSigningProviderPort provider,
            boolean retry) {
        return KmsAcceptanceUseCaseFactory.auditedSigning(
                (caller, keyHandle) -> {
                    assertEquals(CALLER, caller);
                    assertEquals(KEY_HANDLE, keyHandle);
                    protocolOrder.add(retry ? "retry-authorization" : "authorization-evaluated");
                    if (retry) {
                        retryAuthorizations++;
                    }
                },
                custody,
                keyProvider,
                journal,
                outbox,
                provider,
                observingProtocolLock(),
                Clock.fixed(
                        retry ? COMPLETED_AT.plusSeconds(60) : COMPLETED_AT,
                        ZoneOffset.UTC),
                checkpoint -> observeCheckpoint(checkpoint, retry));
    }

    private void observeCheckpoint(
            AuditedSigningCheckpoint checkpoint,
            boolean retry) {
        if (checkpoint == AuditedSigningCheckpoint.AFTER_TERMINAL_AUDIT_COMMIT_BEFORE_RELEASE) {
            assertFalse(retry);
            assertEquals(2, journalCommitForces);
            assertEquals(2, auditCommitForces);
            protocolOrder.add("response-release-ready");
            return;
        }
        if (checkpoint != AuditedSigningCheckpoint.AFTER_RESPONSE_RELEASE_BEFORE_LOCK_RELEASE) {
            return;
        }

        assertTrue(protocolActive);
        assertEquals(protocolLockAcquisitions, protocolLockReleases + 1);
        RestrictedLocalAuditedSigningProtocolLockAdapter contender =
                new RestrictedLocalAuditedSigningProtocolLockAdapter(protocolLockDirectory);
        SigningJournalLockUnavailableException unavailable = assertThrows(
                SigningJournalLockUnavailableException.class,
                contender::acquire);
        assertEquals(SigningJournalLockUnavailableException.REASON, unavailable.reason());

        if (retry) {
            assertTrue(replayExpected);
            assertFalse(replayResponseDelivered);
            assertEquals(
                    committedOperation,
                    journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow());
            assertEquals(committedEvents, outbox.readSigningCommitted());
            assertEquals(2, journalCommitForces);
            assertEquals(2, auditCommitForces);
            assertEquals(4, auditMetadataForces);
            replayResponseReady = true;
            protocolOrder.add("replay-ready");
            assertTrue(replayResponseReady);
            protocolOrder.add("replay-response-released");
        } else {
            assertFalse(originalResponseDelivered);
            assertOrdered(
                    "terminal-result-durable",
                    "key-used-for-sign-durable",
                    "response-release-ready");
            protocolOrder.add("response-released");
        }
        responseReleaseCheckpoints++;
    }

    private AuditedSigningProtocolLock observingProtocolLock() {
        return () -> {
            AuditedSigningProtocolLock.Lease realLease = protocolLock.acquire();
            protocolLockAcquisitions++;
            protocolOrder.add("lock-acquired");
            return () -> {
                try {
                    realLease.close();
                } finally {
                    protocolLockReleases++;
                    protocolOrder.add("lock-released");
                }
            };
        };
    }

    private void reopenInfrastructure() {
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                custodyConfiguration,
                () -> "unused-response-loss-restart-handle",
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
        keyProvider = replayKeyProvider();
        journal = new RestrictedLocalSigningResultJournalAdapter(
                journalDirectory, keyProvider, new ObservingJournalDurability());
        outbox = new RestrictedLocalSigningAuditOutboxAdapter(
                signingOutboxDirectory, new ObservingAuditDurability());
        protocolLock = new RestrictedLocalAuditedSigningProtocolLockAdapter(protocolLockDirectory);
    }

    private SigningResultJournalKeyProvider replayKeyProvider() {
        return new ExternalReplayKeyProvider(
                "response-loss-key-v1",
                externalKeyDirectory.resolve("journal-aes.key"),
                externalKeyDirectory.resolve("request-binding-hmac.key"));
    }

    private void assertOrdered(String... requiredEvents) {
        int previous = -1;
        for (String event : requiredEvents) {
            int current = protocolOrder.indexOf(event);
            assertTrue(
                    current > previous,
                    "Expected " + event + " after index " + previous + ": " + protocolOrder);
            previous = current;
        }
    }

    @After("@REQ-KMS-KEY-AUDIT-008")
    public void removeFixture() throws IOException {
        protocolActive = false;
        if (Files.exists(fixtureRoot, LinkOption.NOFOLLOW_LINKS)) {
            try (var files = Files.walk(fixtureRoot)) {
                for (Path path : files.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private final class ObservingJournalDurability implements SigningResultJournalDurability {
        private final FileChannelSigningResultJournalDurability delegate =
                new FileChannelSigningResultJournalDurability();

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
        }

        @Override
        public void forceReservedCapacity(FileChannel channel) throws IOException {
            delegate.forceReservedCapacity(channel);
        }

        @Override
        public void forceReservationCommit(FileChannel channel) throws IOException {
            delegate.forceReservationCommit(channel);
            if (protocolActive) {
                journalCommitForces++;
                protocolOrder.add("journal-reservation-durable");
            }
        }

        @Override
        public void forceTerminalCommit(FileChannel channel) throws IOException {
            delegate.forceTerminalCommit(channel);
            if (protocolActive) {
                journalCommitForces++;
                protocolOrder.add("terminal-result-durable");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }

    private final class ObservingAuditDurability implements AuditOutboxDurability {
        private final FileChannelAuditOutboxDurability delegate =
                new FileChannelAuditOutboxDurability();

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
        }

        @Override
        public void forceSigningMetadata(FileChannel channel) throws IOException {
            delegate.forceSigningMetadata(channel);
            if (protocolActive && ++auditMetadataForces % 2 == 0) {
                auditCommitForces++;
                protocolOrder.add(auditCommitForces == 1
                        ? "key-signing-intent-durable"
                        : "key-used-for-sign-durable");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }

    private record ExternalReplayKeyProvider(
            String keyIdentifier,
            Path encryptionKeyPath,
            Path requestBindingKeyPath) implements SigningResultJournalKeyProvider {
        @Override
        public SigningResultJournalKeys currentKeys() {
            return load(keyIdentifier);
        }

        @Override
        public SigningResultJournalKeys keysFor(String requestedKeyIdentifier) {
            return keyIdentifier.equals(requestedKeyIdentifier) ? load(requestedKeyIdentifier) : null;
        }

        private SigningResultJournalKeys load(String requestedKeyIdentifier) {
            try {
                return new SigningResultJournalKeys(
                        requestedKeyIdentifier,
                        Files.readAllBytes(encryptionKeyPath),
                        Files.readAllBytes(requestBindingKeyPath));
            } catch (IOException failure) {
                throw new IllegalStateException("External replay journal keys are unavailable", failure);
            }
        }
    }
}
