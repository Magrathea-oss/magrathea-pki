package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.signing.AuditedSignContentUseCase;
import com.magrathea.trustengine.kms.signing.journal.SigningJournalEvent;
import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.ContentSigningProviderPort;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.audit.SigningAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningFailureAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningIntentAuditEvent;
import com.magrathea.trustengine.application.kms.signing.SigningOperationIdConflictException;
import com.magrathea.trustengine.application.kms.signing.SigningProviderFailureException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.apiadapter.kms.KmsKeyLifecycleCucumberConfiguration.TrustedCallerContext;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;

import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.application.kms.signing.AuditedSigningProtocolLock;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalSigningAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.FileChannelSigningResultJournalDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedLocalAuditedSigningProtocolLockAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedLocalSigningResultJournalAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.SigningResultJournalDurability;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.signing.SigningAuditEventId;
import com.magrathea.trustengine.kms.signing.SigningAuditEventPhase;
import com.magrathea.trustengine.kms.signing.SigningAuditEventType;
import com.magrathea.trustengine.kms.signing.SigningFailureCode;
import com.magrathea.trustengine.kms.signing.SigningFailureResult;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;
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
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

public class KmsAuditedSigningFailureSteps {
    private static final String CALLER = "certificate-service";
    private static final KeyHandle KEY_HANDLE = new KeyHandle("YXVkaXQtZmFpbHVyZS1rZXk");
    private static final SigningOperationId OPERATION_ID =
            new SigningOperationId("c2lnbmluZy1vcC0wMDAwNg");
    private static final byte[] CONTENT = "hello-world".getBytes(StandardCharsets.UTF_8);
    private static final Instant COMPLETED_AT = Instant.parse("2026-02-03T04:05:07Z");

    private final TrustedCallerContext trustedCallerContext;
    private final Path fixtureRoot = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-audited-signing-failure-" + UUID.randomUUID());
    private final Path custodyDirectory = fixtureRoot.resolve("custody");
    private final Path generationOutboxDirectory = fixtureRoot.resolve("generation-outbox");
    private final Path signingOutboxDirectory = fixtureRoot.resolve("signing-outbox");
    private final Path journalDirectory = fixtureRoot.resolve("result-journal");
    private final Path protocolLockDirectory = fixtureRoot.resolve("signing-journal-lock");
    private final List<String> protocolOrder = new ArrayList<>();

    private PlainFileKeyStoreAdapter custody;
    private SigningResultJournalKeyProvider keyProvider;
    private RestrictedLocalSigningResultJournalAdapter journal;
    private RestrictedLocalSigningAuditOutboxAdapter signingOutbox;
    private RestrictedLocalAuditedSigningProtocolLockAdapter protocolLock;
    private SigningJournalEvent.SigningCommitted committedOperation;
    private List<SigningAuditEvent> events = List.of();
    private SigningProviderFailureException releasedFailure;
    private byte[] privateKeyBytes;
    private byte[] logicalJournalBytes;
    private Map<String, byte[]> journalBytes = Map.of();
    private byte[] outboxBytes;
    private int providerInvocations;
    private int journalCommitForces;
    private int auditMetadataForces;
    private int auditForces;
    private boolean protocolActive;
    private String configuredFailureReason;
    private final CountDownLatch providerEntered = new CountDownLatch(1);
    private final CountDownLatch providerMayReturn = new CountDownLatch(1);
    private ExecutorService signingExecutor;
    private Future<byte[]> pendingSigningCall;

    public KmsAuditedSigningFailureSteps(TrustedCallerContext trustedCallerContext) {
        this.trustedCallerContext = trustedCallerContext;
    }

    @Given("an accepted audited signContent operation has a durable KEY_SIGNING_INTENT")
    public void acceptedAuditedOperationIsPrepared() throws Exception {
        trustedCallerContext.supply(CALLER);
        Files.createDirectory(fixtureRoot);
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                new PlainFileKeyStoreConfiguration(
                        custodyDirectory,
                        true,
                        PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                        ProcessHandle.current().info().user().orElseThrow()),
                KEY_HANDLE::token,
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
        new GenerateKeyUseCase(
                        custody,
                        new RestrictedLocalKeyAuditOutboxAdapter(generationOutboxDirectory),
                        Clock.fixed(COMPLETED_AT.minusSeconds(1), ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        "acceptance-key-generator",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "definite-failure-key"));
        privateKeyBytes = Files.readAllBytes(custodyDirectory.resolve(KEY_HANDLE.token() + ".pk8"));

        byte[] encryptionKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] requestBindingKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        Arrays.fill(encryptionKey, (byte) 0x35);
        Arrays.fill(requestBindingKey, (byte) 0x6a);
        SigningResultJournalKeys keys = new SigningResultJournalKeys(
                "audited-failure-key-v1", encryptionKey, requestBindingKey);
        keyProvider = new FixedAcceptanceKeyProvider(keys);
        journal = new RestrictedLocalSigningResultJournalAdapter(
                journalDirectory, keyProvider, new ObservingJournalDurability());
        signingOutbox = new RestrictedLocalSigningAuditOutboxAdapter(
                signingOutboxDirectory, new ObservingAuditDurability());
        protocolLock = new RestrictedLocalAuditedSigningProtocolLockAdapter(
                protocolLockDirectory);

        protocolActive = true;
        signingExecutor = Executors.newSingleThreadExecutor();
        pendingSigningCall = signingExecutor.submit(() -> useCase(journal, signingOutbox).signContent(
                trustedCallerContext.requireCallerIdentity(),
                OPERATION_ID,
                KEY_HANDLE,
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                CONTENT));
        assertTrue(providerEntered.await(10, TimeUnit.SECONDS),
                "the coordinator did not reach the provider boundary");
        assertOrdered(
                "authorization-evaluated",
                "journal-reservation-durable",
                "key-signing-intent-durable",
                "provider-invoked");
        assertEquals(1, signingOutbox.readSigningCommitted().size());
        assertInstanceOf(SigningIntentAuditEvent.class,
                signingOutbox.readSigningCommitted().getFirst());
    }

    @Given("the signing provider will return the definite typed failure {string} without a signature result")
    public void providerWillReturnDefiniteFailure(String reason) {
        assertEquals(SigningProviderFailureException.REASON, reason);
        configuredFailureReason = reason;
    }

    @When("the signing provider is invoked")
    public void providerIsInvokedByCoordinator() throws IOException {
        providerMayReturn.countDown();
        ExecutionException providerFailure = assertThrows(
                ExecutionException.class, pendingSigningCall::get);
        releasedFailure = assertInstanceOf(
                SigningProviderFailureException.class, providerFailure.getCause());
        protocolOrder.add("failure-released");
        protocolActive = false;

        committedOperation = journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow();
        events = signingOutbox.readSigningCommitted();
        logicalJournalBytes = LogicalSigningJournalEvidence.allBytes(journal);
        journalBytes = LogicalSigningJournalEvidence.snapshot(journal);
        outboxBytes = Files.readAllBytes(signingOutbox.outboxPath());
    }

    @Then("the exact typed failure is durably committed in the encrypted signing-result journal")
    public void exactFailureIsCommitted() {
        SigningFailureResult failure = assertInstanceOf(
                SigningFailureResult.class, committedOperation.terminalResult());
        assertEquals(SigningFailureCode.SIGNING_PROVIDER_FAILURE, failure.code());
        assertEquals(releasedFailure.failureResult(), failure);
        assertEquals(failure, journal.committedResult(committedOperation.binding()));
        assertTrue(committedOperation.reservationCommitment().matches("[0-9a-f]{64}"));
        assertEquals(2, journalCommitForces);
    }

    @Then("exactly one durable KEY_SIGNING_FAILED event records FAILURE for the same SigningOperationId")
    public void exactlyOneFailureEventExists() {
        List<SigningFailureAuditEvent> failures = events.stream()
                .filter(SigningFailureAuditEvent.class::isInstance)
                .map(SigningFailureAuditEvent.class::cast)
                .toList();
        assertEquals(1, failures.size());
        SigningFailureAuditEvent failure = failures.getFirst();
        assertEquals(
                new SigningAuditEventId(OPERATION_ID, SigningAuditEventPhase.TERMINAL),
                failure.eventId());
        assertEquals(SigningAuditEventType.KEY_SIGNING_FAILED, failure.type());
        assertEquals(SigningTerminalOutcome.FAILURE, failure.outcome());
        assertEquals(committedOperation.terminalResultCommitment(),
                failure.terminalResultCommitment());
        assertEquals(committedOperation.binding().fingerprint(), failure.requestFingerprint());
        assertEquals(2, events.size());
        assertInstanceOf(SigningIntentAuditEvent.class, events.getFirst());
    }

    @Then("the failure result is committed before KEY_SIGNING_FAILED")
    public void failureResultPrecedesFailureAudit() {
        assertTrue(committedOperation.terminalResultCommitment().matches("[0-9a-f]{64}"));
        assertOrdered("terminal-result-durable", "key-signing-failed-durable");
        assertEquals(2, auditForces);
    }

    @Then("the typed failure is released only after KEY_SIGNING_FAILED is durably committed")
    public void typedFailureFollowsFailureAudit() {
        assertOrdered("key-signing-failed-durable", "failure-released");
        assertEquals(SigningProviderFailureException.REASON, releasedFailure.reason());
        assertEquals(SigningProviderFailureException.REASON, releasedFailure.getMessage());
        assertNull(releasedFailure.getCause());
    }

    @Then("no signature is stored or released")
    public void noSignatureIsStoredOrReleased() throws Exception {
        assertFalse(committedOperation.terminalResult()
                instanceof com.magrathea.trustengine.application.kms.signing.SigningSuccessResult);
        assertTrue(events.stream().noneMatch(event ->
                event.type() == SigningAuditEventType.KEY_USED_FOR_SIGN));
        for (byte[] store : List.of(logicalJournalBytes, outboxBytes)) {
            assertFalse(contains(store, CONTENT));
            assertFalse(contains(store, MessageDigest.getInstance("SHA-256").digest(CONTENT)));
            assertFalse(contains(store, privateKeyBytes));
            assertFalse(new String(store, StandardCharsets.ISO_8859_1)
                    .contains("provider-specific-message-fixture"));
        }
    }

    @Then("retry replays the same typed failure without another provider invocation")
    public void exactRetryReplaysFailureWithoutMutation() throws IOException {
        RestrictedLocalSigningResultJournalAdapter reopenedJournal =
                new RestrictedLocalSigningResultJournalAdapter(
                        journalDirectory, keyProvider, new ObservingJournalDurability());
        RestrictedLocalSigningAuditOutboxAdapter reopenedOutbox =
                new RestrictedLocalSigningAuditOutboxAdapter(
                        signingOutboxDirectory, new ObservingAuditDurability());
        int forcesBeforeRetry = journalCommitForces + auditForces;
        protocolActive = true;
        SigningProviderFailureException replayed = assertThrows(
                SigningProviderFailureException.class,
                () -> useCase(reopenedJournal, reopenedOutbox).signContent(
                        trustedCallerContext.requireCallerIdentity(),
                        OPERATION_ID,
                        KEY_HANDLE,
                        ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                        CONTENT));
        protocolActive = false;

        assertEquals(releasedFailure.failureResult(), replayed.failureResult());
        assertEquals(1, providerInvocations);
        assertEquals(forcesBeforeRetry, journalCommitForces + auditForces);
        LogicalSigningJournalEvidence.assertUnchanged(journalBytes, reopenedJournal);
        assertArrayEquals(outboxBytes, Files.readAllBytes(reopenedOutbox.outboxPath()));
        assertEquals(committedOperation,
                reopenedJournal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow());
        assertEquals(events, reopenedOutbox.readSigningCommitted());

        protocolActive = true;
        SigningOperationIdConflictException conflict;
        try {
            conflict = assertThrows(
                    SigningOperationIdConflictException.class,
                    () -> useCase(reopenedJournal, reopenedOutbox).signContent(
                            trustedCallerContext.requireCallerIdentity(),
                            OPERATION_ID,
                            KEY_HANDLE,
                            ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                            "conflicting-retry".getBytes(StandardCharsets.UTF_8)));
        } finally {
            protocolActive = false;
        }
        assertEquals(SigningOperationIdConflictException.REASON, conflict.reason());
        assertEquals(1, providerInvocations);
        assertEquals(forcesBeforeRetry, journalCommitForces + auditForces);
        LogicalSigningJournalEvidence.assertUnchanged(journalBytes, reopenedJournal);
        assertArrayEquals(outboxBytes, Files.readAllBytes(reopenedOutbox.outboxPath()));
        assertEquals(committedOperation,
                reopenedJournal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow());
        assertEquals(events, reopenedOutbox.readSigningCommitted());
        try (AuditedSigningProtocolLock.Lease ignored = protocolLock.acquire()) {
            assertTrue(Files.isRegularFile(
                    protocolLock.lockFilePath(), LinkOption.NOFOLLOW_LINKS));
        }
    }

    private AuditedSignContentUseCase useCase(
            RestrictedLocalSigningResultJournalAdapter resultJournal,
            RestrictedLocalSigningAuditOutboxAdapter auditOutbox) {
        ContentSigningProviderPort definiteFailureProvider = (handle, algorithm, content) -> {
            assertOrdered("key-signing-intent-durable");
            assertEquals(1, auditOutbox.readSigningCommitted().size());
            assertInstanceOf(SigningIntentAuditEvent.class,
                    auditOutbox.readSigningCommitted().getFirst());
            assertEquals(KEY_HANDLE, handle);
            assertEquals(ContentSigningAlgorithm.SHA_256_WITH_ECDSA, algorithm);
            assertArrayEquals(CONTENT, content);
            providerInvocations++;
            protocolOrder.add("provider-invoked");
            providerEntered.countDown();
            try {
                assertTrue(providerMayReturn.await(10, TimeUnit.SECONDS),
                        "the scenario did not release the definite provider result");
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Provider fixture interrupted", interrupted);
            }
            assertEquals(SigningProviderFailureException.REASON, configuredFailureReason);
            throw new SigningProviderFailureException();
        };
        return KmsAcceptanceUseCaseFactory.auditedSigning(
                (caller, handle) -> {
                    assertEquals(CALLER, caller);
                    assertEquals(KEY_HANDLE, handle);
                    protocolOrder.add("authorization-evaluated");
                },
                custody,
                keyProvider,
                resultJournal,
                auditOutbox,
                definiteFailureProvider,
                protocolLock,
                Clock.fixed(COMPLETED_AT, ZoneOffset.UTC));
    }

    private void assertOrdered(String... requiredEvents) {
        int previous = -1;
        for (String event : requiredEvents) {
            int current = protocolOrder.indexOf(event);
            assertTrue(current > previous,
                    "Expected " + event + " after index " + previous + ": " + protocolOrder);
            previous = current;
        }
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        if (needle.length == 0 || needle.length > haystack.length) {
            return false;
        }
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

    @After("@REQ-KMS-KEY-AUDIT-006")
    public void removeFixture() throws IOException {
        protocolActive = false;
        providerMayReturn.countDown();
        if (signingExecutor != null) {
            signingExecutor.shutdownNow();
        }
        if (Files.exists(fixtureRoot, LinkOption.NOFOLLOW_LINKS)) {
            try (var files = Files.walk(fixtureRoot)) {
                for (Path path : files.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }


    private final class ObservingJournalDurability
            implements SigningResultJournalDurability {
        private final FileChannelSigningResultJournalDurability delegate =
                new FileChannelSigningResultJournalDurability();

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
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
                auditForces++;
                protocolOrder.add(auditForces == 1
                        ? "key-signing-intent-durable"
                        : "key-signing-failed-durable");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }

    private record FixedAcceptanceKeyProvider(SigningResultJournalKeys keys)
            implements SigningResultJournalKeyProvider {
        @Override
        public SigningResultJournalKeys currentKeys() {
            return keys;
        }

        @Override
        public SigningResultJournalKeys keysFor(String keyIdentifier) {
            return keys.keyIdentifier().equals(keyIdentifier) ? keys : null;
        }
    }
}
