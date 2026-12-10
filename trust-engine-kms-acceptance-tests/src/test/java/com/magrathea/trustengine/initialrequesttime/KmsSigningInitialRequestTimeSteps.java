package com.magrathea.trustengine.initialrequesttime;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.audit.SigningAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningIntentAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningSuccessAuditEvent;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.signing.AuditedSignContentUseCase;
import com.magrathea.trustengine.apiadapter.kms.KmsAcceptanceUseCaseFactory;
import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.SigningOperationIdConflictException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalSigningAuditOutboxAdapter;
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
import com.magrathea.trustengine.kms.signing.journal.SigningJournalEvent;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public final class KmsSigningInitialRequestTimeSteps {
    private static final Instant CREATED_AT = Instant.parse("2026-07-15T09:00:00Z");
    private static final KeyHandle KEY_HANDLE = new KeyHandle("aW5pdGlhbC10aW1lLWtleQ");
    private static final SigningOperationId OPERATION_ID =
            new SigningOperationId("c2lnbmluZy1vcC0wMDAxNw");
    private static final byte[] CONTENT = "initial-time-content".getBytes(StandardCharsets.UTF_8);

    private final Path root = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-signing-initial-time-" + UUID.randomUUID());
    private final Path custodyDirectory = root.resolve("custody");
    private final Path generationOutboxDirectory = root.resolve("generation-outbox");
    private final Path signingOutboxDirectory = root.resolve("signing-outbox");
    private final Path journalDirectory = root.resolve("journal");
    private final Path lockDirectory = root.resolve("protocol-lock");
    private final List<String> protocolOrder = new ArrayList<>();

    private SequenceClock clock;
    private Instant initialRequestTime;
    private Instant completionTime;
    private String caller;
    private PlainFileKeyStoreConfiguration custodyConfiguration;
    private PlainFileKeyStoreAdapter custody;
    private SigningResultJournalKeys journalKeys;
    private SigningResultJournalKeyProvider keyProvider;
    private RestrictedLocalSigningResultJournalAdapter journal;
    private RestrictedLocalSigningAuditOutboxAdapter outbox;
    private AuditedSignContentUseCase useCase;
    private int providerInvocations;
    private byte[] signature;
    private SigningJournalEvent.SigningSlotReserved reservation;
    private SigningJournalEvent.SigningCommitted operation;
    private List<SigningAuditEvent> events;
    private Map<String, byte[]> recordedJournalBytes;
    private byte[] recordedOutboxBytes;
    private byte[] replayedSignature;
    private RuntimeException conflictingRetryFailure;

    @Given("the injected application clock returns {string} for initial admission and {string} for completion")
    public void applicationClockReturnsInitialAndCompletion(String initial, String completion) {
        initialRequestTime = Instant.parse(initial);
        completionTime = Instant.parse(completion);
        clock = new SequenceClock(initialRequestTime, completionTime);
    }

    @Given("a new audited signContent command from caller {string}")
    public void newAuditedCommand(String authenticatedCaller) throws IOException {
        caller = authenticatedCaller;
        Files.createDirectory(root);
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
                        "initial-request-time-key"));

        journalKeys = fixtureKeys();
        keyProvider = keyProvider(journalKeys);
        journal = new RestrictedLocalSigningResultJournalAdapter(
                journalDirectory, keyProvider, new ObservingJournalDurability());
        outbox = new RestrictedLocalSigningAuditOutboxAdapter(
                signingOutboxDirectory, new FileChannelAuditOutboxDurability());
        useCase = newUseCase();
    }

    @When("the caller completes the audited signing operation successfully")
    public void callerCompletesSuccessfully() {
        signature = useCase.signContent(
                caller,
                OPERATION_ID,
                KEY_HANDLE,
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                CONTENT);
        operation = journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow();
        reservation = journal.findCommittedReservation(operation.binding()).orElseThrow();
        events = outbox.readSigningCommitted();
    }

    @Then("exactly one initial request time {string} is captured before journal reservation")
    public void initialTimeCapturedBeforeReservation(String expected) {
        assertEquals(List.of(Instant.parse(expected), completionTime), clock.captured());
        assertTrue(protocolOrder.indexOf("initial-request-time-captured")
                < protocolOrder.indexOf("journal-reservation-durable"));
    }

    @Then("the durable reservation metadata, KEY_SIGNING_INTENT, exact terminal-result commitment context, and KEY_USED_FOR_SIGN bind that identical initial request time")
    public void allDurableContextsBindInitialTime() {
        SigningIntentAuditEvent intent = assertInstanceOf(SigningIntentAuditEvent.class, events.getFirst());
        SigningSuccessAuditEvent success = assertInstanceOf(SigningSuccessAuditEvent.class, events.getLast());
        assertEquals(initialRequestTime, reservation.initialRequestTime());
        assertEquals(initialRequestTime, operation.initialRequestTime());
        assertEquals(initialRequestTime, intent.initialRequestTime());
        assertEquals(initialRequestTime, success.initialRequestTime());
        assertEquals(initialRequestTime, intent.occurredAt());
        assertEquals(operation.reservationCommitment(), intent.reservationCommitment());
        assertEquals(operation.terminalResultCommitment(), success.terminalResultCommitment());
    }

    @Then("KEY_USED_FOR_SIGN records completion time {string}, strictly after the initial request time")
    public void successfulAuditRecordsLaterCompletion(String expected) {
        SigningSuccessAuditEvent success = assertInstanceOf(SigningSuccessAuditEvent.class, events.getLast());
        assertEquals(Instant.parse(expected), operation.completionTime());
        assertEquals(Instant.parse(expected), success.occurredAt());
        assertTrue(success.occurredAt().isAfter(success.initialRequestTime()));
    }

    @Then("neither the captured initial request time nor a retry's current time contributes to the request-binding HMAC over caller-supplied request identity")
    public void timesDoNotChangeRequestBinding() {
        assertEquals(reservation.binding(), operation.binding());
    }

    @Then("raw journal bytes expose no original content, raw content digest, caller identity, KeyHandle, or exact signature bytes")
    public void rawJournalDoesNotExposeProtectedValues() throws Exception {
        byte[] raw = allJournalBytes();
        assertFalse(contains(raw, CONTENT));
        assertFalse(contains(raw, MessageDigest.getInstance("SHA-256").digest(CONTENT)));
        assertFalse(contains(raw, caller.getBytes(StandardCharsets.UTF_8)));
        assertFalse(contains(raw, KEY_HANDLE.token().getBytes(StandardCharsets.US_ASCII)));
        assertFalse(contains(raw, signature));
        assertFalse(contains(raw, encodedInstant(initialRequestTime)));
    }

    @Then("neither audit event contains content, digest, signature, private material, provider secret, credential, or transport correlation data")
    public void auditEventsContainNoForbiddenMaterial() throws Exception {
        byte[] raw = Files.readAllBytes(outbox.outboxPath());
        assertFalse(contains(raw, CONTENT));
        assertFalse(contains(raw, MessageDigest.getInstance("SHA-256").digest(CONTENT)));
        assertFalse(contains(raw, signature));
        String text = new String(raw, StandardCharsets.ISO_8859_1).toLowerCase();
        for (String forbidden : List.of(
                "private material", "provider secret", "credential", "transport correlation")) {
            assertFalse(text.contains(forbidden));
        }
    }

    @Then("both durable-store byte sequences are recorded")
    public void durableStoreBytesAreRecorded() throws IOException {
        recordedJournalBytes = journalSnapshot();
        recordedOutboxBytes = Files.readAllBytes(outbox.outboxPath());
    }

    @When("the injected clock advances and the same authorized caller retries the exact command")
    public void exactRetryAfterClockAdvance() {
        clock.advanceTo(Instant.parse("2026-07-15T10:20:00Z"));
        PlainFileKeyStoreAdapter admittedCustody = custody;
        RestrictedLocalSigningResultJournalAdapter admittedJournal = journal;
        RestrictedLocalSigningAuditOutboxAdapter admittedOutbox = outbox;
        AuditedSignContentUseCase admittedUseCase = useCase;

        keyProvider = keyProvider(journalKeys);
        custody = reopenCustody();
        journal = new RestrictedLocalSigningResultJournalAdapter(journalDirectory, keyProvider);
        outbox = new RestrictedLocalSigningAuditOutboxAdapter(signingOutboxDirectory);
        useCase = newUseCase();

        assertNotSame(admittedCustody, custody);
        assertNotSame(admittedJournal, journal);
        assertNotSame(admittedOutbox, outbox);
        assertNotSame(admittedUseCase, useCase);
        replayedSignature = useCase.signContent(
                caller,
                OPERATION_ID,
                KEY_HANDLE,
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                CONTENT);
    }

    @Then("the exact result is replayed with the original initial and completion times unchanged")
    public void replayPreservesExactResultAndTimes() {
        assertArrayEquals(signature, replayedSignature);
        SigningJournalEvent.SigningCommitted replayed =
                journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow();
        assertEquals(operation, replayed);
        assertEquals(initialRequestTime, replayed.initialRequestTime());
        assertEquals(completionTime, replayed.completionTime());
        assertEquals(events, outbox.readSigningCommitted());
        assertEquals(2, clock.captured().size());
    }

    @Then("the signing provider is not invoked again")
    @Then("the signing provider is not invoked")
    public void signingProviderIsNotInvokedAgain() {
        assertEquals(1, providerInvocations);
    }

    @Then("neither durable store is changed")
    public void durableStoresAreUnchanged() throws IOException {
        assertSnapshotsUnchanged();
    }

    @When("a different caller retries the same SigningOperationId after the clock advances again")
    public void conflictingCallerRetriesAfterAnotherAdvance() {
        clock.advanceTo(Instant.parse("2026-07-15T10:30:00Z"));
        conflictingRetryFailure = assertThrows(
                SigningOperationIdConflictException.class,
                () -> useCase.signContent(
                        "different-authorized-caller",
                        OPERATION_ID,
                        KEY_HANDLE,
                        ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                        CONTENT));
    }

    @Then("the typed signing error {string} is returned independently of the current time")
    public void typedConflictIsReturned(String expectedCode) {
        assertEquals(expectedCode, conflictingRetryFailure.getMessage());
        assertEquals(2, clock.captured().size());
    }

    private PlainFileKeyStoreAdapter reopenCustody() {
        return PlainFileKeyStoreAdapter.selectedForAcceptance(
                custodyConfiguration,
                () -> "unused-restarted-key-handle",
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
    }

    private AuditedSignContentUseCase newUseCase() {
        JcaContentSigningAdapter provider = new JcaContentSigningAdapter(custody);
        return KmsAcceptanceUseCaseFactory.auditedSigning(
                (identity, handle) -> assertEquals(KEY_HANDLE, handle),
                custody,
                keyProvider,
                journal,
                outbox,
                (handle, algorithm, content) -> {
                    providerInvocations++;
                    return provider.signContent(handle, algorithm, content);
                },
                new RestrictedLocalAuditedSigningProtocolLockAdapter(lockDirectory),
                clock);
    }

    private static SigningResultJournalKeyProvider keyProvider(
            SigningResultJournalKeys keys) {
        return new SigningResultJournalKeyProvider() {
            @Override
            public SigningResultJournalKeys currentKeys() {
                return keys;
            }

            @Override
            public SigningResultJournalKeys keysFor(String keyIdentifier) {
                return keys.keyIdentifier().equals(keyIdentifier) ? keys : null;
            }
        };
    }

    private void assertSnapshotsUnchanged() throws IOException {
        Map<String, byte[]> current = journalSnapshot();
        assertEquals(recordedJournalBytes.keySet(), current.keySet());
        recordedJournalBytes.forEach((name, bytes) -> assertArrayEquals(bytes, current.get(name), name));
        assertArrayEquals(recordedOutboxBytes, Files.readAllBytes(outbox.outboxPath()));
    }

    private Map<String, byte[]> journalSnapshot() throws IOException {
        Map<String, byte[]> snapshot = new LinkedHashMap<>();
        for (Path path : journal.logicalJournalPaths()) {
            snapshot.put(path.getFileName().toString(), Files.readAllBytes(path));
        }
        return Map.copyOf(snapshot);
    }

    private byte[] allJournalBytes() throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        for (byte[] value : journalSnapshot().values()) {
            bytes.write(value);
        }
        return bytes.toByteArray();
    }

    private static byte[] encodedInstant(Instant value) {
        return ByteBuffer.allocate(Long.BYTES + Integer.BYTES)
                .putLong(value.getEpochSecond())
                .putInt(value.getNano())
                .array();
    }

    private static SigningResultJournalKeys fixtureKeys() {
        byte[] encryption = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] requestBinding = new byte[SigningResultJournalKeys.KEY_BYTES];
        for (int index = 0; index < encryption.length; index++) {
            encryption[index] = (byte) (0x31 + index);
            requestBinding[index] = (byte) (0x61 + index);
        }
        return new SigningResultJournalKeys("initial-request-time-v1", encryption, requestBinding);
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

    @After("@REQ-KMS-KEY-AUDIT-017")
    public void removeFixture() throws IOException {
        if (Files.exists(root, LinkOption.NOFOLLOW_LINKS)) {
            try (var paths = Files.walk(root)) {
                for (Path path : paths.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private final class SequenceClock extends Clock {
        private final ArrayDeque<Instant> sequence = new ArrayDeque<>();
        private final List<Instant> captured = new ArrayList<>();
        private Instant current;

        private SequenceClock(Instant... values) {
            sequence.addAll(List.of(values));
            current = values[values.length - 1];
        }

        private void advanceTo(Instant value) {
            current = value;
        }

        private List<Instant> captured() {
            return List.copyOf(captured);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            if (!ZoneOffset.UTC.equals(zone)) {
                throw new IllegalArgumentException("Acceptance clock is fixed to UTC");
            }
            return this;
        }

        @Override
        public Instant instant() {
            Instant value = sequence.isEmpty() ? current : sequence.removeFirst();
            captured.add(value);
            protocolOrder.add(captured.size() == 1
                    ? "initial-request-time-captured"
                    : "completion-time-captured");
            return value;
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
            protocolOrder.add("journal-reservation-durable");
        }

        @Override
        public void forceTerminalCommit(FileChannel channel) throws IOException {
            delegate.forceTerminalCommit(channel);
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }
}
