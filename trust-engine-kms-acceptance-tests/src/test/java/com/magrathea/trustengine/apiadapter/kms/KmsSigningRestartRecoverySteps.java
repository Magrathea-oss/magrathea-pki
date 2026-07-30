package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.magrathea.trustengine.application.kms.signing.AuditedSignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.AuditedSigningCheckpoint;
import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.ContentSigningProviderPort;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.signing.RecoverAuditedSigningUseCase;
import com.magrathea.trustengine.application.kms.audit.SigningAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningFailureAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningIntentAuditEvent;
import com.magrathea.trustengine.application.kms.signing.SigningOutcomeUncertainException;
import com.magrathea.trustengine.application.kms.signing.SigningProviderFailureException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.application.kms.audit.SigningSuccessAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningUncertainAuditEvent;
import com.magrathea.trustengine.apiadapter.kms.KmsKeyLifecycleCucumberConfiguration.AuditedSigningScenarioContext;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.FileChannelSigningResultJournalDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedLocalAuditedSigningProtocolLockAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalSigningAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.RestrictedLocalSigningResultJournalAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.SigningResultJournalDurability;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.signing.SigningFailureResult;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningSuccessResult;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import com.magrathea.trustengine.kms.signing.SigningUncertainResult;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

public class KmsSigningRestartRecoverySteps {
    private static final String CALLER = "certificate-service";
    private static final KeyHandle KEY_HANDLE = new KeyHandle("cmVzdGFydC1zaWduaW5nLWtleQ");
    private static final SigningOperationId OPERATION_ID =
            new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ");
    private static final byte[] CONTENT = "restart-safe-content".getBytes(StandardCharsets.UTF_8);
    private static final Instant REQUEST_TIME = Instant.parse("2026-02-04T05:06:07Z");
    private static final Instant RECOVERY_TIME = Instant.parse("2026-02-04T05:06:08Z");

    private final AuditedSigningScenarioContext auditedSigningScenarioContext;
    private final Path fixtureRoot = Path.of(
            System.getProperty("java.io.tmpdir"),
            "magrathea-signing-restart-" + UUID.randomUUID());
    private final Path custodyDirectory = fixtureRoot.resolve("custody");
    private final Path generationOutboxDirectory = fixtureRoot.resolve("generation-outbox");
    private final Path signingOutboxDirectory = fixtureRoot.resolve("signing-outbox");
    private final Path journalDirectory = fixtureRoot.resolve("result-journal");

    private PlainFileKeyStoreAdapter custody;
    private SigningResultJournalKeyProvider keyProvider;
    private RestrictedLocalSigningResultJournalAdapter journal;
    private RestrictedLocalSigningAuditOutboxAdapter outbox;
    private JcaContentSigningAdapter realProvider;
    private CrashWindow crashWindow;
    private String actualOutcome;
    private byte[] providerResult;
    private byte[] releasedSignature;
    private byte[] journalBeforeRecovery;
    private byte[] outboxBeforeRecovery;
    private Map<String, byte[]> journalFilesBeforeRecovery = Map.of();
    private Map<String, Object> journalFileIdentitiesBeforeRecovery = Map.of();
    private int providerInvocations;
    private int providerInvocationsBeforeRecovery;
    private int providerInvocationsAfterRecovery;
    private boolean initialResponseReleased;
    private Optional<SigningTerminalResult> recoveredResult = Optional.empty();

    public KmsSigningRestartRecoverySteps(
            AuditedSigningScenarioContext auditedSigningScenarioContext) {
        this.auditedSigningScenarioContext = auditedSigningScenarioContext;
    }

    @Given("^an audited signContent command has the same caller, KeyHandle, content, SHA_256_WITH_ECDSA, and SigningOperationId across retry$")
    public void exactAuditedCommandExistsAcrossRetry() throws IOException {
        auditedSigningScenarioContext.beginProviderObservation();
        Files.createDirectory(fixtureRoot);
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration,
                KEY_HANDLE::token,
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
        new GenerateKeyUseCase(
                        custody,
                        new RestrictedLocalKeyAuditOutboxAdapter(generationOutboxDirectory),
                        Clock.fixed(REQUEST_TIME, ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        "acceptance-key-generator",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "restart-recovery-signing-key"));

        byte[] encryptionKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] requestBindingKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        Arrays.fill(encryptionKey, (byte) 0x35);
        Arrays.fill(requestBindingKey, (byte) 0x6a);
        SigningResultJournalKeys keys = new SigningResultJournalKeys(
                "restart-recovery-journal-key-v1", encryptionKey, requestBindingKey);
        keyProvider = new SigningResultJournalKeyProvider() {
            @Override
            public SigningResultJournalKeys currentKeys() {
                return keys;
            }

            @Override
            public SigningResultJournalKeys keysFor(String keyIdentifier) {
                return keys.keyIdentifier().equals(keyIdentifier) ? keys : null;
            }
        };
        journal = new RestrictedLocalSigningResultJournalAdapter(journalDirectory, keyProvider);
        outbox = new RestrictedLocalSigningAuditOutboxAdapter(signingOutboxDirectory);
        realProvider = new JcaContentSigningAdapter(custody);
    }

    @When("^the KMS process stops (.+), both durable stores are reopened, and the exact command is retried$")
    public void processStopsStoresReopenAndCommandRetries(String window) throws IOException {
        crashWindow = CrashWindow.fromFeatureText(window);
        if (crashWindow == CrashWindow.TORN_SUCCESS_RESULT_WRITE) {
            journal = new RestrictedLocalSigningResultJournalAdapter(
                    journalDirectory, keyProvider, new TornPrimaryTerminalWriteDurability());
        }
        ContentSigningProviderPort crashableProvider = (keyHandle, algorithm, content) -> {
            assertEquals(1L, outbox.readSigningCommitted().stream()
                    .filter(SigningIntentAuditEvent.class::isInstance)
                    .count(), "provider entry requires one durable intent");
            providerInvocations++;
            auditedSigningScenarioContext.providerInvoked();
            if (crashWindow == CrashWindow.FAILURE_RESULT_BEFORE_AUDIT) {
                throw new SigningProviderFailureException();
            }
            byte[] exactResult = realProvider.signContent(keyHandle, algorithm, content);
            providerResult = exactResult.clone();
            if (crashWindow == CrashWindow.DURING_PROVIDER) {
                throw new SimulatedProcessStop();
            }
            return exactResult;
        };
        AuditedSignContentUseCase initialCoordinator = coordinator(
                journal,
                outbox,
                crashableProvider,
                checkpoint -> {
                    if (crashWindow.stopsAt(checkpoint)) {
                        throw new SimulatedProcessStop();
                    }
                });
        try {
            releasedSignature = invoke(initialCoordinator);
            initialResponseReleased = true;
            fail("The selected crash window did not stop the initial process");
        } catch (SimulatedProcessStop expected) {
            initialResponseReleased = false;
            releasedSignature = null;
        }

        journalBeforeRecovery = Files.readAllBytes(journal.journalPath());
        journalFilesBeforeRecovery = journalSnapshot(journal);
        journalFileIdentitiesBeforeRecovery = journalFileIdentities(journal);
        if (crashWindow != CrashWindow.BEFORE_RESERVATION) {
            assertEquals(5, journalFilesBeforeRecovery.size(),
                    "a committed reservation must own reservation and terminal slot pairs");
            assertEquals(4L, journalFilesBeforeRecovery.entrySet().stream()
                    .filter(entry -> !entry.getKey().equals(
                            RestrictedLocalSigningResultJournalAdapter.FILE_NAME))
                    .filter(entry -> entry.getValue().length
                            == RestrictedLocalSigningResultJournalAdapter.SEGMENT_SLOT_BYTES)
                    .count(), "all fixed reservation and terminal slots must be physically established");
        }
        outboxBeforeRecovery = Files.readAllBytes(outbox.outboxPath());
        journal = new RestrictedLocalSigningResultJournalAdapter(journalDirectory, keyProvider);
        outbox = new RestrictedLocalSigningAuditOutboxAdapter(signingOutboxDirectory);

        RecoverAuditedSigningUseCase recovery = new RecoverAuditedSigningUseCase(
                this::authorize,
                custody,
                keyProvider,
                journal,
                outbox,
                new RestrictedLocalAuditedSigningProtocolLockAdapter(
                        journalDirectory.resolveSibling("signing-journal-lock")),
                Clock.fixed(RECOVERY_TIME, ZoneOffset.UTC));
        providerInvocationsBeforeRecovery = providerInvocations;
        recoveredResult = recovery.recover(
                CALLER,
                OPERATION_ID,
                KEY_HANDLE,
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                CONTENT);
        providerInvocationsAfterRecovery = providerInvocations;

        if (recoveredResult.isEmpty()) {
            releasedSignature = invoke(coordinator(
                    journal,
                    outbox,
                    crashableProvider,
                    checkpoint -> { }));
            actualOutcome = "the exact successful result";
        } else if (recoveredResult.orElseThrow() instanceof SigningSuccessResult success) {
            releasedSignature = success.derSignature();
            actualOutcome = crashWindow == CrashWindow.TERMINAL_AUDIT_BEFORE_RESPONSE
                    ? "the exact committed terminal result"
                    : "the exact successful result";
        } else if (recoveredResult.orElseThrow() instanceof SigningFailureResult) {
            releasedSignature = null;
            actualOutcome = "the exact typed provider failure";
        } else if (recoveredResult.orElseThrow() instanceof SigningUncertainResult) {
            byte[] journalAfterRecovery = Files.readAllBytes(journal.journalPath());
            byte[] outboxAfterRecovery = Files.readAllBytes(outbox.outboxPath());
            Map<String, byte[]> journalFilesAfterRecovery = journalSnapshot(journal);
            assertThrows(SigningOutcomeUncertainException.class, () -> invoke(coordinator(
                    journal,
                    outbox,
                    (keyHandle, algorithm, content) -> {
                        providerInvocations++;
                        auditedSigningScenarioContext.providerInvoked();
                        throw new AssertionError("an uncertain retry must not invoke the provider");
                    },
                    checkpoint -> { })));
            assertArrayEquals(journalAfterRecovery, Files.readAllBytes(journal.journalPath()));
            assertJournalSnapshotEquals(journalFilesAfterRecovery, journalSnapshot(journal));
            assertArrayEquals(outboxAfterRecovery, Files.readAllBytes(outbox.outboxPath()));
            if (crashWindow == CrashWindow.TORN_SUCCESS_RESULT_WRITE) {
                assertTornPrimaryWasPreserved(journalFilesAfterRecovery);
            }
            releasedSignature = null;
            actualOutcome = "SIGNING_OUTCOME_UNCERTAIN";
        } else {
            fail("Unsupported recovered signing result");
        }
    }

    @Then("^recovery returns (.+)$")
    public void recoveryReturns(String expectedOutcome) {
        assertEquals(expectedOutcome, actualOutcome);
        if (actualOutcome.equals("SIGNING_OUTCOME_UNCERTAIN")) {
            assertInstanceOf(SigningUncertainResult.class, recoveredResult.orElseThrow());
        }
        if (actualOutcome.equals("the exact typed provider failure")) {
            assertInstanceOf(SigningFailureResult.class, recoveredResult.orElseThrow());
        }
        if (actualOutcome.contains("successful") || actualOutcome.contains("committed")) {
            assertNotNull(releasedSignature);
            assertArrayEquals(providerResult, releasedSignature);
        }
    }

    @Then("the total number of signing-provider invocations is {int}")
    public void totalProviderInvocationsIs(int expectedInvocations) {
        assertEquals(
                expectedInvocations,
                auditedSigningScenarioContext.requireProviderInvocations());
    }

    @Then("restart recovery performs no signing-provider invocation")
    public void restartRecoveryPerformsNoProviderInvocation() {
        assertEquals(providerInvocationsBeforeRecovery, providerInvocationsAfterRecovery);
    }

    @Then("exactly one terminal result and one matching terminal audit event exist whenever recovery reports a terminal outcome")
    public void exactlyOneMatchingTerminalResultAndAuditExist() throws IOException {
        var committed = journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow();
        List<SigningAuditEvent> events = outbox.readSigningCommitted();
        assertEquals(2, events.size());
        assertEquals(1L, events.stream().filter(SigningIntentAuditEvent.class::isInstance).count());
        List<SigningAuditEvent> terminalEvents = events.stream()
                .filter(event -> !(event instanceof SigningIntentAuditEvent))
                .toList();
        assertEquals(1, terminalEvents.size());
        SigningAuditEvent terminal = terminalEvents.getFirst();
        String eventCommitment;
        if (committed.terminalResult() instanceof SigningSuccessResult) {
            eventCommitment = assertInstanceOf(
                    SigningSuccessAuditEvent.class, terminal).terminalResultCommitment();
        } else if (committed.terminalResult() instanceof SigningFailureResult) {
            eventCommitment = assertInstanceOf(
                    SigningFailureAuditEvent.class, terminal).terminalResultCommitment();
        } else {
            eventCommitment = assertInstanceOf(
                    SigningUncertainAuditEvent.class, terminal).terminalResultCommitment();
        }
        assertEquals(committed.terminalResultCommitment(), eventCommitment);

        RestrictedLocalSigningResultJournalAdapter secondJournalReopen =
                new RestrictedLocalSigningResultJournalAdapter(journalDirectory, keyProvider);
        RestrictedLocalSigningAuditOutboxAdapter secondOutboxReopen =
                new RestrictedLocalSigningAuditOutboxAdapter(signingOutboxDirectory);
        assertEquals(committed,
                secondJournalReopen.findCommittedAuditedOperation(OPERATION_ID).orElseThrow());
        assertEquals(events, secondOutboxReopen.readSigningCommitted());

        if (crashWindow == CrashWindow.SUCCESS_RESULT_BEFORE_AUDIT
                || crashWindow == CrashWindow.FAILURE_RESULT_BEFORE_AUDIT
                || crashWindow == CrashWindow.TERMINAL_AUDIT_BEFORE_RESPONSE) {
            assertArrayEquals(journalBeforeRecovery, Files.readAllBytes(journal.journalPath()),
                    "recovery must not replace an exact durable terminal result");
        }
        if (crashWindow == CrashWindow.TERMINAL_AUDIT_BEFORE_RESPONSE) {
            assertArrayEquals(outboxBeforeRecovery, Files.readAllBytes(outbox.outboxPath()),
                    "exact terminal replay must not mutate the outbox");
        }
    }

    @Then("no signature is released unless the successful terminal result and KEY_USED_FOR_SIGN are both durable")
    public void signatureReleaseRequiresSuccessfulResultAndAudit() {
        assertFalse(initialResponseReleased, "a crash-window response must never be released");
        if (releasedSignature == null) {
            assertNull(releasedSignature);
            return;
        }
        var committed = journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow();
        assertArrayEquals(
                releasedSignature,
                assertInstanceOf(SigningSuccessResult.class, committed.terminalResult())
                        .derSignature());
        assertEquals(1L, outbox.readSigningCommitted().stream()
                .filter(SigningSuccessAuditEvent.class::isInstance)
                .count());
    }

    private AuditedSignContentUseCase coordinator(
            RestrictedLocalSigningResultJournalAdapter selectedJournal,
            RestrictedLocalSigningAuditOutboxAdapter selectedOutbox,
            ContentSigningProviderPort provider,
            com.magrathea.trustengine.application.kms.signing.AuditedSigningCheckpointPort checkpoint) {
        return new AuditedSignContentUseCase(
                this::authorize,
                custody,
                keyProvider,
                selectedJournal,
                selectedOutbox,
                provider,
                new RestrictedLocalAuditedSigningProtocolLockAdapter(
                        journalDirectory.resolveSibling("signing-journal-lock")),
                Clock.fixed(REQUEST_TIME, ZoneOffset.UTC),
                checkpoint);
    }

    private void authorize(String caller, KeyHandle keyHandle) {
        assertEquals(CALLER, caller);
        assertEquals(KEY_HANDLE, keyHandle);
    }

    private void assertTornPrimaryWasPreserved(Map<String, byte[]> afterRecovery)
            throws IOException {
        assertEquals(journalFilesBeforeRecovery.keySet(), afterRecovery.keySet(),
                "recovery must not add, remove, or replace pre-reserved segment files");
        assertEquals(journalFileIdentitiesBeforeRecovery, journalFileIdentities(journal),
                "recovery must preserve every physical file identity");
        String primary = journalFilesBeforeRecovery.keySet().stream()
                .filter(name -> name.endsWith(
                        RestrictedLocalSigningResultJournalAdapter.PRIMARY_SEGMENT_SUFFIX)
                        && !name.endsWith(
                                RestrictedLocalSigningResultJournalAdapter.PRIMARY_RESERVATION_SUFFIX))
                .findFirst()
                .orElseThrow();
        String recovery = journalFilesBeforeRecovery.keySet().stream()
                .filter(name -> name.endsWith(
                        RestrictedLocalSigningResultJournalAdapter.RECOVERY_SEGMENT_SUFFIX)
                        && !name.endsWith(
                                RestrictedLocalSigningResultJournalAdapter.RECOVERY_RESERVATION_SUFFIX))
                .findFirst()
                .orElseThrow();
        assertArrayEquals(journalFilesBeforeRecovery.get(primary), afterRecovery.get(primary),
                "torn primary evidence must never be truncated, replaced, or rewritten");
        assertFalse(Arrays.equals(
                        journalFilesBeforeRecovery.get(recovery), afterRecovery.get(recovery)),
                "uncertainty must commit only into the pre-reserved recovery slot");
        assertArrayEquals(
                journalFilesBeforeRecovery.get(
                        RestrictedLocalSigningResultJournalAdapter.FILE_NAME),
                afterRecovery.get(RestrictedLocalSigningResultJournalAdapter.FILE_NAME),
                "recovery must not rewrite the committed reservation journal");
    }

    private static Map<String, byte[]> journalSnapshot(
            RestrictedLocalSigningResultJournalAdapter selectedJournal) throws IOException {
        Map<String, byte[]> snapshot = new LinkedHashMap<>();
        for (Path path : selectedJournal.logicalJournalPaths()) {
            snapshot.put(path.getFileName().toString(), Files.readAllBytes(path));
        }
        return Map.copyOf(snapshot);
    }

    private static Map<String, Object> journalFileIdentities(
            RestrictedLocalSigningResultJournalAdapter selectedJournal) throws IOException {
        Map<String, Object> identities = new LinkedHashMap<>();
        for (Path path : selectedJournal.logicalJournalPaths()) {
            identities.put(
                    path.getFileName().toString(),
                    Files.readAttributes(
                                    path,
                                    java.nio.file.attribute.BasicFileAttributes.class,
                                    LinkOption.NOFOLLOW_LINKS)
                            .fileKey());
        }
        return Map.copyOf(identities);
    }

    private static void assertJournalSnapshotEquals(
            Map<String, byte[]> expected,
            Map<String, byte[]> actual) {
        assertEquals(expected.keySet(), actual.keySet());
        expected.forEach((name, bytes) -> assertArrayEquals(bytes, actual.get(name), name));
    }

    private static byte[] invoke(AuditedSignContentUseCase coordinator) {
        return coordinator.signContent(
                CALLER,
                OPERATION_ID,
                KEY_HANDLE,
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                CONTENT);
    }

    @After("@REQ-KMS-KEY-AUDIT-007")
    public void removeFixture() throws IOException {
        if (Files.exists(fixtureRoot, LinkOption.NOFOLLOW_LINKS)) {
            try (var files = Files.walk(fixtureRoot)) {
                for (Path path : files.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private enum CrashWindow {
        BEFORE_RESERVATION(
                "before the journal reservation is durably committed",
                AuditedSigningCheckpoint.BEFORE_RESERVATION_COMMIT),
        RESERVATION_BEFORE_INTENT(
                "after journal reservation and before audit intent commit",
                AuditedSigningCheckpoint.AFTER_RESERVATION_COMMIT),
        INTENT_BEFORE_PROVIDER(
                "after audit intent commit and before provider entry",
                AuditedSigningCheckpoint.AFTER_INTENT_COMMIT_BEFORE_PROVIDER),
        DURING_PROVIDER(
                "during provider execution before terminal-result commit",
                null),
        PROVIDER_SUCCESS_BEFORE_RESULT(
                "after provider success and before successful-result commit",
                AuditedSigningCheckpoint.AFTER_PROVIDER_SUCCESS_BEFORE_RESULT_COMMIT),
        TORN_SUCCESS_RESULT_WRITE(
                "during a torn successful-result write after durable intent",
                null),
        SUCCESS_RESULT_BEFORE_AUDIT(
                "after successful-result commit and before KEY_USED_FOR_SIGN",
                AuditedSigningCheckpoint.AFTER_SUCCESS_RESULT_COMMIT_BEFORE_AUDIT),
        FAILURE_RESULT_BEFORE_AUDIT(
                "after failure-result commit and before KEY_SIGNING_FAILED",
                AuditedSigningCheckpoint.AFTER_FAILURE_RESULT_COMMIT_BEFORE_AUDIT),
        TERMINAL_AUDIT_BEFORE_RESPONSE(
                "after terminal audit commit and before response delivery",
                AuditedSigningCheckpoint.AFTER_TERMINAL_AUDIT_COMMIT_BEFORE_RELEASE);

        private final String featureText;
        private final AuditedSigningCheckpoint checkpoint;

        CrashWindow(String featureText, AuditedSigningCheckpoint checkpoint) {
            this.featureText = featureText;
            this.checkpoint = checkpoint;
        }

        boolean stopsAt(AuditedSigningCheckpoint reached) {
            return checkpoint == reached;
        }

        static CrashWindow fromFeatureText(String featureText) {
            return Arrays.stream(values())
                    .filter(window -> window.featureText.equals(featureText))
                    .findFirst()
                    .orElseThrow(() -> new IllegalArgumentException(
                            "Unsupported signing crash window: " + featureText));
        }
    }

    private static final class TornPrimaryTerminalWriteDurability
            implements SigningResultJournalDurability {
        private final FileChannelSigningResultJournalDurability delegate =
                new FileChannelSigningResultJournalDurability();

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }

        @Override
        public void writeReservedTerminal(
                FileChannel channel,
                ByteBuffer encryptedFrame,
                long trailerPosition,
                ByteBuffer commitTrailer) throws IOException {
            int tornBytes = Math.max(Integer.BYTES + 1, encryptedFrame.remaining() / 2);
            ByteBuffer incomplete = encryptedFrame.slice();
            incomplete.limit(tornBytes);
            while (incomplete.hasRemaining()) {
                channel.write(incomplete);
            }
            delegate.forceFile(channel);
            throw new SimulatedProcessStop();
        }
    }

    private static final class SimulatedProcessStop extends RuntimeException {
    }
}
