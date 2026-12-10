package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.magrathea.trustengine.application.kms.signing.AuditedSignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.signing.RecoverAuditedSigningUseCase;
import com.magrathea.trustengine.application.kms.audit.SigningAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningIntentAuditEvent;
import com.magrathea.trustengine.application.kms.signing.SigningOutcomeUncertainException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.application.kms.audit.SigningSuccessAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningUncertainAuditEvent;
import com.magrathea.trustengine.apiadapter.kms.KmsKeyLifecycleCucumberConfiguration.AuditedSigningScenarioContext;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalSigningAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.FileChannelSigningResultJournalDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedLocalAuditedSigningProtocolLockAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedLocalSigningResultJournalAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.SigningResultJournalDurability;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.application.kms.signing.SigningSuccessResult;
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

public final class KmsSigningJournalForceOutcomeSteps {
    private static final String CALLER = "certificate-service";
    private static final KeyHandle KEY_HANDLE = new KeyHandle("Zm9yY2Utb3V0Y29tZS1rZXk");
    private static final SigningOperationId OPERATION_ID =
            new SigningOperationId("Zm9yY2Utb3V0Y29tZS1vcA");
    private static final byte[] CONTENT = "force-outcome-content".getBytes(StandardCharsets.UTF_8);
    private static final Instant INITIAL_TIME = Instant.parse("2026-02-04T06:07:08Z");
    private static final Instant RECOVERY_TIME = Instant.parse("2026-02-04T06:07:09Z");

    private final AuditedSigningScenarioContext context;
    private final Path fixtureRoot = Path.of(
            System.getProperty("java.io.tmpdir"),
            "magrathea-signing-force-outcome-" + UUID.randomUUID());
    private final Path custodyDirectory = fixtureRoot.resolve("custody");
    private final Path generationOutboxDirectory = fixtureRoot.resolve("generation-outbox");
    private final Path signingOutboxDirectory = fixtureRoot.resolve("signing-outbox");
    private final Path journalDirectory = fixtureRoot.resolve("result-journal");

    private PlainFileKeyStoreAdapter custody;
    private SigningResultJournalKeyProvider keyProvider;
    private RestrictedLocalSigningResultJournalAdapter journal;
    private RestrictedLocalSigningAuditOutboxAdapter outbox;
    private JcaContentSigningAdapter provider;
    private WriteOutcome writeOutcome;
    private byte[] exactProviderResult;
    private byte[] retrySignature;
    private RuntimeException retryFailure;
    private boolean initialResponseReleased;
    private int providerInvocations;
    private int providerInvocationsBeforeRecovery;
    private int providerInvocationsAfterRecovery;
    private int reservationForcesAfterScan;
    private int terminalForcesAfterScan;
    private Optional<SigningTerminalResult> recovered = Optional.empty();
    private Map<String, byte[]> beforeRecoveryBytes = Map.of();
    private Map<String, Object> beforeRecoveryIdentities = Map.of();
    private Map<String, byte[]> afterRetryBytes = Map.of();
    private Map<String, Object> afterRetryIdentities = Map.of();
    private String preservedEvidenceName;

    public KmsSigningJournalForceOutcomeSteps(AuditedSigningScenarioContext context) {
        this.context = context;
    }

    @Given("one exact audited signContent command whose provider returns one exact DER-encoded ECDSA-Sig-Value")
    public void exactAuditedCommand() throws IOException {
        context.beginProviderObservation();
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
                        Clock.fixed(INITIAL_TIME, ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        "acceptance-key-generator",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "force-outcome-signing-key"));

        byte[] encryptionKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] requestBindingKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        Arrays.fill(encryptionKey, (byte) 0x46);
        Arrays.fill(requestBindingKey, (byte) 0x71);
        SigningResultJournalKeys keys = new SigningResultJournalKeys(
                "force-outcome-journal-key-v1", encryptionKey, requestBindingKey);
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
        provider = new JcaContentSigningAdapter(custody);
    }

    @Given("^the process stops after (.+)$")
    public void processStopsAfter(String featureText) throws IOException {
        writeOutcome = WriteOutcome.fromFeatureText(featureText);
        journal = new RestrictedLocalSigningResultJournalAdapter(
                journalDirectory, keyProvider, writeOutcome.durability());
        try {
            retrySignature = invoke(coordinator(journal, outbox, INITIAL_TIME));
            initialResponseReleased = true;
            fail("The selected journal write outcome did not stop the process");
        } catch (SimulatedProcessStop expected) {
            initialResponseReleased = false;
            retrySignature = null;
        } catch (RuntimeException expectedAdapterFailure) {
            assertNotNull(expectedAdapterFailure.getCause(),
                    "fault injection must cross the real journal adapter boundary");
            initialResponseReleased = false;
            retrySignature = null;
        }
        beforeRecoveryBytes = snapshot(journalDirectory);
        beforeRecoveryIdentities = identities(journalDirectory);
        assertEquals(8, beforeRecoveryBytes.get(
                        RestrictedLocalSigningResultJournalAdapter.FILE_NAME).length,
                "new reservations must not use an append-log tail");
        preservedEvidenceName = selectPreservedEvidence(beforeRecoveryBytes.keySet());
    }

    @Given("^immediately before restart (.+)$")
    public void immediatelyBeforeRestart(String expectedState) {
        assertEquals(writeOutcome.providerInvocations(), providerInvocations);
        assertTrue(expectedState.contains("provider has been invoked " + providerInvocations));
        long intents = outbox.readSigningCommitted().stream()
                .filter(SigningIntentAuditEvent.class::isInstance)
                .count();
        assertEquals(writeOutcome.hasDurableIntent() ? 1L : 0L, intents);
        assertTrue(beforeRecoveryBytes.containsKey(preservedEvidenceName));
    }

    @Given("no terminal audit event is durable and no response has been released")
    public void noTerminalAuditOrResponse() {
        assertFalse(initialResponseReleased);
        assertEquals(0L, outbox.readSigningCommitted().stream()
                .filter(event -> !(event instanceof SigningIntentAuditEvent))
                .count());
    }

    @When("both durable stores are reopened and the exact command is retried")
    public void storesReopenAndExactCommandRetries() throws IOException {
        RecordingDurability recoveryDurability = new RecordingDurability();
        journal = new RestrictedLocalSigningResultJournalAdapter(
                journalDirectory, keyProvider, recoveryDurability);
        outbox = new RestrictedLocalSigningAuditOutboxAdapter(signingOutboxDirectory);
        providerInvocationsBeforeRecovery = providerInvocations;
        recovered = KmsAcceptanceUseCaseFactory.recovery(
                        this::authorize,
                        custody,
                        keyProvider,
                        journal,
                        outbox,
                        protocolLock(),
                        Clock.fixed(RECOVERY_TIME, ZoneOffset.UTC))
                .recover(
                        CALLER,
                        OPERATION_ID,
                        KEY_HANDLE,
                        ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                        CONTENT);
        providerInvocationsAfterRecovery = providerInvocations;
        reservationForcesAfterScan = recoveryDurability.reservationForces;
        terminalForcesAfterScan = recoveryDurability.terminalForces;

        retryFailure = null;
        retrySignature = null;
        try {
            retrySignature = invoke(coordinator(journal, outbox, RECOVERY_TIME));
        } catch (SigningOutcomeUncertainException uncertain) {
            retryFailure = uncertain;
        }
        afterRetryBytes = snapshot(journalDirectory);
        afterRetryIdentities = identities(journalDirectory);
    }

    @Then("^recovery ((?:establishes|uses|validates|preserves).+)$")
    public void recoveryDisposition(String expectedDisposition) {
        switch (writeOutcome) {
            case COMPLETE_RESERVATION_FORCE_FAILURE -> {
                assertTrue(recovered.isEmpty());
                assertTrue(reservationForcesAfterScan >= 1,
                        "restart must re-force the unchanged complete reservation");
            }
            case TORN_RESERVATION -> {
                assertTrue(recovered.isEmpty());
                assertTrue(expectedDisposition.contains("preserve the torn evidence"));
            }
            case COMPLETE_TERMINAL_FORCE_FAILURE -> {
                assertInstanceOf(SigningSuccessResult.class, recovered.orElseThrow());
                assertTrue(terminalForcesAfterScan >= 1,
                        "restart must re-force the unchanged complete terminal result");
            }
            case TORN_TERMINAL -> {
                assertInstanceOf(SigningUncertainResult.class, recovered.orElseThrow());
                assertTrue(expectedDisposition.contains("pre-reserved recovery capacity"));
            }
        }
    }

    @Then("recovery scanning and durability establishment invoke no signing provider")
    public void recoveryNeverInvokesProvider() {
        assertEquals(providerInvocationsBeforeRecovery, providerInvocationsAfterRecovery);
    }

    @Then("^the pre-intent exact-command continuation invokes the provider once after KEY_SIGNING_INTENT is durable$")
    public void preIntentContinuationInvokesProviderOnce() {
        assertFalse(writeOutcome.hasDurableIntent());
        assertEquals(1, providerInvocations);
        assertEquals(1L, outbox.readSigningCommitted().stream()
                .filter(SigningIntentAuditEvent.class::isInstance)
                .count());
    }

    @Then("neither recovery nor retry invokes the provider")
    public void recoveryAndRetryDoNotInvokeProvider() {
        assertTrue(writeOutcome.hasDurableIntent());
        assertEquals(1, providerInvocations);
    }

    @Then("^the exact retry returns (.+)$")
    public void exactRetryReturns(String expectedOutcome) {
        if (expectedOutcome.equals("SIGNING_OUTCOME_UNCERTAIN and no signature")) {
            assertInstanceOf(SigningOutcomeUncertainException.class, retryFailure);
            assertTrue(retrySignature == null);
            return;
        }
        assertTrue(expectedOutcome.startsWith("the exact signature"));
        assertNotNull(retrySignature);
        assertArrayEquals(exactProviderResult, retrySignature);
        assertTrue(retryFailure == null);
        assertEquals(1L, outbox.readSigningCommitted().stream()
                .filter(SigningSuccessAuditEvent.class::isInstance)
                .count(), "no signature may be returned before matching audit is durable");
    }

    @Then("no possibly durable result-journal bytes are truncated, deleted, replaced, or rewritten")
    public void possiblyDurableBytesArePreserved() {
        assertTrue(afterRetryBytes.keySet().containsAll(beforeRecoveryBytes.keySet()),
                "recovery must not delete any journal file");
        beforeRecoveryIdentities.forEach((name, identity) ->
                assertEquals(identity, afterRetryIdentities.get(name), name + " identity"));
        assertArrayEquals(
                beforeRecoveryBytes.get(preservedEvidenceName),
                afterRetryBytes.get(preservedEvidenceName),
                preservedEvidenceName + " possibly durable evidence");
        assertArrayEquals(
                beforeRecoveryBytes.get(RestrictedLocalSigningResultJournalAdapter.FILE_NAME),
                afterRetryBytes.get(RestrictedLocalSigningResultJournalAdapter.FILE_NAME),
                "the bounded journal header must not acquire an append tail");
    }

    @Then("^the only committed terminal result is (.+)$")
    public void onlyCommittedTerminalResult(String expectedResult) {
        var committed = journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow();
        assertEquals(INITIAL_TIME, committed.initialRequestTime());
        if (expectedResult.equals("SIGNING_OUTCOME_UNCERTAIN")) {
            assertInstanceOf(SigningUncertainResult.class, committed.terminalResult());
        } else {
            SigningSuccessResult success = assertInstanceOf(
                    SigningSuccessResult.class, committed.terminalResult());
            assertArrayEquals(exactProviderResult, success.derSignature());
        }
    }

    @Then("^the only terminal audit event is (.+), committed after and matching that exact terminal result$")
    public void onlyMatchingTerminalAudit(String expectedAudit) {
        var committed = journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow();
        List<SigningAuditEvent> terminalEvents = outbox.readSigningCommitted().stream()
                .filter(event -> !(event instanceof SigningIntentAuditEvent))
                .toList();
        assertEquals(1, terminalEvents.size());
        assertEquals(INITIAL_TIME, terminalEvents.getFirst().initialRequestTime());
        if (expectedAudit.contains("KEY_SIGNING_OUTCOME_UNCERTAIN")) {
            SigningUncertainAuditEvent uncertain = assertInstanceOf(
                    SigningUncertainAuditEvent.class, terminalEvents.getFirst());
            assertEquals(committed.terminalResultCommitment(),
                    uncertain.terminalResultCommitment());
        } else {
            SigningSuccessAuditEvent success = assertInstanceOf(
                    SigningSuccessAuditEvent.class, terminalEvents.getFirst());
            assertEquals(committed.terminalResultCommitment(),
                    success.terminalResultCommitment());
        }
    }

    private AuditedSignContentUseCase coordinator(
            RestrictedLocalSigningResultJournalAdapter selectedJournal,
            RestrictedLocalSigningAuditOutboxAdapter selectedOutbox,
            Instant currentTime) {
        return KmsAcceptanceUseCaseFactory.auditedSigning(
                this::authorize,
                custody,
                keyProvider,
                selectedJournal,
                selectedOutbox,
                (keyHandle, algorithm, content) -> {
                    assertEquals(1L, selectedOutbox.readSigningCommitted().stream()
                            .filter(SigningIntentAuditEvent.class::isInstance)
                            .count(), "provider entry requires durable intent");
                    providerInvocations++;
                    context.providerInvoked();
                    exactProviderResult = provider.signContent(keyHandle, algorithm, content);
                    return exactProviderResult.clone();
                },
                protocolLock(),
                Clock.fixed(currentTime, ZoneOffset.UTC));
    }

    private RestrictedLocalAuditedSigningProtocolLockAdapter protocolLock() {
        return new RestrictedLocalAuditedSigningProtocolLockAdapter(
                journalDirectory.resolveSibling("signing-journal-lock"));
    }

    private void authorize(String caller, KeyHandle keyHandle) {
        assertEquals(CALLER, caller);
        assertEquals(KEY_HANDLE, keyHandle);
    }

    private static byte[] invoke(AuditedSignContentUseCase useCase) {
        return useCase.signContent(
                CALLER,
                OPERATION_ID,
                KEY_HANDLE,
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                CONTENT);
    }

    private String selectPreservedEvidence(Set<String> names) {
        String suffix = switch (writeOutcome) {
            case COMPLETE_RESERVATION_FORCE_FAILURE, TORN_RESERVATION ->
                    RestrictedLocalSigningResultJournalAdapter.PRIMARY_RESERVATION_SUFFIX;
            case COMPLETE_TERMINAL_FORCE_FAILURE, TORN_TERMINAL ->
                    RestrictedLocalSigningResultJournalAdapter.PRIMARY_SEGMENT_SUFFIX;
        };
        return names.stream().filter(name -> name.endsWith(suffix)).findFirst().orElseThrow();
    }

    private static Map<String, byte[]> snapshot(Path directory) throws IOException {
        Map<String, byte[]> result = new LinkedHashMap<>();
        try (var paths = Files.list(directory)) {
            for (Path path : paths.sorted().toList()) {
                result.put(path.getFileName().toString(), Files.readAllBytes(path));
            }
        }
        return Map.copyOf(result);
    }

    private static Map<String, Object> identities(Path directory) throws IOException {
        Map<String, Object> result = new LinkedHashMap<>();
        try (var paths = Files.list(directory)) {
            for (Path path : paths.sorted().toList()) {
                result.put(
                        path.getFileName().toString(),
                        Files.readAttributes(
                                        path,
                                        java.nio.file.attribute.BasicFileAttributes.class,
                                        LinkOption.NOFOLLOW_LINKS)
                                .fileKey());
            }
        }
        return Map.copyOf(result);
    }

    @After("@REQ-KMS-KEY-AUDIT-016")
    public void removeFixture() throws IOException {
        if (Files.exists(fixtureRoot, LinkOption.NOFOLLOW_LINKS)) {
            try (var files = Files.walk(fixtureRoot)) {
                for (Path path : files.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private enum WriteOutcome {
        COMPLETE_RESERVATION_FORCE_FAILURE(
                "complete reservation bytes are written but the reservation force reports failure",
                0,
                false),
        TORN_RESERVATION(
                "the reservation write is physically torn",
                0,
                false),
        COMPLETE_TERMINAL_FORCE_FAILURE(
                "complete successful terminal-result bytes are written after one provider invocation but force reports failure",
                1,
                true),
        TORN_TERMINAL(
                "the successful terminal-result write is physically torn after one provider invocation",
                1,
                true);

        private final String featureText;
        private final int providerInvocations;
        private final boolean durableIntent;

        WriteOutcome(String featureText, int providerInvocations, boolean durableIntent) {
            this.featureText = featureText;
            this.providerInvocations = providerInvocations;
            this.durableIntent = durableIntent;
        }

        int providerInvocations() {
            return providerInvocations;
        }

        boolean hasDurableIntent() {
            return durableIntent;
        }

        SigningResultJournalDurability durability() {
            return new FaultDurability(this);
        }

        static WriteOutcome fromFeatureText(String text) {
            return Arrays.stream(values())
                    .filter(value -> value.featureText.equals(text))
                    .findFirst()
                    .orElseThrow(() -> new IllegalArgumentException(
                            "Unsupported journal write outcome: " + text));
        }
    }

    private static final class FaultDurability implements SigningResultJournalDurability {
        private final FileChannelSigningResultJournalDurability delegate =
                new FileChannelSigningResultJournalDurability();
        private final WriteOutcome outcome;

        private FaultDurability(WriteOutcome outcome) {
            this.outcome = outcome;
        }

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }

        @Override
        public void writeReservedReservation(
                FileChannel channel,
                ByteBuffer encryptedFrame,
                long trailerPosition,
                ByteBuffer commitTrailer) throws IOException {
            if (outcome != WriteOutcome.TORN_RESERVATION) {
                SigningResultJournalDurability.super.writeReservedReservation(
                        channel, encryptedFrame, trailerPosition, commitTrailer);
                return;
            }
            writeAndForcePrefix(channel, encryptedFrame, delegate);
            throw new SimulatedProcessStop();
        }

        @Override
        public void forceReservationCommit(FileChannel channel) throws IOException {
            delegate.forceReservationCommit(channel);
            if (outcome == WriteOutcome.COMPLETE_RESERVATION_FORCE_FAILURE) {
                throw new IOException("simulated failed reservation force acknowledgement");
            }
        }

        @Override
        public void writeReservedTerminal(
                FileChannel channel,
                ByteBuffer encryptedFrame,
                long trailerPosition,
                ByteBuffer commitTrailer) throws IOException {
            if (outcome != WriteOutcome.TORN_TERMINAL) {
                SigningResultJournalDurability.super.writeReservedTerminal(
                        channel, encryptedFrame, trailerPosition, commitTrailer);
                return;
            }
            writeAndForcePrefix(channel, encryptedFrame, delegate);
            throw new SimulatedProcessStop();
        }

        @Override
        public void forceTerminalCommit(FileChannel channel) throws IOException {
            delegate.forceTerminalCommit(channel);
            if (outcome == WriteOutcome.COMPLETE_TERMINAL_FORCE_FAILURE) {
                throw new IOException("simulated failed terminal force acknowledgement");
            }
        }
    }

    private static void writeAndForcePrefix(
            FileChannel channel,
            ByteBuffer complete,
            FileChannelSigningResultJournalDurability delegate) throws IOException {
        int tornBytes = Math.max(Integer.BYTES + 1, complete.remaining() / 2);
        ByteBuffer prefix = complete.slice();
        prefix.limit(tornBytes);
        while (prefix.hasRemaining()) {
            channel.write(prefix);
        }
        delegate.forceFile(channel);
    }

    private static final class RecordingDurability implements SigningResultJournalDurability {
        private final FileChannelSigningResultJournalDurability delegate =
                new FileChannelSigningResultJournalDurability();
        private int reservationForces;
        private int terminalForces;

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }

        @Override
        public void forceReservationCommit(FileChannel channel) throws IOException {
            reservationForces++;
            delegate.forceReservationCommit(channel);
        }

        @Override
        public void forceTerminalCommit(FileChannel channel) throws IOException {
            terminalForces++;
            delegate.forceTerminalCommit(channel);
        }
    }

    private static final class SimulatedProcessStop extends RuntimeException {
    }
}
