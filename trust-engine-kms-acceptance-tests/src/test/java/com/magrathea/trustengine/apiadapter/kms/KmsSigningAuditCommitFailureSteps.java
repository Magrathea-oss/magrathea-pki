package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.magrathea.trustengine.application.kms.signing.AuditedSignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.AuditedSigningProtocolLock;
import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.ContentSigningProviderPort;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.signing.RecoverAuditedSigningUseCase;
import com.magrathea.trustengine.application.kms.signing.SigningAuditCommitFailureException;
import com.magrathea.trustengine.application.kms.audit.SigningAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningIntentAuditEvent;
import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.application.kms.signing.SigningProviderFailureException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.application.kms.signing.SigningResultReplayUnavailableException;
import com.magrathea.trustengine.application.kms.audit.SigningSuccessAuditEvent;
import com.magrathea.trustengine.apiadapter.kms.KmsKeyLifecycleCucumberConfiguration.AuditedSigningScenarioContext;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.FileChannelAuditOutboxDurability;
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
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;


import java.nio.channels.FileChannel;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/** Acceptance glue for the two durable audit-commit failure boundaries. */
public class KmsSigningAuditCommitFailureSteps {
    private static final String CALLER = "certificate-service-audit-failure";
    private static final KeyHandle KEY_HANDLE =
            new KeyHandle("YXVkaXQtY29tbWl0LWZhaWx1cmUta2V5");
    private static final SigningOperationId OPERATION_ID =
            new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ");
    private static final byte[] CONTENT =
            "audit-commit-failure-content".getBytes(StandardCharsets.UTF_8);
    private static final Instant INITIAL_TIME = Instant.parse("2026-02-05T06:07:08Z");
    private static final Instant RECOVERY_TIME = Instant.parse("2026-02-05T06:07:09Z");
    private static final String SENSITIVE_FAULT_DETAIL =
            "sensitive-filesystem-force-cause-acceptance-fixture";
    private static final int V1_HEADER_BYTES = 8;
    private static final int V1_ALLOCATION_BYTES = 192;
    private static final int V1_SEGMENT_BYTES =
            RestrictedLocalSigningAuditOutboxAdapter.MAX_FRAME_BYTES;
    private static final int V1_COMMIT_MARKER_BYTES = 128;
    private static final long V1_PRIMARY_COMMIT_OFFSET =
            V1_HEADER_BYTES + V1_ALLOCATION_BYTES + 2L * V1_SEGMENT_BYTES;
    private static final long V1_RECOVERY_COMMIT_OFFSET =
            V1_PRIMARY_COMMIT_OFFSET + V1_COMMIT_MARKER_BYTES;
    private static final long V1_RECOVERY_SEGMENT_OFFSET =
            V1_HEADER_BYTES + V1_ALLOCATION_BYTES + V1_SEGMENT_BYTES;

    private final AuditedSigningScenarioContext auditedSigningScenarioContext;
    private final Path fixtureRoot = Path.of(
            System.getProperty("java.io.tmpdir"),
            "magrathea-signing-audit-failure-" + UUID.randomUUID());
    private final Path custodyDirectory = fixtureRoot.resolve("custody");
    private final Path generationOutboxDirectory = fixtureRoot.resolve("generation-outbox");
    private final Path journalDirectory = fixtureRoot.resolve("result-journal");
    private final Path signingOutboxDirectory = fixtureRoot.resolve("signing-outbox");
    private final Path protocolLockDirectory = fixtureRoot.resolve("protocol-lock");
    private final List<String> protocolOrder = new ArrayList<>();

    private PlainFileKeyStoreAdapter custody;
    private SigningResultJournalKeyProvider keyProvider;
    private RestrictedLocalSigningResultJournalAdapter journal;
    private RestrictedLocalSigningAuditOutboxAdapter outbox;
    private ObservingJournalDurability journalDurability;
    private FaultInjectingAuditDurability auditDurability;
    private AuditedSigningProtocolLock protocolLock;
    private ContentSigningProviderPort provider;
    private FailureBoundary failureBoundary;
    private byte[] providerResult;
    private byte[] releasedSignature;
    private RuntimeException initialFailure;
    private Optional<SigningTerminalResult> recoveryResult = Optional.empty();
    private Map<String, byte[]> initialJournalState = Map.of();
    private Map<String, Object> initialJournalIdentities = Map.of();
    private byte[] initialOutboxState;
    private int providerInvocationsAtRecoveryStart;
    private int providerInvocationsAfterResultDurable;
    private int lockAcquisitions;
    private int lockReleases;
    private boolean protocolActive;
    private FailureVariant failureVariant = FailureVariant.AFTER_WRITE_BEFORE_SUCCESS_REPORT;

    public KmsSigningAuditCommitFailureSteps(
            AuditedSigningScenarioContext auditedSigningScenarioContext) {
        this.auditedSigningScenarioContext = auditedSigningScenarioContext;
    }

    @Given("a new audited signContent command and two available durable stores")
    public void newAuditedCommandAndDurableStores() throws IOException {
        auditedSigningScenarioContext.beginProviderObservation();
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
        var generated = new GenerateKeyUseCase(
                        custody,
                        new RestrictedLocalKeyAuditOutboxAdapter(generationOutboxDirectory),
                        Clock.fixed(INITIAL_TIME.minusSeconds(1), ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        "acceptance-key-generator",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "audit-commit-failure-key"));
        assertEquals(KEY_HANDLE, generated.keyHandle());

        byte[] encryptionKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] bindingKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        Arrays.fill(encryptionKey, (byte) 0x47);
        Arrays.fill(bindingKey, (byte) 0x74);
        SigningResultJournalKeys keys =
                new SigningResultJournalKeys("audit-failure-key-v1", encryptionKey, bindingKey);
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

        journalDurability = new ObservingJournalDurability();
        auditDurability = new FaultInjectingAuditDurability();
        journal = new RestrictedLocalSigningResultJournalAdapter(
                journalDirectory, keyProvider, journalDurability);
        outbox = new RestrictedLocalSigningAuditOutboxAdapter(
                signingOutboxDirectory, auditDurability);
        RestrictedLocalAuditedSigningProtocolLockAdapter realLock =
                new RestrictedLocalAuditedSigningProtocolLockAdapter(protocolLockDirectory);
        protocolLock = () -> {
            AuditedSigningProtocolLock.Lease lease = realLock.acquire();
            lockAcquisitions++;
            return () -> {
                try {
                    lease.close();
                } finally {
                    lockReleases++;
                    if (protocolActive) {
                        protocolOrder.add("protocol-lock-released");
                    }
                }
            };
        };
        assertTrue(outbox.readSigningCommitted().isEmpty());
        assertTrue(journal.findCommittedOperation(OPERATION_ID).isEmpty());
    }

    @Given("the signing provider would return one exact DER-encoded ECDSA-Sig-Value")
    public void providerWouldReturnOneExactDerSignature() {
        JcaContentSigningAdapter realProvider = new JcaContentSigningAdapter(custody);
        provider = (keyHandle, algorithm, exactContent) -> {
            if (journal.findCommittedAuditedOperation(OPERATION_ID).isPresent()) {
                providerInvocationsAfterResultDurable++;
            }
            List<SigningAuditEvent> events = outbox.readSigningCommitted();
            assertEquals(1, events.size(), "provider entry requires durable intent");
            assertInstanceOf(SigningIntentAuditEvent.class, events.getFirst());
            auditedSigningScenarioContext.providerInvoked();
            protocolOrder.add("provider-invoked");
            byte[] exactResult = realProvider.signContent(keyHandle, algorithm, exactContent);
            assertTrue(exactResult.length > 8);
            assertEquals(0x30, Byte.toUnsignedInt(exactResult[0]));
            providerResult = exactResult.clone();
            return exactResult;
        };
    }

    @Given("^the audit outbox fails to durably commit (KEY_SIGNING_INTENT after the durable reservation|KEY_USED_FOR_SIGN after the exact successful result)$")
    public void auditOutboxFailsAtSelectedBoundary(String boundaryText) {
        failureBoundary = FailureBoundary.fromFeatureText(boundaryText);
        auditDurability.arm(failureBoundary.auditForceOrdinal);
    }

    @When("the caller invokes the audited signContent command")
    public void callerInvokesAuditedCommand() throws IOException {
        protocolActive = true;
        try {
            releasedSignature = invoke(coordinator(Clock.fixed(INITIAL_TIME, ZoneOffset.UTC)));
            fail("The armed audit durability boundary must fail closed");
        } catch (RuntimeException failure) {
            initialFailure = failure;
            auditedSigningScenarioContext.recordFailure(failure);
            releasedSignature = null;
        } finally {
            protocolActive = false;
        }
        assertEquals(1, lockAcquisitions);
        assertEquals(1, lockReleases);
        assertTrue(auditDurability.faultInjected);

        journal = new RestrictedLocalSigningResultJournalAdapter(
                journalDirectory, keyProvider, journalDurability);
        outbox = new RestrictedLocalSigningAuditOutboxAdapter(
                signingOutboxDirectory, auditDurability);
        initialJournalState = LogicalSigningJournalEvidence.snapshot(journal);
        initialJournalIdentities = journalIdentities();
        initialOutboxState = Files.readAllBytes(outbox.outboxPath());
        auditDurability.assertPossiblyDurableBytesWerePreserved(initialOutboxState);
    }

    @Then("no signature is released")
    public void noSignatureIsReleased() {
        assertNull(releasedSignature);
        if (initialFailure == null) {
            SigningResultReplayUnavailableException replayFailure = assertInstanceOf(
                    SigningResultReplayUnavailableException.class,
                    auditedSigningScenarioContext.requireFailure());
            assertEquals(SigningResultReplayUnavailableException.REASON, replayFailure.reason());
            return;
        }
        SigningAuditCommitFailureException typed = assertInstanceOf(
                SigningAuditCommitFailureException.class, initialFailure);
        assertFalse(initialFailure instanceof SigningProviderFailureException);
        assertFalse(initialFailure instanceof SigningJournalIntegrityException);
        assertNull(typed.getCause());
        assertEquals(0, typed.getSuppressed().length);
        assertFalse((typed.getClass().getName() + typed.getMessage() + typed.reason())
                .contains(SENSITIVE_FAULT_DETAIL));
    }

    @Then("the signing provider has been invoked {int} times")
    public void signingProviderHasBeenInvoked(int expectedInvocations) {
        assertEquals(
                expectedInvocations,
                auditedSigningScenarioContext.requireProviderInvocations());
    }

    @Then("the encrypted journal contains one durable reservation and no terminal result")
    public void journalContainsReservationWithoutTerminalResult() throws IOException {
        assertEquals(2, journalDurability.reservationCommits);
        assertEquals(0, journalDurability.terminalCommits);
        assertTrue(journal.findCommittedOperation(OPERATION_ID).isEmpty());
        assertEquals(5, journal.logicalJournalPaths().size());
        assertEquals(initialJournalState.keySet(), journalIdentities().keySet());
        assertOrdered("journal-reservation-durable", "intent-audit-force-failed");
        assertFalse(protocolOrder.contains("provider-invoked"));
    }

    @Then("the audit outbox contains no KEY_SIGNING_INTENT and no terminal audit event")
    public void outboxContainsNoSigningEvents() {
        assertTrue(outbox.readSigningCommitted().isEmpty());
        assertEquals(0, auditDurability.committedAppendForces);
    }

    @Then("the encrypted journal contains one durable reservation and the exact successful result")
    public void journalContainsReservationAndExactResult() {
        assertEquals(2, journalDurability.reservationCommits);
        assertEquals(2, journalDurability.terminalCommits);
        var committed = journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow();
        assertArrayEquals(
                providerResult,
                assertInstanceOf(SigningSuccessResult.class, committed.terminalResult())
                        .derSignature());
        assertOrdered(
                "intent-audit-durable",
                "provider-invoked",
                "terminal-result-durable",
                "terminal-audit-force-failed");
    }

    @Then("the audit outbox contains one KEY_SIGNING_INTENT and no terminal audit event")
    public void outboxContainsOnlyIntent() {
        List<SigningAuditEvent> events = outbox.readSigningCommitted();
        assertEquals(1, events.size());
        assertInstanceOf(SigningIntentAuditEvent.class, events.getFirst());
        assertEquals(1, auditDurability.committedAppendForces);
    }

    @When("audit availability is restored and authorized recovery retries the exact operation")
    public void auditAvailabilityIsRestoredAndOperationIsRecovered() throws IOException {
        providerInvocationsAtRecoveryStart =
                auditedSigningScenarioContext.requireProviderInvocations();
        auditDurability.restore();
        Map<String, byte[]> journalBeforeRecovery = LogicalSigningJournalEvidence.snapshot(journal);
        byte[] outboxBeforeRecovery = Files.readAllBytes(outbox.outboxPath());

        RecoverAuditedSigningUseCase recovery = KmsAcceptanceUseCaseFactory.recovery(
                this::authorize,
                custody,
                keyProvider,
                journal,
                outbox,
                protocolLock,
                Clock.fixed(RECOVERY_TIME, ZoneOffset.UTC));
        protocolActive = true;
        try {
            recoveryResult = recovery.recover(
                    CALLER,
                    OPERATION_ID,
                    KEY_HANDLE,
                    ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                    CONTENT);
            if (recoveryResult.isEmpty()) {
                releasedSignature = invoke(coordinator(
                        Clock.fixed(RECOVERY_TIME.plusSeconds(1), ZoneOffset.UTC)));
            } else {
                SigningSuccessResult success = assertInstanceOf(
                        SigningSuccessResult.class, recoveryResult.orElseThrow());
                assertEquals(1L, outbox.readSigningCommitted().stream()
                        .filter(SigningSuccessAuditEvent.class::isInstance)
                        .count());
                releasedSignature = success.derSignature();
            }
            protocolOrder.add("signature-released");
        } finally {
            protocolActive = false;
        }

        if (failureBoundary == FailureBoundary.TERMINAL_AUDIT) {
            assertJournalSnapshotEquals(journalBeforeRecovery, LogicalSigningJournalEvidence.snapshot(journal));
            assertArrayEquals(initialOutboxState, outboxBeforeRecovery);
        }
        assertEquals(initialJournalIdentities, journalIdentities());
    }

    @Then("authorized recovery commits the missing KEY_SIGNING_INTENT, performs the first provider invocation, and commits the exact result and KEY_USED_FOR_SIGN")
    public void recoveryContinuesPreIntentReservation() {
        assertEquals(FailureBoundary.INTENT_AUDIT, failureBoundary);
        assertTrue(recoveryResult.isEmpty());
        assertEquals(0, providerInvocationsAtRecoveryStart);
        assertEquals(1, auditedSigningScenarioContext.requireProviderInvocations());
        assertEquals(3, lockAcquisitions);
        assertEquals(3, lockReleases);
        assertOrdered(
                "intent-audit-force-failed",
                "intent-audit-durable",
                "provider-invoked",
                "terminal-result-durable",
                "terminal-audit-durable");
    }

    @Then("authorized recovery appends only the missing KEY_USED_FOR_SIGN and performs no provider invocation")
    public void recoveryAppendsOnlyMissingSuccessAudit() {
        assertEquals(FailureBoundary.TERMINAL_AUDIT, failureBoundary);
        assertInstanceOf(SigningSuccessResult.class, recoveryResult.orElseThrow());
        assertEquals(
                providerInvocationsAtRecoveryStart,
                auditedSigningScenarioContext.requireProviderInvocations());
        assertEquals(2, lockAcquisitions);
        assertEquals(2, lockReleases);
        assertEquals(2, journalDurability.terminalCommits);
        assertOrdered("terminal-audit-force-failed", "terminal-audit-durable");
    }

    @Then("the exact provider result is released only after its KEY_USED_FOR_SIGN is durable")
    public void exactProviderResultIsReleasedAfterSuccessAudit() {
        assertNotNull(providerResult);
        assertArrayEquals(providerResult, releasedSignature);
        assertOrdered("terminal-audit-durable", "signature-released");
        SigningSuccessAuditEvent event = outbox.readSigningCommitted().stream()
                .filter(SigningSuccessAuditEvent.class::isInstance)
                .map(SigningSuccessAuditEvent.class::cast)
                .findFirst()
                .orElseThrow();
        assertEquals(
                journal.findCommittedAuditedOperation(OPERATION_ID)
                        .orElseThrow()
                        .terminalResultCommitment(),
                event.terminalResultCommitment());
    }

    @Then("the encrypted journal contains exactly one reservation and the exact successful result")
    public void finalJournalContainsOneReservationAndExactResult() throws IOException {
        assertEquals(2, journalDurability.reservationCommits);
        assertEquals(
                failureBoundary == FailureBoundary.INTENT_AUDIT ? 1 : 2,
                journalDurability.terminalCommits);
        assertEquals(initialJournalState.keySet(), LogicalSigningJournalEvidence.snapshot(journal).keySet());
        var committed = journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow();
        assertEquals(INITIAL_TIME, committed.initialRequestTime());
        assertEquals(
                failureBoundary == FailureBoundary.INTENT_AUDIT
                        ? RECOVERY_TIME.plusSeconds(1)
                        : INITIAL_TIME,
                committed.completionTime());
        assertArrayEquals(
                providerResult,
                assertInstanceOf(SigningSuccessResult.class, committed.terminalResult())
                        .derSignature());
    }

    @Then("the audit outbox contains exactly one KEY_SIGNING_INTENT and one KEY_USED_FOR_SIGN")
    public void finalOutboxContainsOneIntentAndOneSuccess() {
        List<SigningAuditEvent> events = outbox.readSigningCommitted();
        assertEquals(2, events.size());
        SigningIntentAuditEvent intent =
                assertInstanceOf(SigningIntentAuditEvent.class, events.getFirst());
        SigningSuccessAuditEvent success =
                assertInstanceOf(SigningSuccessAuditEvent.class, events.getLast());
        assertEquals(INITIAL_TIME, intent.initialRequestTime());
        assertEquals(INITIAL_TIME, success.initialRequestTime());
        assertEquals(
                failureBoundary == FailureBoundary.INTENT_AUDIT
                        ? RECOVERY_TIME.plusSeconds(1)
                        : INITIAL_TIME,
                success.occurredAt());
        var committed = journal.findCommittedAuditedOperation(OPERATION_ID).orElseThrow();
        assertEquals(committed.reservationCommitment(), intent.reservationCommitment());
        assertEquals(
                committed.intentCommitment(),
                outbox.committedFrameCommitment(intent.eventId()));
        assertEquals(
                committed.terminalResultCommitment(), success.terminalResultCommitment());
        assertEquals(1L, events.stream().filter(SigningIntentAuditEvent.class::isInstance).count());
        assertEquals(1L, events.stream().filter(SigningSuccessAuditEvent.class::isInstance).count());
        assertEquals(2, auditDurability.committedAppendForces);
        auditDurability.assertPossiblyDurableBytesWerePreserved(readOutboxBytes());
    }

    @Then("no signing-provider invocation occurs after an exact provider result is durable")
    public void noProviderInvocationOccursAfterExactResultIsDurable() {
        assertEquals(0, providerInvocationsAfterResultDurable);
        assertEquals(1, auditedSigningScenarioContext.requireProviderInvocations());
        if (failureVariant == FailureVariant.AFTER_WRITE_BEFORE_SUCCESS_REPORT) {
            validatePhysicallyTornPrimaryVariant();
            if (failureBoundary == FailureBoundary.INTENT_AUDIT) {
                validateCorruptionVariants();
            }
        }
    }

    private void validateCorruptionVariants() {
        byte[] committedOutbox = readOutboxBytes();
        byte[] validFirstMarker = Arrays.copyOfRange(
                committedOutbox,
                Math.toIntExact(V1_PRIMARY_COMMIT_OFFSET),
                Math.toIntExact(V1_PRIMARY_COMMIT_OFFSET + V1_COMMIT_MARKER_BYTES));
        assertFalse(allZero(validFirstMarker), "The source commit marker must be present");
        validateCorruptionVariant(CorruptionVariant.UNUSED_RECOVERY_BYTES, validFirstMarker);
        validateCorruptionVariant(CorruptionVariant.OUT_OF_ORDER_SECOND_MARKER, validFirstMarker);
    }

    private void validateCorruptionVariant(
            CorruptionVariant corruptionVariant,
            byte[] validFirstMarker) {
        var shadowContext = new AuditedSigningScenarioContext();
        var shadow = new KmsSigningAuditCommitFailureSteps(shadowContext);
        try {
            shadow.newAuditedCommandAndDurableStores();
            shadow.providerWouldReturnOneExactDerSignature();
            shadow.auditOutboxFailsAtSelectedBoundary(FailureBoundary.INTENT_AUDIT.featureText);
            shadow.callerInvokesAuditedCommand();
            shadow.noSignatureIsReleased();
            shadow.signingProviderHasBeenInvoked(0);
            shadow.journalContainsReservationWithoutTerminalResult();
            shadow.outboxContainsNoSigningEvents();

            corruptionVariant.corrupt(shadow.outbox.outboxPath(), validFirstMarker);
            byte[] corruptedOutbox = Files.readAllBytes(shadow.outbox.outboxPath());
            Map<String, byte[]> journalBeforeFailure =
                    LogicalSigningJournalEvidence.snapshot(shadow.journal);

            assertStableSigningAuditFailure(shadow.outbox::readSigningCommitted);
            assertArrayEquals(corruptedOutbox, Files.readAllBytes(shadow.outbox.outboxPath()));
            assertJournalSnapshotEquals(
                    journalBeforeFailure,
                    LogicalSigningJournalEvidence.snapshot(shadow.journal));
            assertEquals(0, shadowContext.requireProviderInvocations());

            assertStableSigningAuditFailure(() ->
                    new RestrictedLocalSigningAuditOutboxAdapter(shadow.signingOutboxDirectory));
            assertArrayEquals(corruptedOutbox, Files.readAllBytes(shadow.outbox.outboxPath()));

            RecoverAuditedSigningUseCase recovery = KmsAcceptanceUseCaseFactory.recovery(
                    shadow::authorize,
                    shadow.custody,
                    shadow.keyProvider,
                    shadow.journal,
                    shadow.outbox,
                    shadow.protocolLock,
                    Clock.fixed(RECOVERY_TIME, ZoneOffset.UTC));
            assertStableSigningAuditFailure(() -> recovery.recover(
                    CALLER,
                    OPERATION_ID,
                    KEY_HANDLE,
                    ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                    CONTENT));
            assertArrayEquals(corruptedOutbox, Files.readAllBytes(shadow.outbox.outboxPath()));
            assertJournalSnapshotEquals(
                    journalBeforeFailure,
                    LogicalSigningJournalEvidence.snapshot(shadow.journal));
            assertEquals(0, shadowContext.requireProviderInvocations());
        } catch (IOException failure) {
            throw new AssertionError(
                    "Cannot validate signing audit corruption " + corruptionVariant,
                    failure);
        } finally {
            try {
                shadow.removeFixture();
            } catch (IOException failure) {
                throw new AssertionError("Cannot remove the corruption fixture", failure);
            }
        }
    }

    private static void assertStableSigningAuditFailure(Runnable operation) {
        try {
            operation.run();
            fail("Corrupt signing audit state must fail closed");
        } catch (SigningAuditCommitFailureException failure) {
            assertEquals(SigningAuditCommitFailureException.REASON, failure.reason());
            assertNull(failure.getCause());
            assertEquals(0, failure.getSuppressed().length);
        }
    }

    private static boolean allZero(byte[] bytes) {
        for (byte value : bytes) {
            if (value != 0) {
                return false;
            }
        }
        return true;
    }

    private void validatePhysicallyTornPrimaryVariant() {
        var shadowContext = new AuditedSigningScenarioContext();
        var shadow = new KmsSigningAuditCommitFailureSteps(shadowContext);
        shadow.failureVariant = FailureVariant.PHYSICALLY_TORN_PRIMARY;
        try {
            shadow.newAuditedCommandAndDurableStores();
            shadow.providerWouldReturnOneExactDerSignature();
            shadow.auditOutboxFailsAtSelectedBoundary(failureBoundary.featureText);
            shadow.callerInvokesAuditedCommand();
            shadow.noSignatureIsReleased();
            shadow.signingProviderHasBeenInvoked(
                    failureBoundary == FailureBoundary.INTENT_AUDIT ? 0 : 1);
            if (failureBoundary == FailureBoundary.INTENT_AUDIT) {
                shadow.journalContainsReservationWithoutTerminalResult();
                shadow.outboxContainsNoSigningEvents();
            } else {
                shadow.journalContainsReservationAndExactResult();
                shadow.outboxContainsOnlyIntent();
            }
            shadow.auditAvailabilityIsRestoredAndOperationIsRecovered();
            if (failureBoundary == FailureBoundary.INTENT_AUDIT) {
                shadow.recoveryContinuesPreIntentReservation();
            } else {
                shadow.recoveryAppendsOnlyMissingSuccessAudit();
            }
            shadow.exactProviderResultIsReleasedAfterSuccessAudit();
            shadow.finalJournalContainsOneReservationAndExactResult();
            shadow.finalOutboxContainsOneIntentAndOneSuccess();
            shadow.noProviderInvocationOccursAfterExactResultIsDurable();
            assertEquals(1, shadowContext.requireProviderInvocations());
        } catch (IOException failure) {
            throw new AssertionError("Cannot validate the physically torn audit primary", failure);
        } finally {
            try {
                shadow.removeFixture();
            } catch (IOException failure) {
                throw new AssertionError("Cannot remove the torn-primary fixture", failure);
            }
        }
    }

    private byte[] readOutboxBytes() {
        try {
            return Files.readAllBytes(outbox.outboxPath());
        } catch (IOException failure) {
            throw new AssertionError("Cannot read signing audit evidence", failure);
        }
    }

    private AuditedSignContentUseCase coordinator(Clock clock) {
        return KmsAcceptanceUseCaseFactory.auditedSigning(
                this::authorize,
                custody,
                keyProvider,
                journal,
                outbox,
                provider,
                protocolLock,
                clock);
    }

    private void authorize(String caller, KeyHandle keyHandle) {
        assertEquals(CALLER, caller);
        assertEquals(KEY_HANDLE, keyHandle);
        protocolOrder.add("authorized");
    }

    private static byte[] invoke(AuditedSignContentUseCase coordinator) {
        return coordinator.signContent(
                CALLER,
                OPERATION_ID,
                KEY_HANDLE,
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                CONTENT);
    }

    private Map<String, Object> journalIdentities() throws IOException {
        Map<String, Object> identities = new LinkedHashMap<>();
        for (Path path : journal.logicalJournalPaths()) {
            identities.put(
                    path.getFileName().toString(),
                    Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS)
                            .fileKey());
        }
        return Map.copyOf(identities);
    }

    private void assertOrdered(String... events) {
        int previous = -1;
        for (String event : events) {
            int current = protocolOrder.indexOf(event);
            assertTrue(current > previous,
                    "Expected " + event + " after index " + previous + ": " + protocolOrder);
            previous = current;
        }
    }

    private static void assertJournalSnapshotEquals(
            Map<String, byte[]> expected,
            Map<String, byte[]> actual) {
        assertEquals(expected.keySet(), actual.keySet());
        expected.forEach((name, bytes) -> assertArrayEquals(bytes, actual.get(name), name));
    }

    @After("@REQ-KMS-KEY-AUDIT-014")
    public void removeFixture() throws IOException {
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
        private int reservationCommits;
        private int terminalCommits;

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
            reservationCommits++;
            if (protocolActive) {
                protocolOrder.add("journal-reservation-durable");
            }
        }

        @Override
        public void forceTerminalCommit(FileChannel channel) throws IOException {
            delegate.forceTerminalCommit(channel);
            terminalCommits++;
            if (protocolActive) {
                protocolOrder.add("terminal-result-durable");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }

    private final class FaultInjectingAuditDurability implements AuditOutboxDurability {
        private final FileChannelAuditOutboxDurability delegate =
                new FileChannelAuditOutboxDurability();
        private int targetForceOrdinal;
        private int committedAppendForces;
        private boolean armed;
        private boolean faultInjected;
        private byte[] possiblyDurableBytes;
        private long latestEventWriteOffset;
        private long failedPrimaryOffset;
        private boolean recoverySiblingWritten;

        private void arm(int forceOrdinal) {
            targetForceOrdinal = forceOrdinal;
            committedAppendForces = 0;
            armed = true;
            faultInjected = false;
            possiblyDurableBytes = null;
            latestEventWriteOffset = -1L;
            failedPrimaryOffset = -1L;
            recoverySiblingWritten = false;
        }

        private void restore() {
            armed = false;
        }

        @Override
        public void writeSigningEventBytes(FileChannel channel, ByteBuffer source)
                throws IOException {
            latestEventWriteOffset = channel.position();
            if (faultInjected
                    && failureVariant == FailureVariant.PHYSICALLY_TORN_PRIMARY
                    && latestEventWriteOffset
                            == failedPrimaryOffset
                                    + RestrictedLocalSigningAuditOutboxAdapter.MAX_FRAME_BYTES) {
                recoverySiblingWritten = true;
            }
            int attemptedOrdinal = committedAppendForces + 1;
            if (protocolActive
                    && armed
                    && failureVariant == FailureVariant.PHYSICALLY_TORN_PRIMARY
                    && attemptedOrdinal == targetForceOrdinal) {
                failedPrimaryOffset = latestEventWriteOffset;
                int tornLength = Math.max(1, source.remaining() / 2);
                ByteBuffer torn = source.slice();
                torn.limit(tornLength);
                while (torn.hasRemaining()) {
                    channel.write(torn);
                }
                delegate.forceFile(channel);
                possiblyDurableBytes = Files.readAllBytes(outbox.outboxPath());
                faultInjected = true;
                armed = false;
                protocolOrder.add(attemptedOrdinal == 1
                        ? "intent-audit-force-failed"
                        : "terminal-audit-force-failed");
                throw new IOException(SENSITIVE_FAULT_DETAIL);
            }
            AuditOutboxDurability.super.writeSigningEventBytes(channel, source);
        }

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            if (!protocolActive) {
                delegate.forceFile(channel);
                return;
            }
            int attemptedOrdinal = committedAppendForces + 1;
            if (armed && attemptedOrdinal == targetForceOrdinal) {
                failedPrimaryOffset = latestEventWriteOffset;
                delegate.forceFile(channel);
                possiblyDurableBytes = Files.readAllBytes(outbox.outboxPath());
                faultInjected = true;
                armed = false;
                protocolOrder.add(attemptedOrdinal == 1
                        ? "intent-audit-force-failed"
                        : "terminal-audit-force-failed");
                throw new IOException(SENSITIVE_FAULT_DETAIL);
            }
            delegate.forceFile(channel);
            committedAppendForces++;
            protocolOrder.add(committedAppendForces == 1
                    ? "intent-audit-durable"
                    : "terminal-audit-durable");
        }

        private void assertPossiblyDurableBytesWerePreserved(byte[] reopenedBytes) {
            assertNotNull(possiblyDurableBytes);
            assertTrue(reopenedBytes.length >= possiblyDurableBytes.length);
            assertArrayEquals(
                    possiblyDurableBytes,
                    Arrays.copyOf(reopenedBytes, possiblyDurableBytes.length));
            if (reopenedBytes.length > possiblyDurableBytes.length) {
                assertEquals(
                        failureVariant == FailureVariant.PHYSICALLY_TORN_PRIMARY,
                        recoverySiblingWritten,
                        "Only a physically torn primary may consume its recovery sibling");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }

    private enum FailureVariant {
        AFTER_WRITE_BEFORE_SUCCESS_REPORT,
        PHYSICALLY_TORN_PRIMARY
    }

    private enum CorruptionVariant {
        UNUSED_RECOVERY_BYTES {
            @Override
            void corrupt(Path outbox, byte[] validFirstMarker) throws IOException {
                writeAt(outbox, V1_RECOVERY_SEGMENT_OFFSET, new byte[] {(byte) 0x5a});
            }
        },
        OUT_OF_ORDER_SECOND_MARKER {
            @Override
            void corrupt(Path outbox, byte[] validFirstMarker) throws IOException {
                writeAt(outbox, V1_RECOVERY_COMMIT_OFFSET, validFirstMarker);
            }
        };

        abstract void corrupt(Path outbox, byte[] validFirstMarker) throws IOException;

        private static void writeAt(Path outbox, long offset, byte[] bytes) throws IOException {
            try (FileChannel channel = FileChannel.open(outbox, StandardOpenOption.WRITE)) {
                channel.position(offset);
                ByteBuffer source = ByteBuffer.wrap(bytes);
                while (source.hasRemaining()) {
                    channel.write(source);
                }
                channel.force(true);
            }
        }
    }

    private enum FailureBoundary {
        INTENT_AUDIT("KEY_SIGNING_INTENT after the durable reservation", 1),
        TERMINAL_AUDIT("KEY_USED_FOR_SIGN after the exact successful result", 2);

        private final String featureText;
        private final int auditForceOrdinal;

        FailureBoundary(String featureText, int auditForceOrdinal) {
            this.featureText = featureText;
            this.auditForceOrdinal = auditForceOrdinal;
        }

        private static FailureBoundary fromFeatureText(String featureText) {
            return Arrays.stream(values())
                    .filter(boundary -> boundary.featureText.equals(featureText))
                    .findFirst()
                    .orElseThrow(() -> new IllegalArgumentException(
                            "Unsupported signing audit failure boundary: " + featureText));
        }
    }
}
