package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.signing.SigningAuditEventId;
import com.magrathea.trustengine.kms.signing.SigningAuditEventPhase;
import com.magrathea.trustengine.kms.signing.SigningFailureResult;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningOperationState;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningRequestBindingRelation;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;
import com.magrathea.trustengine.kms.signing.SigningUncertainResult;
import com.magrathea.trustengine.kms.signing.journal.SigningJournalEvent;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

import com.magrathea.trustengine.application.kms.lifecycle.KeyNotUsableException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUsageDeniedException;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.audit.SigningAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningAuditPort;
import com.magrathea.trustengine.application.kms.audit.SigningFailureAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningIntentAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningSuccessAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningUncertainAuditEvent;
/**
 * Coordinates one audited {@code signContent} admission, completion, or exact terminal replay.
 *
 * <p>The use case validates, authorizes, establishes EC-P256/SIGN eligibility, computes the
 * externally keyed versioned request fingerprint, fails closed with a sanitized stable error when
 * the required independent journal keys are unavailable, reserves the encrypted journal, commits
 * intent, invokes the provider once, commits the exact terminal result, commits matching terminal
 * audit evidence, and only then releases the signature or stable typed failure. One exclusive local
 * protocol lease covers authorization, all journal and audit access, provider entry, and response
 * release. An exact retry selects the request-binding key by the versioned identifier retained for
 * that operation, verifies both-store commitments, and replays a fully audited success or definite
 * failure without another provider invocation or store mutation. Unavailable exact historical keys
 * fail with a sanitized replay-unavailable result and never fall through to admission.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-002, REQ-KMS-KEY-AUDIT-006 through
 * REQ-KMS-KEY-AUDIT-009, REQ-KMS-KEY-AUDIT-012 through REQ-KMS-KEY-AUDIT-017; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class AuditedSignContentUseCase {
    private final AuditedSigningAuthorizationPort authorization;
    private final RecoverableKeyCustodyPort custody;
    private final SigningResultJournal journal;
    private final SigningAuditPort audit;
    private final ContentSigningProviderPort signingProvider;
    private final AuditedSigningProtocolLock protocolLock;
    private final Clock clock;
    private final AuditedSigningRequestBindingFactory bindingFactory;
    private final SigningOperationAdmission operationAdmission;
    private final AuditedSigningCheckpointPort checkpointPort;

    public AuditedSignContentUseCase(
            AuditedSigningAuthorizationPort authorization,
            RecoverableKeyCustodyPort custody,
            SigningResultJournalKeyProvider journalKeyProvider,
            SigningResultJournal journal,
            SigningAuditPort audit,
            ContentSigningProviderPort signingProvider,
            AuditedSigningProtocolLock protocolLock,
            Clock clock,
            SigningRequestFingerprintPort fingerprintPort) {
        this(
                authorization,
                custody,
                journalKeyProvider,
                journal,
                audit,
                signingProvider,
                protocolLock,
                clock,
                AuditedSigningCheckpointPort.NONE,
                fingerprintPort);
    }

    public AuditedSignContentUseCase(
            AuditedSigningAuthorizationPort authorization,
            RecoverableKeyCustodyPort custody,
            SigningResultJournalKeyProvider journalKeyProvider,
            SigningResultJournal journal,
            SigningAuditPort audit,
            ContentSigningProviderPort signingProvider,
            AuditedSigningProtocolLock protocolLock,
            Clock clock,
            AuditedSigningCheckpointPort checkpointPort,
            SigningRequestFingerprintPort fingerprintPort) {
        this.authorization = Objects.requireNonNull(authorization, "authorization");
        this.custody = Objects.requireNonNull(custody, "custody");
        this.journal = Objects.requireNonNull(journal, "journal");
        this.audit = Objects.requireNonNull(audit, "audit");
        this.signingProvider = Objects.requireNonNull(signingProvider, "signingProvider");
        this.protocolLock = Objects.requireNonNull(protocolLock, "protocolLock");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.bindingFactory = new AuditedSigningRequestBindingFactory(journalKeyProvider, fingerprintPort);
        this.operationAdmission = new SigningOperationAdmission(this.journal);
        this.checkpointPort = Objects.requireNonNull(checkpointPort, "checkpointPort");
    }

    public byte[] signContent(
            String authenticatedCallerIdentity,
            SigningOperationId operationId,
            KeyHandle keyHandle,
            ContentSigningAlgorithm algorithm,
            byte[] content) {
        return signContent(
                authenticatedCallerIdentity,
                operationId,
                keyHandle,
                algorithm,
                content,
                () -> { });
    }

    void runAfterEligibilityWhileProtocolLocked(
            String authenticatedCallerIdentity,
            KeyHandle keyHandle,
            Runnable action) {
        String caller = requireCaller(authenticatedCallerIdentity);
        KeyHandle exactKeyHandle = Objects.requireNonNull(keyHandle, "keyHandle");
        Runnable exactAction = Objects.requireNonNull(action, "action");
        AuditedSigningProtocolLock.Lease lease = protocolLock.acquire();
        try {
            authorization.authorize(caller, exactKeyHandle);
            KeyMetadata metadata = custody.recoverCommitted(exactKeyHandle).metadata();
            requireEligible(exactKeyHandle, metadata);
            exactAction.run();
        } finally {
            lease.close();
        }
    }

    byte[] signContent(
            String authenticatedCallerIdentity,
            SigningOperationId operationId,
            KeyHandle keyHandle,
            ContentSigningAlgorithm algorithm,
            byte[] content,
            Runnable newOperationAdmission) {
        return signContent(authenticatedCallerIdentity, operationId, keyHandle, algorithm, null, content,
                newOperationAdmission);
    }

    byte[] signContent(String authenticatedCallerIdentity, SigningOperationId operationId, KeyHandle keyHandle,
            ContentSigningAlgorithm algorithm, String profileRevision, byte[] content, Runnable newOperationAdmission) {
        String caller = requireCaller(authenticatedCallerIdentity);
        Objects.requireNonNull(operationId, "operationId");
        Objects.requireNonNull(keyHandle, "keyHandle");
        if (Objects.requireNonNull(algorithm, "algorithm")
                != ContentSigningAlgorithm.SHA_256_WITH_ECDSA) {
            throw new IllegalArgumentException("Audited content-signing algorithm is unsupported");
        }
        byte[] exactContent = Objects.requireNonNull(content, "content").clone();
        Runnable exactNewOperationAdmission =
                Objects.requireNonNull(newOperationAdmission, "newOperationAdmission");

        AuditedSigningProtocolLock.Lease lease = protocolLock.acquire();
        try {
            return signContentWhileLocked(
                    caller,
                    operationId,
                    keyHandle,
                    exactContent,
                    profileRevision,
                    exactNewOperationAdmission);
        } finally {
            lease.close();
        }
    }

    private byte[] signContentWhileLocked(
            String caller,
            SigningOperationId operationId,
            KeyHandle keyHandle,
            byte[] exactContent,
            String profileRevision,
            Runnable newOperationAdmission) {
        authorization.authorize(caller, keyHandle);
        KeyMetadata metadata = custody.recoverCommitted(keyHandle).metadata();
        requireEligible(keyHandle, metadata);

        String retainedKeyIdentifier =
                journal.retainedKeyIdentifier(operationId).orElse(null);
        SigningRequestBinding binding = retainedKeyIdentifier == null
                ? bindingFactory.create(caller, operationId, keyHandle, exactContent, profileRevision)
                : bindingFactory.createForRetainedResult(
                        caller,
                        operationId,
                        keyHandle,
                        exactContent,
                        profileRevision,
                        retainedKeyIdentifier);
        operationAdmission.rejectConflict(binding);
        byte[] replayedResult = replayCommittedTerminalResult(binding);
        if (replayedResult != null) {
            checkpointPort.reached(
                    AuditedSigningCheckpoint.AFTER_RESPONSE_RELEASE_BEFORE_LOCK_RELEASE);
            return replayedResult;
        }

        newOperationAdmission.run();
        checkpointPort.reached(AuditedSigningCheckpoint.BEFORE_RESERVATION_COMMIT);
        SigningJournalEvent.SigningSlotReserved existingReservation =
                journal.findCommittedReservation(binding).orElse(null);
        Instant retainedInitialRequestTime = existingReservation == null
                ? journal.retainedInitialRequestTime(operationId).orElse(null)
                : existingReservation.initialRequestTime();
        Instant initialRequestTime = retainedInitialRequestTime == null
                ? clock.instant()
                : retainedInitialRequestTime;
        String reservationCommitment = existingReservation == null
                ? journal.reserveAudited(binding, initialRequestTime)
                : existingReservation.reservationCommitment();
        SigningOperationState state = SigningOperationState.reserved(binding);
        checkpointPort.reached(AuditedSigningCheckpoint.AFTER_RESERVATION_COMMIT);

        String intentCommitment = audit.recordIntentOnce(new SigningIntentAuditEvent(
                new SigningAuditEventId(operationId, SigningAuditEventPhase.INTENT),
                caller,
                keyHandle,
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                binding.fingerprint(),
                initialRequestTime,
                reservationCommitment));
        state = state.commitIntent();
        checkpointPort.reached(AuditedSigningCheckpoint.AFTER_INTENT_COMMIT_BEFORE_PROVIDER);

        SigningSuccessResult exactResult;
        try {
            exactResult = new SigningSuccessResult(signingProvider.signContent(
                    keyHandle, ContentSigningAlgorithm.SHA_256_WITH_ECDSA, exactContent));
        } catch (SigningProviderFailureException definiteProviderFailure) {
            SigningFailureResult exactFailure = definiteProviderFailure.failureResult();
            Instant completionTime = clock.instant();
            String resultCommitment = journal.commitAudited(
                    binding,
                    exactFailure,
                    intentCommitment,
                    initialRequestTime,
                    completionTime);
            state = state.commitTerminalResult(exactFailure);
            checkpointPort.reached(
                    AuditedSigningCheckpoint.AFTER_FAILURE_RESULT_COMMIT_BEFORE_AUDIT);
            audit.recordFailureOnce(new SigningFailureAuditEvent(
                    new SigningAuditEventId(operationId, SigningAuditEventPhase.TERMINAL),
                    caller,
                    keyHandle,
                    SigningOperationKind.SIGN_CONTENT,
                    SigningScheme.SHA_256_WITH_ECDSA,
                    binding.fingerprint(),
                    initialRequestTime,
                    completionTime,
                    SigningTerminalOutcome.FAILURE,
                    resultCommitment));
            state = state.commitTerminalAudit();
            checkpointPort.reached(
                    AuditedSigningCheckpoint.AFTER_TERMINAL_AUDIT_COMMIT_BEFORE_RELEASE);
            requireReleaseEligible(state);
            checkpointPort.reached(
                    AuditedSigningCheckpoint.AFTER_RESPONSE_RELEASE_BEFORE_LOCK_RELEASE);
            throw new SigningProviderFailureException();
        }

        checkpointPort.reached(
                AuditedSigningCheckpoint.AFTER_PROVIDER_SUCCESS_BEFORE_RESULT_COMMIT);
        Instant completionTime = clock.instant();
        String resultCommitment = journal.commitAudited(
                binding,
                exactResult,
                intentCommitment,
                initialRequestTime,
                completionTime);
        state = state.commitTerminalResult(exactResult);
        checkpointPort.reached(
                AuditedSigningCheckpoint.AFTER_SUCCESS_RESULT_COMMIT_BEFORE_AUDIT);
        audit.recordSuccessOnce(new SigningSuccessAuditEvent(
                new SigningAuditEventId(operationId, SigningAuditEventPhase.TERMINAL),
                caller,
                keyHandle,
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                binding.fingerprint(),
                initialRequestTime,
                completionTime,
                SigningTerminalOutcome.SUCCESS,
                resultCommitment));
        state = state.commitTerminalAudit();
        checkpointPort.reached(
                AuditedSigningCheckpoint.AFTER_TERMINAL_AUDIT_COMMIT_BEFORE_RELEASE);
        requireReleaseEligible(state);
        checkpointPort.reached(
                AuditedSigningCheckpoint.AFTER_RESPONSE_RELEASE_BEFORE_LOCK_RELEASE);
        return exactResult.derSignature();
    }

    private byte[] replayCommittedTerminalResult(SigningRequestBinding requestedBinding) {
        SigningJournalEvent.SigningCommitted committed = journal
                .findCommittedAuditedOperation(requestedBinding.operationId())
                .orElse(null);
        if (committed == null) {
            return null;
        }

        SigningRequestBindingRelation relation = committed.binding().relationTo(requestedBinding);
        if (relation == SigningRequestBindingRelation.OPERATION_ID_CONFLICT) {
            throw new SigningOperationIdConflictException();
        }
        if (relation != SigningRequestBindingRelation.EXACT_MATCH) {
            throw new IllegalStateException("Committed signing operation binding is not replayable");
        }

        List<SigningAuditEvent> committedEvents = audit.readSigningCommitted();
        requireMatchingIntent(committed, requestedBinding, committedEvents);
        if (committed.terminalResult() instanceof SigningSuccessResult success) {
            requireMatchingSuccess(committed, requestedBinding, committedEvents);
            return success.derSignature();
        }
        if (committed.terminalResult() instanceof SigningFailureResult failure) {
            requireMatchingFailure(committed, requestedBinding, failure, committedEvents);
            throw new SigningProviderFailureException();
        }
        if (committed.terminalResult() instanceof SigningUncertainResult) {
            requireMatchingUncertain(committed, requestedBinding, committedEvents);
            throw new SigningOutcomeUncertainException();
        }
        throw new IllegalStateException("Committed signing terminal result is not replayable");
    }

    private void requireMatchingIntent(
            SigningJournalEvent.SigningCommitted committed,
            SigningRequestBinding requestedBinding,
            List<SigningAuditEvent> events) {
        SigningAuditEventId intentId = new SigningAuditEventId(
                requestedBinding.operationId(), SigningAuditEventPhase.INTENT);
        List<SigningIntentAuditEvent> matchingIntents = events.stream()
                .filter(SigningIntentAuditEvent.class::isInstance)
                .map(SigningIntentAuditEvent.class::cast)
                .filter(event -> event.eventId().equals(intentId))
                .toList();
        if (matchingIntents.size() != 1) {
            throw new IllegalStateException("Committed signing result lacks matching intent evidence");
        }
        SigningIntentAuditEvent intent = matchingIntents.getFirst();
        if (!matchesBinding(intent, requestedBinding)
                || !intent.initialRequestTime().equals(committed.initialRequestTime())
                || !intent.reservationCommitment().equals(committed.reservationCommitment())
                || !audit.committedFrameCommitment(intentId).equals(committed.intentCommitment())) {
            throw new IllegalStateException("Committed signing result has mismatched intent evidence");
        }
    }

    private static void requireMatchingSuccess(
            SigningJournalEvent.SigningCommitted committed,
            SigningRequestBinding requestedBinding,
            List<SigningAuditEvent> events) {
        SigningAuditEventId terminalId = new SigningAuditEventId(
                requestedBinding.operationId(), SigningAuditEventPhase.TERMINAL);
        long matchingSuccesses = events.stream()
                .filter(SigningSuccessAuditEvent.class::isInstance)
                .map(SigningSuccessAuditEvent.class::cast)
                .filter(event -> event.eventId().equals(terminalId)
                        && matchesBinding(event, requestedBinding)
                        && event.outcome() == SigningTerminalOutcome.SUCCESS
                        && event.initialRequestTime().equals(committed.initialRequestTime())
                        && event.occurredAt().equals(committed.completionTime())
                        && event.terminalResultCommitment()
                                .equals(committed.terminalResultCommitment()))
                .count();
        if (matchingSuccesses != 1L) {
            throw new IllegalStateException(
                    "Committed signing success lacks matching terminal audit evidence");
        }
    }

    private static void requireMatchingFailure(
            SigningJournalEvent.SigningCommitted committed,
            SigningRequestBinding requestedBinding,
            SigningFailureResult failure,
            List<SigningAuditEvent> events) {
        SigningAuditEventId terminalId = new SigningAuditEventId(
                requestedBinding.operationId(), SigningAuditEventPhase.TERMINAL);
        long matchingFailures = events.stream()
                .filter(SigningFailureAuditEvent.class::isInstance)
                .map(SigningFailureAuditEvent.class::cast)
                .filter(event -> event.eventId().equals(terminalId)
                        && matchesBinding(event, requestedBinding)
                        && event.outcome() == failure.outcome()
                        && event.initialRequestTime().equals(committed.initialRequestTime())
                        && event.occurredAt().equals(committed.completionTime())
                        && event.terminalResultCommitment()
                                .equals(committed.terminalResultCommitment()))
                .count();
        if (matchingFailures != 1L) {
            throw new IllegalStateException(
                    "Committed signing failure lacks matching terminal audit evidence");
        }
    }

    private static void requireMatchingUncertain(
            SigningJournalEvent.SigningCommitted committed,
            SigningRequestBinding requestedBinding,
            List<SigningAuditEvent> events) {
        SigningAuditEventId terminalId = new SigningAuditEventId(
                requestedBinding.operationId(), SigningAuditEventPhase.TERMINAL);
        long matchingUncertainEvents = events.stream()
                .filter(SigningUncertainAuditEvent.class::isInstance)
                .map(SigningUncertainAuditEvent.class::cast)
                .filter(event -> event.eventId().equals(terminalId)
                        && matchesBinding(event, requestedBinding)
                        && event.outcome() == SigningTerminalOutcome.OUTCOME_UNCERTAIN
                        && event.initialRequestTime().equals(committed.initialRequestTime())
                        && event.occurredAt().equals(committed.completionTime())
                        && event.terminalResultCommitment()
                                .equals(committed.terminalResultCommitment()))
                .count();
        if (matchingUncertainEvents != 1L) {
            throw new IllegalStateException(
                    "Committed signing uncertainty lacks matching terminal audit evidence");
        }
    }

    private static boolean matchesBinding(
            SigningAuditEvent event,
            SigningRequestBinding binding) {
        return event.callerIdentity().equals(binding.callerIdentity())
                && event.keyHandle().equals(binding.keyHandle())
                && event.operationKind() == binding.operationKind()
                && event.signingScheme() == binding.signingScheme()
                && event.requestFingerprint().equals(binding.fingerprint());
    }

    private static void requireReleaseEligible(SigningOperationState state) {
        if (!state.releaseEligible()) {
            throw new IllegalStateException("Audited signing result is not release eligible");
        }
    }

    private static String requireCaller(String caller) {
        if (caller == null || caller.isBlank()) {
            throw new IllegalArgumentException("Authenticated caller identity is required");
        }
        return caller;
    }

    private static void requireEligible(KeyHandle keyHandle, KeyMetadata metadata) {
        if (!metadata.state().permitsCryptographicUse()) {
            throw new KeyNotUsableException(keyHandle, metadata.state());
        }
        if (metadata.algorithm() != KmsKeyAlgorithm.EC_P256 || !metadata.permitsContentSigning()) {
            throw new KeyUsageDeniedException(keyHandle, KmsKeyUsage.SIGN);
        }
    }

}
