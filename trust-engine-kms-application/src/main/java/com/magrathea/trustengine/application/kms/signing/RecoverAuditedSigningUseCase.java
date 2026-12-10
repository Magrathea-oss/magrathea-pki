package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.application.kms.signing.profile.ContentSigningProfile;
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
import com.magrathea.trustengine.kms.signing.SigningSuccessPayload;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import com.magrathea.trustengine.kms.signing.SigningUncertainResult;
import com.magrathea.trustengine.kms.signing.journal.SigningJournalEvent;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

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
 * Reconciles one exact audited {@code signContent} command after both durable stores reopen.
 *
 * <p>Recovery never owns or invokes a signing-provider port. A pre-intent operation returns empty
 * so the original admission may continue. Durable intent without a complete result is completed
 * as uncertainty. A complete exact result receives only missing matching terminal audit evidence
 * and is then replayable. Recovery owns the same exclusive local protocol lease as original
 * audited signing while it reads or reconciles either durable store.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-007, REQ-KMS-KEY-AUDIT-012,
 * REQ-KMS-KEY-AUDIT-014 through REQ-KMS-KEY-AUDIT-017, ADR-0011; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class RecoverAuditedSigningUseCase {
    private final AuditedSigningAuthorizationPort authorization;
    private final RecoverableKeyCustodyPort custody;
    private final SigningResultJournal journal;
    private final SigningAuditPort audit;
    private final AuditedSigningProtocolLock protocolLock;
    private final Clock clock;
    private final AuditedSigningRequestBindingFactory bindingFactory;

    public RecoverAuditedSigningUseCase(
            AuditedSigningAuthorizationPort authorization,
            RecoverableKeyCustodyPort custody,
            SigningResultJournalKeyProvider journalKeyProvider,
            SigningResultJournal journal,
            SigningAuditPort audit,
            AuditedSigningProtocolLock protocolLock,
            Clock clock,
            SigningRequestFingerprintPort fingerprintPort) {
        this.authorization = Objects.requireNonNull(authorization, "authorization");
        this.custody = Objects.requireNonNull(custody, "custody");
        this.journal = Objects.requireNonNull(journal, "journal");
        this.audit = Objects.requireNonNull(audit, "audit");
        this.protocolLock = Objects.requireNonNull(protocolLock, "protocolLock");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.bindingFactory = new AuditedSigningRequestBindingFactory(
                journalKeyProvider, fingerprintPort);
    }

    public Optional<SigningTerminalResult> recover(
            String authenticatedCallerIdentity,
            SigningOperationId operationId,
            KeyHandle keyHandle,
            ContentSigningAlgorithm algorithm,
            byte[] content) {
        return recoverBound(authenticatedCallerIdentity, operationId, keyHandle, algorithm, null, content);
    }

    public Optional<SigningTerminalResult> recoverProfiled(String caller, SigningOperationId operationId,
            KeyHandle keyHandle, ContentSigningProfile profile, byte[] content) {
        return recoverBound(caller, operationId, keyHandle, profile.algorithm(), profile.revision(), content);
    }

    private Optional<SigningTerminalResult> recoverBound(String authenticatedCallerIdentity,
            SigningOperationId operationId, KeyHandle keyHandle, ContentSigningAlgorithm algorithm,
            String profileRevision, byte[] content) {
        String caller = requireCaller(authenticatedCallerIdentity);
        Objects.requireNonNull(operationId, "operationId");
        Objects.requireNonNull(keyHandle, "keyHandle");
        if (Objects.requireNonNull(algorithm, "algorithm")
                != ContentSigningAlgorithm.SHA_256_WITH_ECDSA) {
            throw new IllegalArgumentException("Audited content-signing algorithm is unsupported");
        }
        byte[] exactContent = Objects.requireNonNull(content, "content").clone();

        AuditedSigningProtocolLock.Lease lease = protocolLock.acquire();
        try {
            return recoverWhileLocked(caller, operationId, keyHandle, exactContent, profileRevision);
        } finally {
            lease.close();
        }
    }

    private Optional<SigningTerminalResult> recoverWhileLocked(
            String caller,
            SigningOperationId operationId,
            KeyHandle keyHandle,
            byte[] exactContent, String profileRevision) {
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

        if (profileRevision != null) {
            new SigningOperationAdmission(journal).rejectConflict(binding);
        }
        SigningJournalEvent.SigningSlotReserved reservation =
                journal.findCommittedReservation(binding).orElse(null);
        List<SigningAuditEvent> events = audit.readSigningCommitted();
        List<SigningAuditEvent> operationEvents = events.stream()
                .filter(event -> event.eventId().operationId().equals(operationId))
                .toList();
        if (reservation == null) {
            if (!operationEvents.isEmpty()
                    || journal.findCommittedAuditedOperation(operationId).isPresent()) {
                throw new SigningJournalIntegrityException();
            }
            return Optional.empty();
        }

        SigningIntentAuditEvent intent = findIntent(binding, reservation, operationEvents);
        SigningJournalEvent.SigningCommitted terminal =
                journal.findCommittedAuditedOperation(operationId).orElse(null);
        if (intent == null) {
            if (terminal != null || !operationEvents.isEmpty()) {
                throw new SigningJournalIntegrityException();
            }
            return Optional.empty();
        }

        String intentCommitment = audit.committedFrameCommitment(intent.eventId());
        SigningOperationState state = SigningOperationState.reserved(binding).commitIntent();
        if (terminal == null) {
            requireNoTerminalAudit(operationEvents, operationId);
            SigningUncertainResult uncertain = new SigningUncertainResult();
            Instant completionTime = clock.instant();
            String resultCommitment = journal.commitAudited(
                    binding,
                    uncertain,
                    intentCommitment,
                    reservation.initialRequestTime(),
                    completionTime);
            state = state.commitTerminalResult(uncertain);
            audit.recordUncertainOnce(new SigningUncertainAuditEvent(
                    terminalEventId(operationId),
                    caller,
                    keyHandle,
                    SigningOperationKind.SIGN_CONTENT,
                    SigningScheme.SHA_256_WITH_ECDSA,
                    binding.fingerprint(),
                    reservation.initialRequestTime(),
                    completionTime,
                    SigningTerminalOutcome.OUTCOME_UNCERTAIN,
                    resultCommitment));
            state = state.commitTerminalAudit();
            requireReleaseEligible(state);
            return Optional.of(uncertain);
        }

        requireExactTerminalBinding(terminal, binding, reservation, intentCommitment);
        SigningTerminalResult result = terminal.terminalResult();
        state = state.commitTerminalResult(result);
        List<SigningAuditEvent> terminalEvents = terminalEvents(operationEvents, operationId);
        if (terminalEvents.isEmpty()) {
            appendMissingTerminalAudit(binding, result, terminal);
        } else {
            requireMatchingTerminalAudit(terminalEvents, binding, result, terminal);
        }
        state = state.commitTerminalAudit();
        requireReleaseEligible(state);
        return Optional.of(result);
    }

    private SigningIntentAuditEvent findIntent(
            SigningRequestBinding binding,
            SigningJournalEvent.SigningSlotReserved reservation,
            List<SigningAuditEvent> operationEvents) {
        SigningAuditEventId intentId = new SigningAuditEventId(
                binding.operationId(), SigningAuditEventPhase.INTENT);
        List<SigningIntentAuditEvent> intents = operationEvents.stream()
                .filter(SigningIntentAuditEvent.class::isInstance)
                .map(SigningIntentAuditEvent.class::cast)
                .filter(event -> event.eventId().equals(intentId))
                .toList();
        if (intents.isEmpty()) {
            return null;
        }
        if (intents.size() != 1) {
            throw new SigningJournalIntegrityException();
        }
        SigningIntentAuditEvent intent = intents.getFirst();
        if (!matchesBinding(intent, binding)
                || !intent.initialRequestTime().equals(reservation.initialRequestTime())
                || !intent.reservationCommitment().equals(reservation.reservationCommitment())) {
            throw new SigningJournalIntegrityException();
        }
        return intent;
    }

    private static void requireExactTerminalBinding(
            SigningJournalEvent.SigningCommitted terminal,
            SigningRequestBinding binding,
            SigningJournalEvent.SigningSlotReserved reservation,
            String intentCommitment) {
        SigningRequestBindingRelation relation = terminal.binding().relationTo(binding);
        if (relation == SigningRequestBindingRelation.OPERATION_ID_CONFLICT) {
            throw new SigningOperationIdConflictException();
        }
        if (relation != SigningRequestBindingRelation.EXACT_MATCH
                || !terminal.initialRequestTime().equals(reservation.initialRequestTime())
                || !terminal.reservationCommitment().equals(reservation.reservationCommitment())
                || !terminal.intentCommitment().equals(intentCommitment)) {
            throw new SigningJournalIntegrityException();
        }
    }

    private void appendMissingTerminalAudit(
            SigningRequestBinding binding,
            SigningTerminalResult result,
            SigningJournalEvent.SigningCommitted terminal) {
        SigningAuditEventId eventId = terminalEventId(binding.operationId());
        String resultCommitment = terminal.terminalResultCommitment();
        if (result instanceof SigningSuccessPayload) {
            audit.recordSuccessOnce(new SigningSuccessAuditEvent(
                    eventId,
                    binding.callerIdentity(),
                    binding.keyHandle(),
                    binding.operationKind(),
                    binding.signingScheme(),
                    binding.fingerprint(),
                    terminal.initialRequestTime(),
                    terminal.completionTime(),
                    SigningTerminalOutcome.SUCCESS,
                    resultCommitment));
        } else if (result instanceof SigningFailureResult) {
            audit.recordFailureOnce(new SigningFailureAuditEvent(
                    eventId,
                    binding.callerIdentity(),
                    binding.keyHandle(),
                    binding.operationKind(),
                    binding.signingScheme(),
                    binding.fingerprint(),
                    terminal.initialRequestTime(),
                    terminal.completionTime(),
                    SigningTerminalOutcome.FAILURE,
                    resultCommitment));
        } else if (result instanceof SigningUncertainResult) {
            audit.recordUncertainOnce(new SigningUncertainAuditEvent(
                    eventId,
                    binding.callerIdentity(),
                    binding.keyHandle(),
                    binding.operationKind(),
                    binding.signingScheme(),
                    binding.fingerprint(),
                    terminal.initialRequestTime(),
                    terminal.completionTime(),
                    SigningTerminalOutcome.OUTCOME_UNCERTAIN,
                    resultCommitment));
        } else {
            throw new SigningJournalIntegrityException();
        }
    }

    private static void requireMatchingTerminalAudit(
            List<SigningAuditEvent> terminalEvents,
            SigningRequestBinding binding,
            SigningTerminalResult result,
            SigningJournalEvent.SigningCommitted terminal) {
        if (terminalEvents.size() != 1) {
            throw new SigningJournalIntegrityException();
        }
        SigningAuditEvent event = terminalEvents.getFirst();
        String resultCommitment = terminal.terminalResultCommitment();
        boolean exactTypeAndOutcome = switch (result) {
            case SigningSuccessPayload ignored -> event instanceof SigningSuccessAuditEvent success
                    && success.outcome() == SigningTerminalOutcome.SUCCESS
                    && success.terminalResultCommitment().equals(resultCommitment);
            case SigningFailureResult ignored -> event instanceof SigningFailureAuditEvent failure
                    && failure.outcome() == SigningTerminalOutcome.FAILURE
                    && failure.terminalResultCommitment().equals(resultCommitment);
            case SigningUncertainResult ignored -> event instanceof SigningUncertainAuditEvent uncertain
                    && uncertain.outcome() == SigningTerminalOutcome.OUTCOME_UNCERTAIN
                    && uncertain.terminalResultCommitment().equals(resultCommitment);
        };
        if (!exactTypeAndOutcome
                || !event.initialRequestTime().equals(terminal.initialRequestTime())
                || !event.occurredAt().equals(terminal.completionTime())
                || !matchesBinding(event, binding)) {
            throw new SigningJournalIntegrityException();
        }
    }

    private static void requireNoTerminalAudit(
            List<SigningAuditEvent> operationEvents,
            SigningOperationId operationId) {
        if (!terminalEvents(operationEvents, operationId).isEmpty()) {
            throw new SigningJournalIntegrityException();
        }
    }

    private static List<SigningAuditEvent> terminalEvents(
            List<SigningAuditEvent> operationEvents,
            SigningOperationId operationId) {
        SigningAuditEventId terminalId = terminalEventId(operationId);
        return operationEvents.stream()
                .filter(event -> event.eventId().equals(terminalId))
                .toList();
    }

    private static SigningAuditEventId terminalEventId(SigningOperationId operationId) {
        return new SigningAuditEventId(operationId, SigningAuditEventPhase.TERMINAL);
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
            throw new IllegalStateException("Recovered audited signing result is not release eligible");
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
