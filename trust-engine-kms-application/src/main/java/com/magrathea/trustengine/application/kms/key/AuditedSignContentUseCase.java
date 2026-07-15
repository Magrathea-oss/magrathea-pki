package com.magrathea.trustengine.application.kms.key;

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
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import com.magrathea.trustengine.kms.signing.SigningSuccessResult;
import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Coordinates one successful or definitely failed audited {@code signContent} operation.
 *
 * <p>The use case validates, authorizes, establishes EC-P256/SIGN eligibility, computes the
 * externally keyed versioned request fingerprint, reserves the encrypted journal, commits intent,
 * invokes the provider once, commits the exact terminal result, commits matching terminal audit
 * evidence, and only then releases the signature or stable typed failure. An exact retry verifies
 * both-store commitments and replays a fully audited success or definite failure without another
 * provider invocation or store mutation.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-002, REQ-KMS-KEY-AUDIT-006, and
 * REQ-KMS-KEY-AUDIT-008; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class AuditedSignContentUseCase {
    private static final byte[] REQUEST_FINGERPRINT_DOMAIN =
            "MAG_AUDITED_SIGN_CONTENT_REQUEST_V1".getBytes(StandardCharsets.US_ASCII);

    private final AuditedSigningAuthorizationPort authorization;
    private final RecoverableKeyCustodyPort custody;
    private final SigningResultJournalKeyProvider journalKeyProvider;
    private final SigningResultJournal journal;
    private final SigningAuditPort audit;
    private final ContentSigningProviderPort signingProvider;
    private final Clock clock;

    public AuditedSignContentUseCase(
            AuditedSigningAuthorizationPort authorization,
            RecoverableKeyCustodyPort custody,
            SigningResultJournalKeyProvider journalKeyProvider,
            SigningResultJournal journal,
            SigningAuditPort audit,
            ContentSigningProviderPort signingProvider,
            Clock clock) {
        this.authorization = Objects.requireNonNull(authorization, "authorization");
        this.custody = Objects.requireNonNull(custody, "custody");
        this.journalKeyProvider = Objects.requireNonNull(journalKeyProvider, "journalKeyProvider");
        this.journal = Objects.requireNonNull(journal, "journal");
        this.audit = Objects.requireNonNull(audit, "audit");
        this.signingProvider = Objects.requireNonNull(signingProvider, "signingProvider");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public byte[] signContent(
            String authenticatedCallerIdentity,
            SigningOperationId operationId,
            KeyHandle keyHandle,
            ContentSigningAlgorithm algorithm,
            byte[] content) {
        String caller = requireCaller(authenticatedCallerIdentity);
        Objects.requireNonNull(operationId, "operationId");
        Objects.requireNonNull(keyHandle, "keyHandle");
        if (Objects.requireNonNull(algorithm, "algorithm")
                != ContentSigningAlgorithm.SHA_256_WITH_ECDSA) {
            throw new IllegalArgumentException("Audited content-signing algorithm is unsupported");
        }
        byte[] exactContent = Objects.requireNonNull(content, "content").clone();

        authorization.authorize(caller, keyHandle);
        KeyMetadata metadata = custody.recoverCommitted(keyHandle).metadata();
        requireEligible(keyHandle, metadata);

        SigningRequestBinding binding = new SigningRequestBinding(
                operationId,
                caller,
                keyHandle,
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                fingerprint(operationId, caller, keyHandle, exactContent));
        byte[] replayedResult = replayCommittedTerminalResult(binding);
        if (replayedResult != null) {
            return replayedResult;
        }

        String reservationCommitment = journal.reserveAudited(binding);
        SigningOperationState state = SigningOperationState.reserved(binding);

        Instant intentTime = clock.instant();
        String intentCommitment = audit.recordIntentOnce(new SigningIntentAuditEvent(
                new SigningAuditEventId(operationId, SigningAuditEventPhase.INTENT),
                caller,
                keyHandle,
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                binding.fingerprint(),
                intentTime,
                reservationCommitment));
        state = state.commitIntent();

        SigningSuccessResult exactResult;
        try {
            exactResult = new SigningSuccessResult(signingProvider.signContent(
                    keyHandle, ContentSigningAlgorithm.SHA_256_WITH_ECDSA, exactContent));
        } catch (SigningProviderFailureException definiteProviderFailure) {
            SigningFailureResult exactFailure = definiteProviderFailure.failureResult();
            String resultCommitment = journal.commitAudited(binding, exactFailure, intentCommitment);
            state = state.commitTerminalResult(exactFailure);
            audit.recordFailureOnce(new SigningFailureAuditEvent(
                    new SigningAuditEventId(operationId, SigningAuditEventPhase.TERMINAL),
                    caller,
                    keyHandle,
                    SigningOperationKind.SIGN_CONTENT,
                    SigningScheme.SHA_256_WITH_ECDSA,
                    binding.fingerprint(),
                    clock.instant(),
                    SigningTerminalOutcome.FAILURE,
                    resultCommitment));
            state = state.commitTerminalAudit();
            requireReleaseEligible(state);
            throw new SigningProviderFailureException();
        }

        String resultCommitment = journal.commitAudited(binding, exactResult, intentCommitment);
        state = state.commitTerminalResult(exactResult);
        audit.recordSuccessOnce(new SigningSuccessAuditEvent(
                new SigningAuditEventId(operationId, SigningAuditEventPhase.TERMINAL),
                caller,
                keyHandle,
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                binding.fingerprint(),
                clock.instant(),
                SigningTerminalOutcome.SUCCESS,
                resultCommitment));
        state = state.commitTerminalAudit();
        requireReleaseEligible(state);
        return exactResult.derSignature();
    }

    private byte[] replayCommittedTerminalResult(SigningRequestBinding requestedBinding) {
        CommittedAuditedSigningOperation committed = journal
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
        throw new IllegalStateException("Committed signing terminal result is not replayable");
    }

    private void requireMatchingIntent(
            CommittedAuditedSigningOperation committed,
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
                || !intent.reservationCommitment().equals(committed.reservationCommitment())
                || !audit.committedFrameCommitment(intentId).equals(committed.intentCommitment())) {
            throw new IllegalStateException("Committed signing result has mismatched intent evidence");
        }
    }

    private static void requireMatchingSuccess(
            CommittedAuditedSigningOperation committed,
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
                        && event.terminalResultCommitment()
                                .equals(committed.terminalResultCommitment()))
                .count();
        if (matchingSuccesses != 1L) {
            throw new IllegalStateException(
                    "Committed signing success lacks matching terminal audit evidence");
        }
    }

    private static void requireMatchingFailure(
            CommittedAuditedSigningOperation committed,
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
                        && event.terminalResultCommitment()
                                .equals(committed.terminalResultCommitment()))
                .count();
        if (matchingFailures != 1L) {
            throw new IllegalStateException(
                    "Committed signing failure lacks matching terminal audit evidence");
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

    private SigningRequestFingerprint fingerprint(
            SigningOperationId operationId,
            String caller,
            KeyHandle keyHandle,
            byte[] content) {
        SigningResultJournalKeys keys = journalKeyProvider.currentKeys();
        if (keys == null) {
            throw new IllegalStateException("External signing-result journal keys are unavailable");
        }
        try {
            ByteArrayOutputStream canonicalBytes = new ByteArrayOutputStream();
            try (DataOutputStream canonical = new DataOutputStream(canonicalBytes)) {
                writeCanonical(canonical, REQUEST_FINGERPRINT_DOMAIN);
                writeCanonical(canonical, operationId.token().getBytes(StandardCharsets.US_ASCII));
                writeCanonical(canonical, caller.getBytes(StandardCharsets.UTF_8));
                writeCanonical(canonical, keyHandle.token().getBytes(StandardCharsets.UTF_8));
                writeCanonical(canonical, KmsKeyAlgorithm.EC_P256.wireToken()
                        .getBytes(StandardCharsets.US_ASCII));
                writeCanonical(canonical, SigningOperationKind.SIGN_CONTENT.wireToken()
                        .getBytes(StandardCharsets.US_ASCII));
                writeCanonical(canonical, SigningScheme.SHA_256_WITH_ECDSA.wireToken()
                        .getBytes(StandardCharsets.US_ASCII));
                writeCanonical(canonical, content);
            }
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(keys.requestBindingKey(), "HmacSHA256"));
            return new SigningRequestFingerprint(mac.doFinal(canonicalBytes.toByteArray()));
        } catch (GeneralSecurityException | IOException failure) {
            throw new IllegalStateException("Cannot compute audited signing request fingerprint", failure);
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

    private static void writeCanonical(DataOutputStream output, byte[] value) throws IOException {
        output.writeInt(value.length);
        output.write(value);
    }
}
