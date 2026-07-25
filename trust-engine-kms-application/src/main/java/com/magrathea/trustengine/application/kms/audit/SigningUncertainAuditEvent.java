package com.magrathea.trustengine.application.kms.audit;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.signing.SigningAuditEventId;
import com.magrathea.trustengine.kms.signing.SigningAuditEventPhase;
import com.magrathea.trustengine.kms.signing.SigningAuditEventType;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;
import java.time.Instant;
import java.util.Objects;
/** Durable uncertainty evidence linked to an encrypted SigningUncertainResult. */
public record SigningUncertainAuditEvent(
        SigningAuditEventId eventId,
        String callerIdentity,
        KeyHandle keyHandle,
        SigningOperationKind operationKind,
        SigningScheme signingScheme,
        SigningRequestFingerprint requestFingerprint,
        Instant initialRequestTime,
        Instant occurredAt,
        SigningTerminalOutcome outcome,
        String terminalResultCommitment) implements SigningAuditEvent {
    public SigningUncertainAuditEvent {
        Objects.requireNonNull(eventId, "eventId");
        Objects.requireNonNull(callerIdentity, "callerIdentity");
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(operationKind, "operationKind");
        Objects.requireNonNull(signingScheme, "signingScheme");
        Objects.requireNonNull(requestFingerprint, "requestFingerprint");
        Objects.requireNonNull(initialRequestTime, "initialRequestTime");
        Objects.requireNonNull(occurredAt, "occurredAt");
        Objects.requireNonNull(outcome, "outcome");
        if (callerIdentity.isBlank()
                || eventId.phase() != SigningAuditEventPhase.TERMINAL
                || outcome != SigningTerminalOutcome.OUTCOME_UNCERTAIN
                || terminalResultCommitment == null
                || !terminalResultCommitment.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Invalid signing uncertainty audit event");
        }
    }

    @Override
    public SigningAuditEventType type() {
        return SigningAuditEventType.KEY_SIGNING_OUTCOME_UNCERTAIN;
    }
}
