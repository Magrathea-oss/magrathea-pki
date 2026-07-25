package com.magrathea.trustengine.application.kms.audit;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.signing.SigningAuditEventId;
import com.magrathea.trustengine.kms.signing.SigningAuditEventPhase;
import com.magrathea.trustengine.kms.signing.SigningAuditEventType;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import java.time.Instant;
import java.util.Objects;
/** Durable KEY_SIGNING_INTENT contract with an exact journal-reservation commitment. */
public record SigningIntentAuditEvent(
        SigningAuditEventId eventId,
        String callerIdentity,
        KeyHandle keyHandle,
        SigningOperationKind operationKind,
        SigningScheme signingScheme,
        SigningRequestFingerprint requestFingerprint,
        Instant initialRequestTime,
        String reservationCommitment) implements SigningAuditEvent {
    public SigningIntentAuditEvent {
        Objects.requireNonNull(eventId, "eventId");
        Objects.requireNonNull(callerIdentity, "callerIdentity");
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(operationKind, "operationKind");
        Objects.requireNonNull(signingScheme, "signingScheme");
        Objects.requireNonNull(requestFingerprint, "requestFingerprint");
        Objects.requireNonNull(initialRequestTime, "initialRequestTime");
        requireCommitment(reservationCommitment);
        if (callerIdentity.isBlank() || eventId.phase() != SigningAuditEventPhase.INTENT) {
            throw new IllegalArgumentException("Invalid signing intent audit event");
        }
    }

    @Override
    public SigningAuditEventType type() {
        return SigningAuditEventType.KEY_SIGNING_INTENT;
    }

    @Override
    public Instant occurredAt() {
        return initialRequestTime;
    }

    private static void requireCommitment(String commitment) {
        if (commitment == null || !commitment.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Invalid signing reservation commitment");
        }
    }
}
