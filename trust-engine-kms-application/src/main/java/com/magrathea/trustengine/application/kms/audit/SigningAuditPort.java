package com.magrathea.trustengine.application.kms.audit;

import com.magrathea.trustengine.kms.signing.SigningAuditEventId;
import java.util.List;
/**
 * Durable append/read boundary for the signing-specific audit schema.
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-002, REQ-KMS-KEY-AUDIT-006, and
 * REQ-KMS-KEY-AUDIT-008 and REQ-KMS-KEY-AUDIT-014; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public interface SigningAuditPort {
    /** Durably appends exactly one intent and returns its complete-frame commitment. */
    String recordIntentOnce(SigningIntentAuditEvent event);

    /** Durably appends exactly one successful terminal event and returns its frame commitment. */
    String recordSuccessOnce(SigningSuccessAuditEvent event);

    /** Durably appends exactly one definite-failure terminal event. */
    String recordFailureOnce(SigningFailureAuditEvent event);

    /** Durably appends exactly one outcome-uncertain terminal event. */
    String recordUncertainOnce(SigningUncertainAuditEvent event);

    /** Reads complete checksum-valid signing events without exposing terminal result payloads. */
    List<SigningAuditEvent> readSigningCommitted();

    /** Returns the domain-separated commitment of one complete committed audit frame. */
    String committedFrameCommitment(SigningAuditEventId eventId);
}
