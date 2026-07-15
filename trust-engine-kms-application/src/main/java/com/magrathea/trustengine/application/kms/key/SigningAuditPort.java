package com.magrathea.trustengine.application.kms.key;

import java.util.List;

/**
 * Durable append/read boundary for the signing-specific audit schema.
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-002 and REQ-KMS-KEY-AUDIT-006; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public interface SigningAuditPort {
    /** Durably appends exactly one intent and returns its complete-frame commitment. */
    String recordIntentOnce(SigningIntentAuditEvent event);

    /** Durably appends exactly one successful terminal event and returns its frame commitment. */
    String recordSuccessOnce(SigningSuccessAuditEvent event);

    /** Durably appends exactly one definite-failure terminal event. */
    String recordFailureOnce(SigningFailureAuditEvent event);

    /** Reads complete checksum-valid signing events without exposing terminal result payloads. */
    List<SigningAuditEvent> readSigningCommitted();
}
