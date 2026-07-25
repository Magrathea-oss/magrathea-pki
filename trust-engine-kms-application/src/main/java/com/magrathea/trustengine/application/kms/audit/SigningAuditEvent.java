package com.magrathea.trustengine.application.kms.audit;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.signing.SigningAuditEventId;
import com.magrathea.trustengine.kms.signing.SigningAuditEventType;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import java.time.Instant;
/**
 * Non-secret durable audit representation for one audited signing protocol event.
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-002 and REQ-KMS-KEY-AUDIT-006; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public sealed interface SigningAuditEvent
        permits SigningIntentAuditEvent,
                SigningSuccessAuditEvent,
                SigningFailureAuditEvent,
                SigningUncertainAuditEvent {
    SigningAuditEventId eventId();

    SigningAuditEventType type();

    String callerIdentity();

    KeyHandle keyHandle();

    SigningOperationKind operationKind();

    SigningScheme signingScheme();

    SigningRequestFingerprint requestFingerprint();

    /** The one application time captured before the durable journal reservation. */
    Instant initialRequestTime();

    /** The intent time or terminal completion time represented by this event. */
    Instant occurredAt();
}
