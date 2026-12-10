package com.magrathea.trustengine.application.kms.audit;

import com.magrathea.trustengine.kms.key.DestructionOperationId;
import java.util.Objects;
/**
 * A committed stable audit-event identity was reused with different event content.
 *
 * <p>The infrastructure audit serializer bounds the identity before outbox conflict detection.
 * This error exposes that non-secret identity and the stable reason token only; audit content is
 * deliberately excluded.</p>
 *
 * <p>Traceability: UC-AUDIT-REVIEW, REQ-KMS-KEY-AUDIT-005;
 * {@code features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class AuditEventIdentityConflictException extends RuntimeException {
    public static final String REASON = "AUDIT_EVENT_IDENTITY_CONFLICT";

    private final DestructionOperationId destructionOperationId;

    public AuditEventIdentityConflictException(DestructionOperationId destructionOperationId) {
        super(REASON);
        DestructionOperationId boundedIdentity = Objects.requireNonNull(
                destructionOperationId, "destructionOperationId");
        if (boundedIdentity.token().isBlank()) {
            throw new IllegalArgumentException("Audit event identity is outside supported bounds");
        }
        this.destructionOperationId = boundedIdentity;
    }

    public String reason() {
        return REASON;
    }

    public DestructionOperationId destructionOperationId() {
        return destructionOperationId;
    }
}
