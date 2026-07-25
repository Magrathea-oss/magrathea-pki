package com.magrathea.trustengine.application.kms.audit;

import com.magrathea.trustengine.kms.key.DestructionOperationId;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
/**
 * A committed stable audit-event identity was reused with different event content.
 *
 * <p>The error exposes only the bounded, non-secret destruction operation identity and the stable
 * reason token; committed or attempted audit content is deliberately excluded.</p>
 *
 * <p>Traceability: UC-AUDIT-REVIEW, REQ-KMS-KEY-AUDIT-005;
 * {@code features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class AuditEventIdentityConflictException extends RuntimeException {
    public static final String REASON = "AUDIT_EVENT_IDENTITY_CONFLICT";

    private static final int MAX_DESTRUCTION_OPERATION_ID_BYTES = 255;

    private final DestructionOperationId destructionOperationId;

    public AuditEventIdentityConflictException(DestructionOperationId destructionOperationId) {
        super(REASON);
        DestructionOperationId boundedIdentity = Objects.requireNonNull(
                destructionOperationId, "destructionOperationId");
        int identityBytes = boundedIdentity.token().getBytes(StandardCharsets.UTF_8).length;
        if (boundedIdentity.token().isBlank()
                || identityBytes > MAX_DESTRUCTION_OPERATION_ID_BYTES) {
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
