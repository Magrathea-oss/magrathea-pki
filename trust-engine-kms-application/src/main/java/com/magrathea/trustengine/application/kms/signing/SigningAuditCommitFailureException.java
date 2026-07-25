package com.magrathea.trustengine.application.kms.signing;

/**
 * Stable sanitized operational failure when required signing audit evidence is not durable.
 *
 * <p>The exception intentionally retains no outbox, filesystem, provider, or fault cause detail.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-014, ADR-0011; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class SigningAuditCommitFailureException extends RuntimeException {
    public static final String REASON = "SIGNING_AUDIT_COMMIT_FAILURE";

    public SigningAuditCommitFailureException() {
        super(REASON);
    }

    public String reason() {
        return REASON;
    }
}
