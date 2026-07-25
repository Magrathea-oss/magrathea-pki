package com.magrathea.trustengine.application.kms.signing;

/**
 * Stable fail-closed result for invalid signing-result journal framing or authentication.
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-010;
 * {@code features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class SigningJournalIntegrityException extends RuntimeException {
    public static final String REASON = "SIGNING_JOURNAL_INTEGRITY_FAILURE";

    public SigningJournalIntegrityException() {
        super(REASON);
    }

    public String reason() {
        return REASON;
    }
}
