package com.magrathea.trustengine.application.kms.signing;

/**
 * Stable sanitized refusal when independent signing-journal key material is unavailable.
 *
 * <p>The exception intentionally retains no external key-provider cause or detail.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-013, ADR-0011; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class SigningJournalKeyUnavailableException extends RuntimeException {
    public static final String REASON = "SIGNING_JOURNAL_KEY_UNAVAILABLE";

    public SigningJournalKeyUnavailableException() {
        super(REASON);
    }

    public String reason() {
        return REASON;
    }
}
