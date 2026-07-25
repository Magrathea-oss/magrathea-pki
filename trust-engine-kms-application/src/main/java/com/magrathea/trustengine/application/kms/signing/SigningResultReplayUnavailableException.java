package com.magrathea.trustengine.application.kms.signing;

/**
 * Stable sanitized refusal when an exact retained signing result cannot be replayed.
 *
 * <p>The exception intentionally retains no external key-provider cause, retained key identifier,
 * or provider-specific detail. It never grants permission to reserve or sign again.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-015, ADR-0011; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class SigningResultReplayUnavailableException extends RuntimeException {
    public static final String REASON = "SIGNING_RESULT_REPLAY_UNAVAILABLE";

    public SigningResultReplayUnavailableException() {
        super(REASON);
    }

    public String reason() {
        return REASON;
    }
}
