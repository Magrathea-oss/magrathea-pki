package com.magrathea.trustengine.application.kms.signing;

/**
 * External custody boundary for signing-result journal encryption and request-binding keys.
 *
 * <p>Implementations must keep key material outside the result journal, audit outbox, and key
 * custody directories.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-010, REQ-KMS-KEY-AUDIT-015;
 * {@code features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public interface SigningResultJournalKeyProvider {
    SigningResultJournalKeys currentKeys();

    /**
     * Supplies keys only for the exact versioned identifier retained in a journal frame.
     *
     * <p>Implementations must not substitute current keys when the retained identifier is absent.
     * Returning {@code null} or refusing the lookup means exact historical replay is unavailable.</p>
     */
    default SigningResultJournalKeys historicalKeysFor(String retainedKeyIdentifier) {
        return keysFor(retainedKeyIdentifier);
    }

    /** Compatibility form of the exact historical lookup contract. */
    SigningResultJournalKeys keysFor(String keyIdentifier);
}
