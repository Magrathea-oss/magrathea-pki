package com.magrathea.trustengine.application.kms.key;

/**
 * External custody boundary for signing-result journal encryption and request-binding keys.
 *
 * <p>Implementations must keep key material outside the result journal, audit outbox, and key
 * custody directories.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-010;
 * {@code features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public interface SigningResultJournalKeyProvider {
    SigningResultJournalKeys currentKeys();

    SigningResultJournalKeys keysFor(String keyIdentifier);
}
