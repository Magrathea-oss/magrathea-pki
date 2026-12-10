package com.magrathea.trustengine.application.kms.signing;

import java.util.Arrays;
/**
 * Independent AES-256-GCM and HMAC-SHA-256 key material supplied by external custody.
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-010;
 * {@code features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class SigningResultJournalKeys {
    public static final int KEY_BYTES = 32;
    private final String keyIdentifier;
    private final byte[] encryptionKey;
    private final byte[] requestBindingKey;

    public SigningResultJournalKeys(
            String keyIdentifier,
            byte[] encryptionKey,
            byte[] requestBindingKey) {
        if (keyIdentifier == null
                || keyIdentifier.isBlank()
                || encryptionKey == null
                || encryptionKey.length != KEY_BYTES
                || requestBindingKey == null
                || requestBindingKey.length != KEY_BYTES
                || Arrays.equals(encryptionKey, requestBindingKey)) {
            throw new IllegalArgumentException("Invalid signing-result journal key contract");
        }
        this.keyIdentifier = keyIdentifier;
        this.encryptionKey = encryptionKey.clone();
        this.requestBindingKey = requestBindingKey.clone();
    }

    public String keyIdentifier() {
        return keyIdentifier;
    }

    public byte[] encryptionKey() {
        return encryptionKey.clone();
    }

    public byte[] requestBindingKey() {
        return requestBindingKey.clone();
    }
}
