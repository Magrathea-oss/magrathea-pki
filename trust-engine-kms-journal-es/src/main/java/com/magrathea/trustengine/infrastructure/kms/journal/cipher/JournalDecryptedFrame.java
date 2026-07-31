package com.magrathea.trustengine.infrastructure.kms.journal.cipher;

import com.magrathea.trustengine.kms.signing.SigningOperationId;

/**
 * Decrypted frame data from a signing-result journal frame.
 */
public record JournalDecryptedFrame(
        short frameType,
        String keyIdentifier,
        SigningOperationId operationId,
        byte[] requestBindingTag,
        byte[] nonce,
        byte[] plaintext) {
}
