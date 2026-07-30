package com.magrathea.trustengine.infrastructure.kms.signing.cipher;

import com.magrathea.trustengine.kms.signing.SigningOperationId;

/**
 * Parsed authenticated AAD header from a signing-result journal frame.
 */
public record JournalParsedAad(
        short frameType,
        String keyIdentifier,
        SigningOperationId operationId,
        byte[] requestBindingTag,
        int nonceLength,
        int ciphertextLength) {
}
