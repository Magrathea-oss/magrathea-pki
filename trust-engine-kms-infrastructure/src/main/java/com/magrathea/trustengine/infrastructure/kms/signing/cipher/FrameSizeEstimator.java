package com.magrathea.trustengine.infrastructure.kms.signing.cipher;

import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import java.io.IOException;

/**
 * Estimates the full frame size for a given key identifier, operation ID, and plaintext length.
 */
public final class FrameSizeEstimator {
    private FrameSizeEstimator() {
    }

    /**
     * Computes the total frame size in bytes.
     */
    public static int frameSize(
            String keyIdentifier,
            SigningOperationId operationId,
            int plaintextBytes) throws IOException {
        byte[] encodedKeyIdentifier = WireHelper.boundedUtf8(
                keyIdentifier, SigningResultJournalKeys.MAX_KEY_IDENTIFIER_BYTES,
                "key identifier");
        byte[] operationToken = WireHelper.boundedUtf8(
                operationId.token(), FrameConstants.MAX_OPERATION_ID_BYTES,
                "operation identity");
        int aadLength = Integer.BYTES
                + Short.BYTES + Short.BYTES + Long.BYTES
                + Short.BYTES + encodedKeyIdentifier.length
                + Short.BYTES + operationToken.length
                + Short.BYTES + FrameConstants.REQUEST_BINDING_BYTES
                + Short.BYTES + Integer.BYTES;
        int ciphertextLength = plaintextBytes + FrameConstants.GCM_TAG_BITS / Byte.SIZE;
        return Integer.BYTES + Integer.BYTES + aadLength
                + FrameConstants.GCM_NONCE_BYTES + ciphertextLength;
    }
}
