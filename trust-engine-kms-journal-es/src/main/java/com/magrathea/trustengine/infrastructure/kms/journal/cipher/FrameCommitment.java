package com.magrathea.trustengine.infrastructure.kms.journal.cipher;

import com.magrathea.trustengine.kms.signing.SigningOperationId;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;

/**
 * Computes and validates frame commitments for the signing-result journal.
 */
public final class FrameCommitment {
    private FrameCommitment() {}

    public static String frameCommitment(byte[] domain, byte[] frame) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(domain);
            digest.update(frame);
            return HexFormat.of().formatHex(digest.digest());
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is unavailable", impossible);
        }
    }

    public static String fixedReservationCommitment(
            String keyIdentifier,
            SigningOperationId operationId,
            byte[] requestBindingTag,
            int terminalCapacityBytes,
            Instant initialRequestTime) throws IOException {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(initialRequestTime == null
                    ? FrameConstants.fixedReservationCommitmentDomain()
                    : FrameConstants.timedReservationCommitmentDomain());
            WireStreamHelper.updateCanonical(digest,
                    WireHelper.boundedUtf8(
                            keyIdentifier, FrameConstants.MAX_KEY_IDENTIFIER_BYTES, "key identifier"));
            WireStreamHelper.updateCanonical(digest,
                    operationId.token().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            WireStreamHelper.updateCanonical(digest, requestBindingTag);
            digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(terminalCapacityBytes).array());
            if (initialRequestTime != null)
                digest.update(InstantCodec.encodedInstant(initialRequestTime));
            return HexFormat.of().formatHex(digest.digest());
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is unavailable", impossible);
        }
    }

    public static void requireCommitment(String commitment) throws IOException {
        if (commitment == null || !commitment.matches("[0-9a-f]{64}"))
            throw new IOException("Invalid commitment format");
    }
}
