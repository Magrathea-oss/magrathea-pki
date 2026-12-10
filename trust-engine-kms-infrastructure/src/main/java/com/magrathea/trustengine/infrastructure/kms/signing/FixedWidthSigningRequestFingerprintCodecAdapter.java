package com.magrathea.trustengine.infrastructure.kms.signing;

import com.magrathea.trustengine.application.kms.signing.InvalidSigningRequestFingerprintEncodingException;
import com.magrathea.trustengine.application.kms.signing.SigningRequestFingerprintCodecPort;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;

/** Encodes the established 32-byte, big-endian fingerprint representation. */
public final class FixedWidthSigningRequestFingerprintCodecAdapter
        implements SigningRequestFingerprintCodecPort {
    private static final int ENCODED_BYTES = 4 * Long.BYTES;

    @Override
    public byte[] encode(SigningRequestFingerprint fingerprint) {
        Objects.requireNonNull(fingerprint, "fingerprint must not be null");
        return ByteBuffer.allocate(ENCODED_BYTES).order(ByteOrder.BIG_ENDIAN)
                .putLong(fingerprint.word0())
                .putLong(fingerprint.word1())
                .putLong(fingerprint.word2())
                .putLong(fingerprint.word3())
                .array();
    }

    @Override
    public SigningRequestFingerprint decode(byte[] encoded) {
        if (encoded == null || encoded.length != ENCODED_BYTES) {
            throw new InvalidSigningRequestFingerprintEncodingException();
        }
        ByteBuffer input = ByteBuffer.wrap(encoded).order(ByteOrder.BIG_ENDIAN);
        return new SigningRequestFingerprint(
                input.getLong(), input.getLong(), input.getLong(), input.getLong());
    }
}
