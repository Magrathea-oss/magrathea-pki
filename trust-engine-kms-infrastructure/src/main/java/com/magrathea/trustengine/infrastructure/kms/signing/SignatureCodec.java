package com.magrathea.trustengine.infrastructure.kms.signing;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * Stateless binary codec for DER-encoded ECDSA signatures (P-256).
 *
 * <p>Validates and inspects DER-encoded P-256 ECDSA signatures without any domain logic, adapter
 * behavior, or application orchestration.</p>
 */
public final class SignatureCodec {

    private static final int MAX_DER_BYTES = 72;
    private static final BigInteger P256_ORDER = new BigInteger(
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16);

    private SignatureCodec() {
    }

    /**
     * Validates a DER-encoded P-256 ECDSA signature.
     *
     * <p>Checks: DER sequence structure, tag identifiers, scalar length bounds, no leading zero
     * violations, and scalar values within the P-256 order.</p>
     *
     * @param derEncoded the DER-encoded signature bytes
     * @return true if the signature is a well-formed P-256 DER encoding
     */
    public static boolean validateDerSignature(byte[] derEncoded) {
        if (derEncoded == null) {
            return false;
        }
        if (derEncoded.length < 8
                || derEncoded.length > MAX_DER_BYTES
                || unsigned(derEncoded[0]) != 0x30
                || unsigned(derEncoded[1]) != derEncoded.length - 2) {
            return false;
        }

        int secondIntegerOffset = endOfValidScalar(derEncoded, 2);
        return secondIntegerOffset >= 0
                && endOfValidScalar(derEncoded, secondIntegerOffset) == derEncoded.length;
    }

    /**
     * Parses the DER sequence length from the first two bytes of a DER-encoded signature.
     *
     * <p>Per DER, the second byte of a sequence is the length of the remaining content (total
     * minus the tag and length byte).</p>
     *
     * @param derEncoded the DER-encoded signature bytes; must not be null and at least 2 bytes
     * @return the declared sequence content length, or -1 if the encoding is too short or the
     *         first byte is not a DER sequence tag (0x30)
     */
    public static int parseDerSequenceLength(byte[] derEncoded) {
        if (derEncoded == null || derEncoded.length < 2) {
            return -1;
        }
        if (unsigned(derEncoded[0]) != 0x30) {
            return -1;
        }
        return unsigned(derEncoded[1]);
    }

    private static int endOfValidScalar(byte[] derEncoded, int offset) {
        if (offset + 2 > derEncoded.length || unsigned(derEncoded[offset]) != 0x02) {
            return -1;
        }

        int scalarLength = unsigned(derEncoded[offset + 1]);
        int scalarOffset = offset + 2;
        int scalarEnd = scalarOffset + scalarLength;
        if (scalarLength == 0
                || scalarLength > 33
                || scalarEnd > derEncoded.length) {
            return -1;
        }

        int first = unsigned(derEncoded[scalarOffset]);
        if ((first & 0x80) != 0
                || first == 0 && (scalarLength == 1
                || (unsigned(derEncoded[scalarOffset + 1]) & 0x80) == 0)) {
            return -1;
        }

        BigInteger scalar = new BigInteger(
                1,
                Arrays.copyOfRange(derEncoded, scalarOffset, scalarEnd));
        return scalar.signum() > 0 && scalar.compareTo(P256_ORDER) < 0 ? scalarEnd : -1;
    }

    private static int unsigned(byte value) {
        return value & 0xff;
    }
}
