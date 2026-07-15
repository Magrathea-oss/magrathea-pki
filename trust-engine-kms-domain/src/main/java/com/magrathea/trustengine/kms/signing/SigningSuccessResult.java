package com.magrathea.trustengine.kms.signing;

import java.math.BigInteger;
import java.util.Arrays;

public record SigningSuccessResult(byte[] derSignature) implements SigningTerminalResult {
    private static final int MAX_DER_BYTES = 72;
    private static final BigInteger P256_ORDER = new BigInteger(
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            16);

    public SigningSuccessResult {
        if (derSignature == null) {
            throw new InvalidSigningProviderResultException();
        }
        derSignature = derSignature.clone();
        if (!isValidP256DerSignature(derSignature)) {
            throw new InvalidSigningProviderResultException();
        }
    }

    @Override
    public byte[] derSignature() {
        return derSignature.clone();
    }

    @Override
    public boolean equals(Object candidate) {
        return this == candidate
                || candidate instanceof SigningSuccessResult other
                && Arrays.equals(derSignature, other.derSignature);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(derSignature);
    }

    @Override
    public SigningTerminalOutcome outcome() {
        return SigningTerminalOutcome.SUCCESS;
    }

    private static boolean isValidP256DerSignature(byte[] derSignature) {
        if (derSignature.length < 8
                || derSignature.length > MAX_DER_BYTES
                || unsigned(derSignature[0]) != 0x30
                || unsigned(derSignature[1]) != derSignature.length - 2) {
            return false;
        }

        int secondIntegerOffset = endOfValidScalar(derSignature, 2);
        return secondIntegerOffset >= 0
                && endOfValidScalar(derSignature, secondIntegerOffset) == derSignature.length;
    }

    private static int endOfValidScalar(byte[] derSignature, int offset) {
        if (offset + 2 > derSignature.length || unsigned(derSignature[offset]) != 0x02) {
            return -1;
        }

        int scalarLength = unsigned(derSignature[offset + 1]);
        int scalarOffset = offset + 2;
        int scalarEnd = scalarOffset + scalarLength;
        if (scalarLength == 0 || scalarLength > 33 || scalarEnd > derSignature.length) {
            return -1;
        }

        int first = unsigned(derSignature[scalarOffset]);
        if ((first & 0x80) != 0
                || first == 0 && (scalarLength == 1
                || (unsigned(derSignature[scalarOffset + 1]) & 0x80) == 0)) {
            return -1;
        }

        BigInteger scalar = new BigInteger(
                1,
                Arrays.copyOfRange(derSignature, scalarOffset, scalarEnd));
        return scalar.signum() > 0 && scalar.compareTo(P256_ORDER) < 0 ? scalarEnd : -1;
    }

    private static int unsigned(byte value) {
        return value & 0xff;
    }
}
