package com.magrathea.trustengine.kms.encryption;

import java.util.Arrays;
import java.util.Objects;

public record NonceHighWater(long value) {
    private static final long EXHAUSTED = 1L << 32;
    private static final int NONCE_LENGTH = 12;
    private static final int COUNTER_OFFSET = 8;

    public NonceHighWater {
        if (value < 0 || value > EXHAUSTED) {
            throw new InvalidNonceHighWaterException();
        }
    }

    public Reservation reserve(NonceFixedField fixedField) {
        if (value == EXHAUSTED) {
            throw new EncryptionNonceExhaustedException();
        }

        byte[] nonce = Arrays.copyOf(
                Objects.requireNonNull(fixedField, "fixedField").bytes(),
                NONCE_LENGTH);
        nonce[COUNTER_OFFSET] = (byte) (value >>> 24);
        nonce[COUNTER_OFFSET + 1] = (byte) (value >>> 16);
        nonce[COUNTER_OFFSET + 2] = (byte) (value >>> 8);
        nonce[COUNTER_OFFSET + 3] = (byte) value;
        return new Reservation(value, new NonceHighWater(value + 1), nonce);
    }

    public static final class Reservation {
        private final long selectedCounter;
        private final NonceHighWater nextHighWater;
        private final byte[] nonce;

        private Reservation(
                long selectedCounter,
                NonceHighWater nextHighWater,
                byte[] nonce) {
            this.selectedCounter = selectedCounter;
            this.nextHighWater = nextHighWater;
            this.nonce = nonce.clone();
        }

        public long selectedCounter() {
            return selectedCounter;
        }

        public NonceHighWater nextHighWater() {
            return nextHighWater;
        }

        public byte[] nonce() {
            return nonce.clone();
        }

        @Override
        public boolean equals(Object candidate) {
            return this == candidate
                    || candidate instanceof Reservation other
                    && selectedCounter == other.selectedCounter
                    && nextHighWater.equals(other.nextHighWater)
                    && Arrays.equals(nonce, other.nonce);
        }

        @Override
        public int hashCode() {
            int result = Long.hashCode(selectedCounter);
            result = 31 * result + nextHighWater.hashCode();
            return 31 * result + Arrays.hashCode(nonce);
        }
    }
}
