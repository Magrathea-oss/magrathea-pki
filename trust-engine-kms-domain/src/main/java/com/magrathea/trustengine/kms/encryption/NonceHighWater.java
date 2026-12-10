package com.magrathea.trustengine.kms.encryption;

import java.util.Objects;

public record NonceHighWater(long value) {
    private static final long EXHAUSTED = 1L << 32;

    public NonceHighWater {
        if (value < 0 || value > EXHAUSTED) {
            throw new InvalidNonceHighWaterException();
        }
    }

    public Reservation reserve(NonceFixedField fixedField) {
        if (value == EXHAUSTED) {
            throw new EncryptionNonceExhaustedException();
        }

        return new Reservation(
                value,
                new NonceHighWater(value + 1),
                Objects.requireNonNull(fixedField, "fixedField"));
    }

    public record Reservation(
            long selectedCounter,
            NonceHighWater nextHighWater,
            NonceFixedField fixedField) {
        public Reservation {
            Objects.requireNonNull(fixedField, "fixedField");
        }
    }
}
