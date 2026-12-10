package spec.com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.encryption.NonceFixedField;
import com.magrathea.trustengine.kms.encryption.NonceHighWater;

import java.lang.reflect.InvocationTargetException;

public class NonceHighWaterSpec extends NonceHighWaterSpecSupport {
    private static final long EXHAUSTED = 1L << 32;

    /**
     * ADR 0013; REQ-KMS-ENCRYPTION-005 and REQ-KMS-ENCRYPTION-006.
     */
    public void it_reserves_unsigned_counters_with_exact_nonce_components_until_exhausted() {
        shouldBeARecord();
        beConstructedWith(0L);

        assertInvalidHighWater(-1L);
        assertInvalidHighWater(EXHAUSTED + 1L);

        NonceFixedField fixedField = new NonceFixedField(0x800123456789ABCDL);
        NonceHighWater.Reservation first = new NonceHighWater(0L).reserve(fixedField);
        shouldEqual(first.selectedCounter(), 0L);
        shouldEqual(first.nextHighWater(), new NonceHighWater(1L));
        shouldEqual(first.fixedField(), fixedField);

        NonceHighWater.Reservation bigEndian =
                new NonceHighWater(0x01020304L).reserve(fixedField);
        shouldEqual(bigEndian.selectedCounter(), 0x01020304L);
        shouldEqual(bigEndian.fixedField(), fixedField);

        NonceHighWater.Reservation equalFirst =
                new NonceHighWater(0L).reserve(new NonceFixedField(0x800123456789ABCDL));
        shouldEqual(first, equalFirst);
        shouldEqual(first.hashCode(), equalFirst.hashCode());
        shouldEqual(first.equals(bigEndian), false);

        NonceHighWater.Reservation last =
                new NonceHighWater(EXHAUSTED - 1L).reserve(fixedField);
        shouldEqual(last.selectedCounter(), 0xffff_ffffL);
        shouldEqual(last.nextHighWater(), new NonceHighWater(EXHAUSTED));
        shouldEqual(last.fixedField(), fixedField);

        assertExhausted(new NonceHighWater(EXHAUSTED), fixedField);
    }

    private void assertInvalidHighWater(long invalidValue) {
        try {
            new NonceHighWater(invalidValue);
            throw new AssertionError("Expected invalid nonce high-water to be rejected");
        } catch (IllegalArgumentException invalidHighWater) {
            shouldEqual(
                    invalidHighWater.getClass().getName(),
                    "com.magrathea.trustengine.kms.encryption.InvalidNonceHighWaterException");
            shouldEqual(readCode(invalidHighWater), "INVALID_NONCE_HIGH_WATER");
            shouldEqual(
                    invalidHighWater.getMessage(),
                    "NonceHighWater must be between 0 and 4294967296 inclusive");
        }
    }

    private void assertExhausted(NonceHighWater exhausted, NonceFixedField fixedField) {
        try {
            exhausted.reserve(fixedField);
            throw new AssertionError("Expected nonce reservation to be permanently exhausted");
        } catch (IllegalStateException exhaustion) {
            shouldEqual(
                    exhaustion.getClass().getName(),
                    "com.magrathea.trustengine.kms.encryption.EncryptionNonceExhaustedException");
            shouldEqual(readCode(exhaustion), "ENCRYPTION_NONCE_EXHAUSTED");
            shouldEqual(exhaustion.getMessage(), "No encryption nonce reservations remain");
        }
    }

    private String readCode(RuntimeException failure) {
        try {
            return (String) failure.getClass().getMethod("code").invoke(failure);
        } catch (NoSuchMethodException | IllegalAccessException | InvocationTargetException reflectionFailure) {
            throw new AssertionError("Expected a stable typed nonce failure", reflectionFailure);
        }
    }
}
