package spec.com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.encryption.NonceFixedField;

import java.lang.reflect.InvocationTargetException;
import java.util.Arrays;

public class NonceFixedFieldSpec extends NonceFixedFieldSpecSupport {
    /**
     * ADR 0013; REQ-KMS-KEY-LIFECYCLE-002 and REQ-KMS-PLAINTEXT-CUSTODY-017.
     */
    public void it_preserves_exactly_eight_opaque_bytes_as_an_immutable_value() {
        byte[] suppliedBytes = {0, 1, 2, 3, 4, 5, 6, (byte) 255};

        shouldBeARecord();
        beConstructedWith(suppliedBytes);

        byte[] expectedBytes = suppliedBytes.clone();
        NonceFixedField fixedField = new NonceFixedField(suppliedBytes);
        suppliedBytes[0] = 9;
        shouldEqual(Arrays.equals(fixedField.bytes(), expectedBytes), true);

        byte[] exposedBytes = fixedField.bytes();
        exposedBytes[1] = 10;
        shouldEqual(Arrays.equals(fixedField.bytes(), expectedBytes), true);

        NonceFixedField equalFixedField = new NonceFixedField(expectedBytes.clone());
        shouldEqual(fixedField, equalFixedField);
        shouldEqual(fixedField.hashCode(), equalFixedField.hashCode());

        byte[] differentBytes = expectedBytes.clone();
        differentBytes[7] = 7;
        shouldEqual(fixedField.equals(new NonceFixedField(differentBytes)), false);

        assertInvalidFixedField(null);
        assertInvalidFixedField(new byte[0]);
        assertInvalidFixedField(new byte[] {18, 52});
        assertInvalidFixedField(new byte[7]);
        assertInvalidFixedField(new byte[9]);
    }

    private void assertInvalidFixedField(byte[] invalidBytes) {
        try {
            new NonceFixedField(invalidBytes);
            throw new AssertionError("Expected an invalid nonce fixed field to be rejected");
        } catch (IllegalArgumentException invalidFixedField) {
            shouldEqual(
                    invalidFixedField.getClass().getName(),
                    "com.magrathea.trustengine.kms.encryption.InvalidNonceFixedFieldException");
            shouldEqual(readCode(invalidFixedField), "INVALID_NONCE_FIXED_FIELD");
            shouldEqual(
                    invalidFixedField.getMessage(),
                    "NonceFixedField must contain exactly 8 opaque bytes");
            shouldEqual(invalidFixedField.getMessage().contains("18"), false);
            shouldEqual(invalidFixedField.getMessage().contains("52"), false);
        }
    }

    private String readCode(IllegalArgumentException invalidFixedField) {
        try {
            return (String) invalidFixedField.getClass().getMethod("code").invoke(invalidFixedField);
        } catch (NoSuchMethodException | IllegalAccessException | InvocationTargetException reflectionFailure) {
            throw new AssertionError("Expected a stable typed nonce fixed field failure", reflectionFailure);
        }
    }
}
