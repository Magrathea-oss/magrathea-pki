package spec.com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.encryption.InvalidNonceAuthorityException;
import com.magrathea.trustengine.kms.encryption.NonceAuthority;
import com.magrathea.trustengine.kms.encryption.NonceFixedField;
import com.magrathea.trustengine.kms.key.KeyHandle;

public class NonceAuthoritySpec extends NonceAuthoritySpecSupport {

    /**
     * Accepted ADR 0013; REQ-KMS-ENCRYPTION-005 cases 01 and 04 —
     * features/kms/key-encryption.feature.
     */
    public void it_creates_the_immutable_canonical_nonce_version_1_authority() {
        byte[] suppliedFixedField = {0, 1, 2, 3, 4, 5, 6, (byte) 255};
        KeyHandle exactHandle = new KeyHandle("key-e\u0301");
        NonceFixedField fixedField = new NonceFixedField(suppliedFixedField);

        shouldBeARecord();
        beConstructedWith(exactHandle, fixedField);

        NonceAuthority authority = new NonceAuthority(exactHandle, fixedField);
        shouldEqual(authority.keyHandle(), exactHandle);
        shouldEqual(authority.fixedField(), fixedField);

        suppliedFixedField[0] = 99;
        byte[] exposedFixedField = authority.fixedField().bytes();
        exposedFixedField[0] = 99;
        shouldEqual(authority.fixedField(), fixedField);

        NonceAuthority equalAuthority = new NonceAuthority(
                new KeyHandle("key-e\u0301"),
                new NonceFixedField(new byte[] {0, 1, 2, 3, 4, 5, 6, (byte) 255}));
        shouldEqual(authority, equalAuthority);
        shouldEqual(authority.hashCode(), equalAuthority.hashCode());

        assertInvalidAuthority(() -> new NonceAuthority(null, fixedField));
        assertInvalidAuthority(() -> new NonceAuthority(exactHandle, null));
    }

    private void assertInvalidAuthority(Runnable construction) {
        try {
            construction.run();
            throw new AssertionError("Expected an invalid nonce authority to be rejected");
        } catch (IllegalArgumentException invalidAuthority) {
            shouldEqual(
                    invalidAuthority.getClass().getName(),
                    "com.magrathea.trustengine.kms.encryption.InvalidNonceAuthorityException");
            shouldEqual(invalidAuthority.getMessage(), "Nonce authority values are invalid");
            shouldEqual(invalidAuthority.getMessage().contains("key-e"), false);
        }
    }
}
