package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.signing.InvalidSigningRequestFingerprintException;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;

import java.util.Arrays;

public class SigningRequestFingerprintSpec extends SigningRequestFingerprintSpecSupport {
    /**
     * ADR 0011; REQ-KMS-KEY-AUDIT-009/010 — features/kms/key-audit.feature
     */
    public void it_preserves_only_an_exact_32_byte_opaque_commitment_as_an_immutable_value() {
        byte[] suppliedBytes = new byte[32];
        suppliedBytes[0] = 7;

        shouldBeARecord();
        beConstructedWith(suppliedBytes);

        byte[] expectedBytes = suppliedBytes.clone();
        SigningRequestFingerprint fingerprint = new SigningRequestFingerprint(suppliedBytes);
        suppliedBytes[0] = 9;
        shouldEqual(Arrays.equals(fingerprint.bytes(), expectedBytes), true);

        byte[] exposedBytes = fingerprint.bytes();
        exposedBytes[0] = 11;
        shouldEqual(Arrays.equals(fingerprint.bytes(), expectedBytes), true);

        byte[] equalBytes = new byte[32];
        equalBytes[0] = 7;
        SigningRequestFingerprint equalFingerprint = new SigningRequestFingerprint(equalBytes);
        shouldEqual(fingerprint, equalFingerprint);
        shouldEqual(fingerprint.hashCode(), equalFingerprint.hashCode());

        assertInvalidFingerprint(null);
        assertInvalidFingerprint(new byte[] {18, 52});
        assertInvalidFingerprint(new byte[31]);
        assertInvalidFingerprint(new byte[33]);
    }

    private void assertInvalidFingerprint(byte[] invalidBytes) {
        try {
            new SigningRequestFingerprint(invalidBytes);
            throw new AssertionError("Expected an invalid signing request fingerprint to be rejected");
        } catch (InvalidSigningRequestFingerprintException invalidFingerprint) {
            shouldEqual(invalidFingerprint.code(), "INVALID_SIGNING_REQUEST_FINGERPRINT");
            shouldEqual(
                    invalidFingerprint.getMessage(),
                    "SigningRequestFingerprint must contain exactly 32 opaque bytes");
            shouldEqual(invalidFingerprint.getMessage().contains("18"), false);
            shouldEqual(invalidFingerprint.getMessage().contains("52"), false);
        }
    }
}
