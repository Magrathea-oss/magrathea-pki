package spec.com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.encryption.AuditEnvelope;
import com.magrathea.trustengine.kms.key.KeyHandle;

import java.util.Arrays;

public class AuditEnvelopeSpec extends AuditEnvelopeSpecSupport {
    private static final int MAX_CIPHERTEXT_LENGTH = 1_048_576;

    /**
     * ADR 0013; REQ-KMS-ENCRYPTION-001 — features/kms/key-encryption.feature.
     */
    public void it_is_the_immutable_strictly_canonical_audit_envelope() {
        shouldBeARecord();
        KeyHandle keyHandle = new KeyHandle("opaque-key");
        byte[] nonce = sequence(12, 1);
        byte[] ciphertext = new byte[0];
        byte[] tag = sequence(16, 21);
        beConstructedWith(keyHandle, nonce, ciphertext, tag);
        keyHandle().shouldReturn(keyHandle);

        AuditEnvelope emptyEnvelope = new AuditEnvelope(keyHandle, nonce, ciphertext, tag);
        shouldEqual(emptyEnvelope.keyHandle(), keyHandle);
        shouldEqual(Arrays.equals(emptyEnvelope.nonce(), nonce), true);
        shouldEqual(Arrays.equals(emptyEnvelope.ciphertext(), ciphertext), true);
        shouldEqual(Arrays.equals(emptyEnvelope.tag(), tag), true);

        byte[] maximumNonce = sequence(12, 41);
        byte[] maximumCiphertext = sequence(MAX_CIPHERTEXT_LENGTH, 61);
        byte[] maximumTag = sequence(16, 81);
        AuditEnvelope maximumEnvelope = new AuditEnvelope(
                new KeyHandle("h".repeat(255)), maximumNonce, maximumCiphertext, maximumTag);
        shouldEqual(Arrays.equals(maximumEnvelope.nonce(), maximumNonce), true);
        shouldEqual(Arrays.equals(maximumEnvelope.ciphertext(), maximumCiphertext), true);
        shouldEqual(Arrays.equals(maximumEnvelope.tag(), maximumTag), true);

        AuditEnvelope equalEnvelope = new AuditEnvelope(
                new KeyHandle("h".repeat(255)), maximumNonce, maximumCiphertext, maximumTag);
        shouldEqual(maximumEnvelope, equalEnvelope);
        shouldEqual(maximumEnvelope.hashCode(), equalEnvelope.hashCode());

        assertDefensiveByteOwnership();
        assertInvalidConstruction();
    }

    private void assertDefensiveByteOwnership() {
        byte[] nonce = sequence(12, 101);
        byte[] ciphertext = sequence(32, 121);
        byte[] tag = sequence(16, 161);
        AuditEnvelope envelope = new AuditEnvelope(new KeyHandle("opaque"), nonce, ciphertext, tag);

        nonce[0] = 0;
        ciphertext[0] = 0;
        tag[0] = 0;
        shouldEqual(Arrays.equals(envelope.nonce(), sequence(12, 101)), true);
        shouldEqual(Arrays.equals(envelope.ciphertext(), sequence(32, 121)), true);
        shouldEqual(Arrays.equals(envelope.tag(), sequence(16, 161)), true);

        byte[] exposedNonce = envelope.nonce();
        byte[] exposedCiphertext = envelope.ciphertext();
        byte[] exposedTag = envelope.tag();
        exposedNonce[0] = 0;
        exposedCiphertext[0] = 0;
        exposedTag[0] = 0;
        shouldEqual(Arrays.equals(envelope.nonce(), sequence(12, 101)), true);
        shouldEqual(Arrays.equals(envelope.ciphertext(), sequence(32, 121)), true);
        shouldEqual(Arrays.equals(envelope.tag(), sequence(16, 161)), true);
    }

    private void assertInvalidConstruction() {
        assertInvalidEnvelope(() -> new AuditEnvelope(null, new byte[12], new byte[0], new byte[16]));
        assertInvalidEnvelope(() -> new AuditEnvelope(new KeyHandle("handle"), null, new byte[0], new byte[16]));
        assertInvalidEnvelope(() -> new AuditEnvelope(new KeyHandle("handle"), new byte[11], new byte[0], new byte[16]));
        assertInvalidEnvelope(() -> new AuditEnvelope(new KeyHandle("handle"), new byte[13], new byte[0], new byte[16]));
        assertInvalidEnvelope(() -> new AuditEnvelope(new KeyHandle("handle"), new byte[12], null, new byte[16]));
        assertInvalidEnvelope(() -> new AuditEnvelope(
                new KeyHandle("handle"), new byte[12], new byte[MAX_CIPHERTEXT_LENGTH + 1], new byte[16]));
        assertInvalidEnvelope(() -> new AuditEnvelope(new KeyHandle("handle"), new byte[12], new byte[0], null));
        assertInvalidEnvelope(() -> new AuditEnvelope(new KeyHandle("handle"), new byte[12], new byte[0], new byte[15]));
        assertInvalidEnvelope(() -> new AuditEnvelope(new KeyHandle("handle"), new byte[12], new byte[0], new byte[17]));
    }

    private void assertInvalidEnvelope(Runnable behavior) {
        try {
            behavior.run();
            throw new AssertionError("Expected an invalid audit envelope to be rejected");
        } catch (IllegalArgumentException invalidEnvelope) {
            shouldEqual(invalidEnvelope.getClass().getName(),
                    "com.magrathea.trustengine.kms.encryption.InvalidMagraeadEnvelopeException");
            shouldEqual(invalidEnvelope.getMessage(), "MAGRAEAD envelope is invalid");
        }
    }

    private byte[] sequence(int length, int start) {
        byte[] bytes = new byte[length];
        for (int index = 0; index < length; index++) {
            bytes[index] = (byte) (start + index);
        }
        return bytes;
    }
}
