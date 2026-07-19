package spec.com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.encryption.MagraeadEnvelope;
import com.magrathea.trustengine.kms.key.KeyHandle;

import java.lang.reflect.InvocationTargetException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class MagraeadEnvelopeSpec extends MagraeadEnvelopeSpecSupport {
    private static final byte[] MAGIC = "MAGRAEAD".getBytes(StandardCharsets.US_ASCII);
    private static final int MAX_CIPHERTEXT_LENGTH = 1_048_576;
    private static final int MAX_ENVELOPE_LENGTH = 1_048_877;

    /**
     * ADR 0013; REQ-KMS-ENCRYPTION-001 — features/kms/key-encryption.feature.
     */
    public void it_is_the_immutable_strictly_canonical_magraead_version_1_envelope() {
        shouldBeARecord();
        KeyHandle keyHandle = new KeyHandle("opaque-key");
        byte[] nonce = sequence(12, 1);
        byte[] ciphertext = new byte[0];
        byte[] tag = sequence(16, 21);
        beConstructedWith(keyHandle, nonce, ciphertext, tag);
        keyHandle().shouldReturn(keyHandle);

        byte[] keyHandleBytes = keyHandle.token().getBytes(StandardCharsets.UTF_8);
        byte[] emptyBytes = canonicalBytes(keyHandleBytes, nonce, ciphertext, tag);
        MagraeadEnvelope emptyEnvelope = new MagraeadEnvelope(keyHandle, nonce, ciphertext, tag);
        shouldEqual(emptyEnvelope.keyHandle(), keyHandle);
        shouldEqual(Arrays.equals(emptyEnvelope.nonce(), nonce), true);
        shouldEqual(Arrays.equals(emptyEnvelope.ciphertext(), ciphertext), true);
        shouldEqual(Arrays.equals(emptyEnvelope.tag(), tag), true);
        shouldEqual(Arrays.equals(emptyEnvelope.encode(), emptyBytes), true);
        shouldEqual(MagraeadEnvelope.parse(emptyBytes), emptyEnvelope);
        shouldEqual(Arrays.equals(emptyEnvelope.canonicalAad(), canonicalAad(keyHandleBytes, 0)), true);

        byte[] maximumHandle = "h".repeat(255).getBytes(StandardCharsets.UTF_8);
        byte[] maximumNonce = sequence(12, 41);
        byte[] maximumCiphertext = sequence(MAX_CIPHERTEXT_LENGTH, 61);
        byte[] maximumTag = sequence(16, 81);
        byte[] maximumBytes = canonicalBytes(maximumHandle, maximumNonce, maximumCiphertext, maximumTag);
        MagraeadEnvelope maximumEnvelope = MagraeadEnvelope.parse(maximumBytes);

        shouldEqual(maximumBytes.length, MAX_ENVELOPE_LENGTH);
        shouldEqual(Arrays.equals(maximumEnvelope.encode(), maximumBytes), true);
        shouldEqual(Arrays.equals(maximumEnvelope.canonicalAad(),
                canonicalAad(maximumHandle, MAX_CIPHERTEXT_LENGTH)), true);
        shouldEqual(maximumEnvelope, new MagraeadEnvelope(
                new KeyHandle("h".repeat(255)), maximumNonce, maximumCiphertext, maximumTag));
        shouldEqual(maximumEnvelope.hashCode(), MagraeadEnvelope.parse(maximumBytes).hashCode());

        byte[] decomposedHandle = "e\u0301".getBytes(StandardCharsets.UTF_8);
        byte[] decomposedBytes = canonicalBytes(decomposedHandle, nonce, new byte[0], tag);
        shouldEqual(Arrays.equals(MagraeadEnvelope.parse(decomposedBytes).encode(), decomposedBytes), true);
        shouldEqual(MagraeadEnvelope.parse(decomposedBytes).keyHandle().token(), "e\u0301");

        assertDefensiveByteOwnership();
        assertStrictMalformedBoundaries(emptyBytes, keyHandleBytes.length);
        assertInvalidConstruction();
    }

    /**
     * ADR 0013; REQ-KMS-ENCRYPTION-001 — features/kms/key-encryption.feature.
     */
    public void it_constructs_exact_canonical_aad_before_ciphertext_and_tag_exist() {
        KeyHandle exactHandle = new KeyHandle("e\u0301");
        byte[] exactHandleBytes = exactHandle.token().getBytes(StandardCharsets.UTF_8);
        byte[] expectedEmptyAad = canonicalAad(exactHandleBytes, 0);

        byte[] exposedAad = MagraeadEnvelope.canonicalAad(exactHandle, 0);
        shouldEqual(Arrays.equals(exposedAad, expectedEmptyAad), true);
        exposedAad[0] = 0;
        shouldEqual(Arrays.equals(MagraeadEnvelope.canonicalAad(exactHandle, 0), expectedEmptyAad), true);

        KeyHandle maximumHandle = new KeyHandle("h".repeat(255));
        byte[] maximumHandleBytes = maximumHandle.token().getBytes(StandardCharsets.UTF_8);
        shouldEqual(Arrays.equals(
                MagraeadEnvelope.canonicalAad(maximumHandle, MAX_CIPHERTEXT_LENGTH),
                canonicalAad(maximumHandleBytes, MAX_CIPHERTEXT_LENGTH)), true);

        MagraeadEnvelope existingEnvelope = new MagraeadEnvelope(
                exactHandle, new byte[12], sequence(11, 31), new byte[16]);
        shouldEqual(Arrays.equals(
                existingEnvelope.canonicalAad(),
                MagraeadEnvelope.canonicalAad(exactHandle, 11)), true);

        assertInvalidEnvelope(() -> MagraeadEnvelope.canonicalAad(null, 0));
        assertInvalidEnvelope(() -> MagraeadEnvelope.canonicalAad(exactHandle, -1));
        assertInvalidEnvelope(() -> MagraeadEnvelope.canonicalAad(
                exactHandle, MAX_CIPHERTEXT_LENGTH + 1));
    }

    private void assertDefensiveByteOwnership() {
        byte[] nonce = sequence(12, 101);
        byte[] ciphertext = sequence(32, 121);
        byte[] tag = sequence(16, 161);
        MagraeadEnvelope envelope = new MagraeadEnvelope(new KeyHandle("opaque"), nonce, ciphertext, tag);
        byte[] expected = envelope.encode();

        nonce[0] = 0;
        ciphertext[0] = 0;
        tag[0] = 0;
        shouldEqual(Arrays.equals(envelope.encode(), expected), true);

        byte[] exposedNonce = envelope.nonce();
        byte[] exposedCiphertext = envelope.ciphertext();
        byte[] exposedTag = envelope.tag();
        byte[] exposedAad = envelope.canonicalAad();
        byte[] exposedEncoding = envelope.encode();
        exposedNonce[0] = 0;
        exposedCiphertext[0] = 0;
        exposedTag[0] = 0;
        exposedAad[0] = 0;
        exposedEncoding[0] = 0;
        shouldEqual(Arrays.equals(envelope.encode(), expected), true);
    }

    private void assertStrictMalformedBoundaries(byte[] validEmptyEnvelope, int keyHandleLength) {
        assertInvalidEnvelope((byte[]) null);
        for (int length = 0; length < validEmptyEnvelope.length; length++) {
            assertInvalidEnvelope(Arrays.copyOf(validEmptyEnvelope, length));
        }
        assertInvalidEnvelope(Arrays.copyOf(validEmptyEnvelope, validEmptyEnvelope.length + 1));
        assertInvalidEnvelope(new byte[MAX_ENVELOPE_LENGTH + 1]);

        assertInvalidEnvelope(changed(validEmptyEnvelope, 0, (byte) 'X'));
        assertInvalidEnvelope(changed(validEmptyEnvelope, 8, (byte) 2));
        assertInvalidEnvelope(changed(validEmptyEnvelope, 9, (byte) 2));
        assertInvalidEnvelope(changed(validEmptyEnvelope, 11, (byte) 1));
        assertInvalidEnvelope(withUnsignedShort(validEmptyEnvelope, 12, 256));
        int cipherTextLengthOffset = 26 + keyHandleLength;
        assertInvalidEnvelope(withUnsignedInt(validEmptyEnvelope, cipherTextLengthOffset, 1));
        assertInvalidEnvelope(withUnsignedInt(validEmptyEnvelope, cipherTextLengthOffset, 1_048_577L));
        assertInvalidEnvelope(withUnsignedInt(validEmptyEnvelope, cipherTextLengthOffset, 0xffff_ffffL));

        byte[] malformedUtf8 = canonicalBytes(new byte[] {(byte) 0x80},
                sequence(12, 1), new byte[0], sequence(16, 21));
        assertInvalidEnvelope(malformedUtf8);
    }

    private void assertInvalidConstruction() {
        assertInvalidEnvelope(() -> new MagraeadEnvelope(null, new byte[12], new byte[0], new byte[16]));
        assertInvalidEnvelope(() -> new MagraeadEnvelope(new KeyHandle("handle"), null, new byte[0], new byte[16]));
        assertInvalidEnvelope(() -> new MagraeadEnvelope(new KeyHandle("handle"), new byte[11], new byte[0], new byte[16]));
        assertInvalidEnvelope(() -> new MagraeadEnvelope(new KeyHandle("handle"), new byte[13], new byte[0], new byte[16]));
        assertInvalidEnvelope(() -> new MagraeadEnvelope(new KeyHandle("handle"), new byte[12], null, new byte[16]));
        assertInvalidEnvelope(() -> new MagraeadEnvelope(
                new KeyHandle("handle"), new byte[12], new byte[MAX_CIPHERTEXT_LENGTH + 1], new byte[16]));
        assertInvalidEnvelope(() -> new MagraeadEnvelope(new KeyHandle("handle"), new byte[12], new byte[0], null));
        assertInvalidEnvelope(() -> new MagraeadEnvelope(new KeyHandle("handle"), new byte[12], new byte[0], new byte[15]));
        assertInvalidEnvelope(() -> new MagraeadEnvelope(new KeyHandle("handle"), new byte[12], new byte[0], new byte[17]));
    }

    private void assertInvalidEnvelope(byte[] invalidBytes) {
        assertInvalidEnvelope(() -> MagraeadEnvelope.parse(invalidBytes));
    }

    private void assertInvalidEnvelope(Runnable behavior) {
        try {
            behavior.run();
            throw new AssertionError("Expected an invalid MAGRAEAD envelope to be rejected");
        } catch (IllegalArgumentException invalidEnvelope) {
            shouldEqual(invalidEnvelope.getClass().getName(),
                    "com.magrathea.trustengine.kms.encryption.InvalidMagraeadEnvelopeException");
            shouldEqual(readCode(invalidEnvelope), "INVALID_MAGRAEAD_ENVELOPE");
            shouldEqual(invalidEnvelope.getMessage(), "MAGRAEAD envelope is invalid");
        }
    }

    private String readCode(IllegalArgumentException invalidEnvelope) {
        try {
            return (String) invalidEnvelope.getClass().getMethod("code").invoke(invalidEnvelope);
        } catch (NoSuchMethodException | IllegalAccessException | InvocationTargetException reflectionFailure) {
            throw new AssertionError("Expected a stable typed MAGRAEAD envelope failure", reflectionFailure);
        }
    }

    private byte[] canonicalBytes(byte[] handle, byte[] nonce, byte[] ciphertext, byte[] tag) {
        return ByteBuffer.allocate(46 + handle.length + ciphertext.length)
                .put(MAGIC)
                .put((byte) 1)
                .put((byte) 1)
                .putShort((short) 0)
                .putShort((short) handle.length)
                .put(handle)
                .put(nonce)
                .putInt(ciphertext.length)
                .put(ciphertext)
                .put(tag)
                .array();
    }

    private byte[] canonicalAad(byte[] handle, int ciphertextLength) {
        return ByteBuffer.allocate(18 + handle.length)
                .put(MAGIC)
                .put((byte) 1)
                .put((byte) 1)
                .putShort((short) 0)
                .putShort((short) handle.length)
                .put(handle)
                .putInt(ciphertextLength)
                .array();
    }

    private byte[] changed(byte[] source, int index, byte replacement) {
        byte[] changed = source.clone();
        changed[index] = replacement;
        return changed;
    }

    private byte[] withUnsignedShort(byte[] source, int offset, int value) {
        byte[] changed = source.clone();
        ByteBuffer.wrap(changed).putShort(offset, (short) value);
        return changed;
    }

    private byte[] withUnsignedInt(byte[] source, int offset, long value) {
        byte[] changed = source.clone();
        ByteBuffer.wrap(changed).putInt(offset, (int) value);
        return changed;
    }

    private byte[] sequence(int length, int start) {
        byte[] bytes = new byte[length];
        for (int index = 0; index < length; index++) {
            bytes[index] = (byte) (start + index);
        }
        return bytes;
    }
}
