package com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.key.KeyHandle;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public record MagraeadEnvelope(KeyHandle keyHandle, byte[] nonce, byte[] ciphertext, byte[] tag) {
    private static final byte[] MAGIC = "MAGRAEAD".getBytes(StandardCharsets.US_ASCII);
    private static final int FORMAT_VERSION = 1;
    private static final int AES_256_GCM_SCHEME_ID = 1;
    private static final int MAX_KEY_HANDLE_LENGTH = 255;
    private static final int NONCE_LENGTH = 12;
    private static final int MAX_CIPHERTEXT_LENGTH = 1_048_576;
    private static final int TAG_LENGTH = 16;
    private static final int KEY_HANDLE_OFFSET = 14;
    private static final int FIXED_ENVELOPE_LENGTH = 46;
    private static final int MAX_ENVELOPE_LENGTH = 1_048_877;

    public MagraeadEnvelope {
        if (keyHandle == null
                || nonce == null
                || nonce.length != NONCE_LENGTH
                || ciphertext == null
                || ciphertext.length > MAX_CIPHERTEXT_LENGTH
                || tag == null
                || tag.length != TAG_LENGTH) {
            throw new InvalidMagraeadEnvelopeException();
        }
        byte[] keyHandleBytes = keyHandle.token().getBytes(StandardCharsets.UTF_8);
        if (keyHandleBytes.length > MAX_KEY_HANDLE_LENGTH) {
            throw new InvalidMagraeadEnvelopeException();
        }
        nonce = nonce.clone();
        ciphertext = ciphertext.clone();
        tag = tag.clone();
    }

    public static MagraeadEnvelope parse(byte[] encoded) {
        if (encoded == null
                || encoded.length < FIXED_ENVELOPE_LENGTH
                || encoded.length > MAX_ENVELOPE_LENGTH
                || !hasMagic(encoded)
                || unsignedByte(encoded[8]) != FORMAT_VERSION
                || unsignedByte(encoded[9]) != AES_256_GCM_SCHEME_ID
                || unsignedShort(encoded, 10) != 0) {
            throw new InvalidMagraeadEnvelopeException();
        }

        int keyHandleLength = unsignedShort(encoded, 12);
        if (keyHandleLength > MAX_KEY_HANDLE_LENGTH) {
            throw new InvalidMagraeadEnvelopeException();
        }

        long nonceOffset = Math.addExact((long) KEY_HANDLE_OFFSET, keyHandleLength);
        long ciphertextLengthOffset = Math.addExact(nonceOffset, NONCE_LENGTH);
        long minimumTotal = Math.addExact(Math.addExact(ciphertextLengthOffset, Integer.BYTES), TAG_LENGTH);
        if (minimumTotal > encoded.length) {
            throw new InvalidMagraeadEnvelopeException();
        }

        long ciphertextLength = unsignedInt(encoded, Math.toIntExact(ciphertextLengthOffset));
        if (ciphertextLength > MAX_CIPHERTEXT_LENGTH) {
            throw new InvalidMagraeadEnvelopeException();
        }
        long exactTotal = Math.addExact(minimumTotal, ciphertextLength);
        if (exactTotal != encoded.length || exactTotal > MAX_ENVELOPE_LENGTH) {
            throw new InvalidMagraeadEnvelopeException();
        }

        KeyHandle keyHandle = strictKeyHandle(encoded, keyHandleLength);
        int nonceStart = Math.toIntExact(nonceOffset);
        int ciphertextStart = Math.toIntExact(Math.addExact(ciphertextLengthOffset, Integer.BYTES));
        int tagStart = Math.toIntExact(Math.addExact((long) ciphertextStart, ciphertextLength));
        return new MagraeadEnvelope(
                keyHandle,
                Arrays.copyOfRange(encoded, nonceStart, nonceStart + NONCE_LENGTH),
                Arrays.copyOfRange(encoded, ciphertextStart, tagStart),
                Arrays.copyOfRange(encoded, tagStart, tagStart + TAG_LENGTH));
    }

    public byte[] encode() {
        byte[] keyHandleBytes = keyHandle.token().getBytes(StandardCharsets.UTF_8);
        return ByteBuffer.allocate(FIXED_ENVELOPE_LENGTH + keyHandleBytes.length + ciphertext.length)
                .put(MAGIC)
                .put((byte) FORMAT_VERSION)
                .put((byte) AES_256_GCM_SCHEME_ID)
                .putShort((short) 0)
                .putShort((short) keyHandleBytes.length)
                .put(keyHandleBytes)
                .put(nonce)
                .putInt(ciphertext.length)
                .put(ciphertext)
                .put(tag)
                .array();
    }

    public static byte[] canonicalAad(KeyHandle keyHandle, int ciphertextLength) {
        if (keyHandle == null
                || ciphertextLength < 0
                || ciphertextLength > MAX_CIPHERTEXT_LENGTH) {
            throw new InvalidMagraeadEnvelopeException();
        }
        byte[] keyHandleBytes = keyHandle.token().getBytes(StandardCharsets.UTF_8);
        return ByteBuffer.allocate(18 + keyHandleBytes.length)
                .put(MAGIC)
                .put((byte) FORMAT_VERSION)
                .put((byte) AES_256_GCM_SCHEME_ID)
                .putShort((short) 0)
                .putShort((short) keyHandleBytes.length)
                .put(keyHandleBytes)
                .putInt(ciphertextLength)
                .array();
    }

    public byte[] canonicalAad() {
        return canonicalAad(keyHandle, ciphertext.length);
    }

    @Override
    public byte[] nonce() {
        return nonce.clone();
    }

    @Override
    public byte[] ciphertext() {
        return ciphertext.clone();
    }

    @Override
    public byte[] tag() {
        return tag.clone();
    }

    @Override
    public boolean equals(Object candidate) {
        return this == candidate
                || candidate instanceof MagraeadEnvelope other
                && keyHandle.equals(other.keyHandle)
                && Arrays.equals(nonce, other.nonce)
                && Arrays.equals(ciphertext, other.ciphertext)
                && Arrays.equals(tag, other.tag);
    }

    @Override
    public int hashCode() {
        int result = keyHandle.hashCode();
        result = 31 * result + Arrays.hashCode(nonce);
        result = 31 * result + Arrays.hashCode(ciphertext);
        return 31 * result + Arrays.hashCode(tag);
    }

    private static boolean hasMagic(byte[] encoded) {
        for (int index = 0; index < MAGIC.length; index++) {
            if (encoded[index] != MAGIC[index]) {
                return false;
            }
        }
        return true;
    }

    private static KeyHandle strictKeyHandle(byte[] encoded, int length) {
        try {
            String token = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(encoded, KEY_HANDLE_OFFSET, length))
                    .toString();
            ByteBuffer reencoded = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(token));
            if (reencoded.remaining() != length) {
                throw new InvalidMagraeadEnvelopeException();
            }
            for (int index = 0; index < length; index++) {
                if (reencoded.get(index) != encoded[KEY_HANDLE_OFFSET + index]) {
                    throw new InvalidMagraeadEnvelopeException();
                }
            }
            return new KeyHandle(token);
        } catch (CharacterCodingException | IllegalArgumentException invalidKeyHandle) {
            throw new InvalidMagraeadEnvelopeException();
        }
    }

    private static int unsignedByte(byte value) {
        return Byte.toUnsignedInt(value);
    }

    private static int unsignedShort(byte[] bytes, int offset) {
        return unsignedByte(bytes[offset]) << 8 | unsignedByte(bytes[offset + 1]);
    }

    private static long unsignedInt(byte[] bytes, int offset) {
        return (long) unsignedByte(bytes[offset]) << 24
                | (long) unsignedByte(bytes[offset + 1]) << 16
                | (long) unsignedByte(bytes[offset + 2]) << 8
                | unsignedByte(bytes[offset + 3]);
    }
}
