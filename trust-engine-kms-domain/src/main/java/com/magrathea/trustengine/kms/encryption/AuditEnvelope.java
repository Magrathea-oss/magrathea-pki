package com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.key.KeyHandle;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public record AuditEnvelope(KeyHandle keyHandle, byte[] nonce, byte[] ciphertext, byte[] tag) {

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

    public AuditEnvelope {
        if (keyHandle == null
                || nonce == null || nonce.length != 12
                || ciphertext == null || ciphertext.length > 1_048_576
                || tag == null || tag.length != 16) {
            throw new InvalidAuditEnvelopeException();
        }
        nonce = nonce.clone();
        ciphertext = ciphertext.clone();
        tag = tag.clone();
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
                || candidate instanceof AuditEnvelope other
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

    /**
     * Encodes this envelope to its compact binary format.
     *
     * <p>Format: magic (8) | version (1) | scheme (1) | reserved (2) | keyHandleLength (2) |
     * keyHandle (variable) | nonce (12) | ciphertextLength (4) | ciphertext (variable) | tag (16).
     *
     * @return a newly allocated byte array containing the encoded envelope
     */
    public byte[] encode() {
        byte[] keyHandleBytes = keyHandle.token().getBytes(StandardCharsets.UTF_8);
        return ByteBuffer.allocate(
                        FIXED_ENVELOPE_LENGTH + keyHandleBytes.length + ciphertext().length)
                .put(MAGIC)
                .put((byte) FORMAT_VERSION)
                .put((byte) AES_256_GCM_SCHEME_ID)
                .putShort((short) 0)
                .putShort((short) keyHandleBytes.length)
                .put(keyHandleBytes)
                .put(nonce())
                .putInt(ciphertext().length)
                .put(ciphertext())
                .put(tag())
                .array();
    }

    /**
     * Encodes the canonical additional authenticated data (AAD) for this envelope.
     *
     * <p>The canonical AAD is the fixed header fields without ciphertext or tag. It is used as the
     * AEAD associated data during encryption and decryption.
     *
     * @return the canonical AAD byte array
     */
    public byte[] canonicalAad() {
        return canonicalAad(keyHandle, ciphertext().length);
    }

    /**
     * Encodes the canonical AAD for a given key handle and ciphertext length.
     *
     * <p>Format: magic (8) | version (1) | scheme (1) | reserved (2) | keyHandleLength (2) |
     * keyHandle (variable) | ciphertextLength (4).
     *
     * @param keyHandle        the key handle for the envelope
     * @param ciphertextLength the ciphertext byte length
     * @return the canonical AAD byte array
     * @throws IllegalArgumentException if the ciphertext length is out of range
     */
    public static byte[] canonicalAad(KeyHandle keyHandle, int ciphertextLength) {
        if (keyHandle == null
                || ciphertextLength < 0
                || ciphertextLength > MAX_CIPHERTEXT_LENGTH) {
            throw new IllegalArgumentException("Invalid AAD parameters");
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

    /**
     * Parses an {@link AuditEnvelope} from its compact binary encoding.
     *
     * @param encoded the byte array containing the encoded envelope
     * @return a reconstructed envelope
     * @throws InvalidAuditEnvelopeException if the encoded data fails structural validation
     */
    public static AuditEnvelope parse(byte[] encoded) {
        if (encoded == null
                || encoded.length < FIXED_ENVELOPE_LENGTH
                || encoded.length > MAX_ENVELOPE_LENGTH
                || !hasMagic(encoded)
                || unsignedByte(encoded[8]) != FORMAT_VERSION
                || unsignedByte(encoded[9]) != AES_256_GCM_SCHEME_ID
                || unsignedShort(encoded, 10) != 0) {
            throw new InvalidAuditEnvelopeException();
        }

        int keyHandleLength = unsignedShort(encoded, 12);
        if (keyHandleLength > MAX_KEY_HANDLE_LENGTH) {
            throw new InvalidAuditEnvelopeException();
        }

        long nonceOffset = Math.addExact((long) KEY_HANDLE_OFFSET, keyHandleLength);
        long ciphertextLengthOffset = Math.addExact(nonceOffset, NONCE_LENGTH);
        long minimumTotal = Math.addExact(
                Math.addExact(ciphertextLengthOffset, Integer.BYTES), TAG_LENGTH);
        if (minimumTotal > encoded.length) {
            throw new InvalidAuditEnvelopeException();
        }

        long ciphertextLength = unsignedInt(encoded, Math.toIntExact(ciphertextLengthOffset));
        if (ciphertextLength > MAX_CIPHERTEXT_LENGTH) {
            throw new InvalidAuditEnvelopeException();
        }
        long exactTotal = Math.addExact(minimumTotal, ciphertextLength);
        if (exactTotal != encoded.length || exactTotal > MAX_ENVELOPE_LENGTH) {
            throw new InvalidAuditEnvelopeException();
        }

        KeyHandle parsedKeyHandle = strictKeyHandle(encoded, keyHandleLength);
        int nonceStart = Math.toIntExact(nonceOffset);
        int ciphertextStart = Math.toIntExact(
                Math.addExact(ciphertextLengthOffset, Integer.BYTES));
        int tagStart = Math.toIntExact(Math.addExact((long) ciphertextStart, ciphertextLength));
        return new AuditEnvelope(
                parsedKeyHandle,
                Arrays.copyOfRange(encoded, nonceStart, nonceStart + NONCE_LENGTH),
                Arrays.copyOfRange(encoded, ciphertextStart, tagStart),
                Arrays.copyOfRange(encoded, tagStart, tagStart + TAG_LENGTH));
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
        String token = new String(encoded, KEY_HANDLE_OFFSET, length, StandardCharsets.UTF_8);
        return new KeyHandle(token);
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
