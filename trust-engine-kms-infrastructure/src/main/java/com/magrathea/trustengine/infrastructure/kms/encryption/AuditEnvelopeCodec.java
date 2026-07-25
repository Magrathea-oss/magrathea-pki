package com.magrathea.trustengine.infrastructure.kms.encryption;

import com.magrathea.trustengine.kms.encryption.AuditEnvelope;
import com.magrathea.trustengine.kms.key.KeyHandle;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Stateless binary codec for audit envelopes ({@link AuditEnvelope}).
 *
 * <p>Encodes and decodes audit envelopes to a compact binary format with canonical AAD derivation.
 * All methods are pure transformations with no domain logic, adapter behavior, or application
 * orchestration.</p>
 */
public final class AuditEnvelopeCodec {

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

    private AuditEnvelopeCodec() {
    }

    /**
     * Encodes a {@link AuditEnvelope} to its compact binary format.
     *
     * <p>Format: magic (8) | version (1) | scheme (1) | reserved (2) | keyHandleLength (2) |
     * keyHandle (variable) | nonce (12) | ciphertextLength (4) | ciphertext (variable) | tag (16).
     *
     * @param envelope the envelope to encode; must not be null
     * @return a newly allocated byte array containing the encoded envelope
     */
    public static byte[] encode(AuditEnvelope envelope) {
        byte[] keyHandleBytes = envelope.keyHandle().token().getBytes(StandardCharsets.UTF_8);
        return ByteBuffer.allocate(
                        FIXED_ENVELOPE_LENGTH + keyHandleBytes.length + envelope.ciphertext().length)
                .put(MAGIC)
                .put((byte) FORMAT_VERSION)
                .put((byte) AES_256_GCM_SCHEME_ID)
                .putShort((short) 0)
                .putShort((short) keyHandleBytes.length)
                .put(keyHandleBytes)
                .put(envelope.nonce())
                .putInt(envelope.ciphertext().length)
                .put(envelope.ciphertext())
                .put(envelope.tag())
                .array();
    }

    /**
     * Parses a {@link AuditEnvelope} from a {@link ByteBuffer} positioned at the start of an
     * encoded envelope.
     *
     * @param buffer the buffer containing the encoded envelope; remaining bytes are consumed
     * @return a reconstructed envelope
     * @throws IllegalArgumentException if the encoded data fails structural validation
     */
    public static AuditEnvelope parse(ByteBuffer buffer) {
        byte[] encoded = new byte[buffer.remaining()];
        buffer.get(encoded);

        if (encoded == null
                || encoded.length < FIXED_ENVELOPE_LENGTH
                || encoded.length > MAX_ENVELOPE_LENGTH
                || !hasMagic(encoded)
                || unsignedByte(encoded[8]) != FORMAT_VERSION
                || unsignedByte(encoded[9]) != AES_256_GCM_SCHEME_ID
                || unsignedShort(encoded, 10) != 0) {
            throw new IllegalArgumentException("Invalid audit envelope structure");
        }

        int keyHandleLength = unsignedShort(encoded, 12);
        if (keyHandleLength > MAX_KEY_HANDLE_LENGTH) {
            throw new IllegalArgumentException("Key handle length out of bounds");
        }

        long nonceOffset = Math.addExact((long) KEY_HANDLE_OFFSET, keyHandleLength);
        long ciphertextLengthOffset = Math.addExact(nonceOffset, NONCE_LENGTH);
        long minimumTotal = Math.addExact(
                Math.addExact(ciphertextLengthOffset, Integer.BYTES), TAG_LENGTH);
        if (minimumTotal > encoded.length) {
            throw new IllegalArgumentException("Envelope truncated");
        }

        long ciphertextLength = unsignedInt(encoded, Math.toIntExact(ciphertextLengthOffset));
        if (ciphertextLength > MAX_CIPHERTEXT_LENGTH) {
            throw new IllegalArgumentException("Ciphertext length out of bounds");
        }
        long exactTotal = Math.addExact(minimumTotal, ciphertextLength);
        if (exactTotal != encoded.length || exactTotal > MAX_ENVELOPE_LENGTH) {
            throw new IllegalArgumentException("Envelope length mismatch");
        }

        KeyHandle keyHandle = strictKeyHandle(encoded, keyHandleLength);
        int nonceStart = Math.toIntExact(nonceOffset);
        int ciphertextStart = Math.toIntExact(
                Math.addExact(ciphertextLengthOffset, Integer.BYTES));
        int tagStart = Math.toIntExact(Math.addExact((long) ciphertextStart, ciphertextLength));
        return new AuditEnvelope(
                keyHandle,
                Arrays.copyOfRange(encoded, nonceStart, nonceStart + NONCE_LENGTH),
                Arrays.copyOfRange(encoded, ciphertextStart, tagStart),
                Arrays.copyOfRange(encoded, tagStart, tagStart + TAG_LENGTH));
    }

    /**
     * Encodes the canonical additional authenticated data (AAD) for an audit envelope.
     *
     * <p>The canonical AAD is the fixed header fields without ciphertext or tag. It is used as the
     * AEAD associated data during encryption and decryption.</p>
     *
     * @param envelope the envelope whose canonical AAD to encode; must not be null
     * @return the canonical AAD byte array
     */
    public static byte[] encodeCanonicalAad(AuditEnvelope envelope) {
        return encodeCanonicalAad(envelope.keyHandle(), envelope.ciphertext().length);
    }

    /**
     * Encodes the canonical AAD for a given key handle and ciphertext length.
     *
     * <p>Format: magic (8) | version (1) | scheme (1) | reserved (2) | keyHandleLength (2) |
     * keyHandle (variable) | ciphertextLength (4).</p>
     *
     * @param keyHandle        the key handle for the envelope
     * @param ciphertextLength the ciphertext byte length
     * @return the canonical AAD byte array
     * @throws IllegalArgumentException if the ciphertext length is out of range
     */
    public static byte[] encodeCanonicalAad(KeyHandle keyHandle, int ciphertextLength) {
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
                throw new IllegalArgumentException("Key handle round-trip length mismatch");
            }
            for (int index = 0; index < length; index++) {
                if (reencoded.get(index) != encoded[KEY_HANDLE_OFFSET + index]) {
                    throw new IllegalArgumentException("Key handle round-trip content mismatch");
                }
            }
            return new KeyHandle(token);
        } catch (CharacterCodingException | IllegalArgumentException cause) {
            throw new IllegalArgumentException("Invalid key handle encoding", cause);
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
