package com.magrathea.trustengine.infrastructure.kms.encryption;

import com.magrathea.trustengine.infrastructure.kms.nonce.NonceAuthorityTextEncoder;
import com.magrathea.trustengine.kms.encryption.NonceAuthority;
import com.magrathea.trustengine.kms.encryption.NonceFixedField;
import com.magrathea.trustengine.kms.key.KeyHandle;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * Exact infrastructure codec for the project-specific Nonce Authority v1 binary format.
 *
 * <p>This manual codec makes no general serialization-compliance claim.</p>
 */
public final class NonceCodec {
    // @TODO: replace with proper FORMAT parser/encoder

    private static final byte[] MAGIC = asciiBytes("NONCAUTH");
    private static final byte[] CHECKSUM_DOMAIN = asciiBytes("NONCE-AUTHORITY-V1");
    private static final int FORMAT_VERSION = 1;
    private static final int AUTHORITY_FIXED_LENGTH = 59;
    private static final int PREFIX_FIXED_LENGTH = 27;
    private static final int CHECKSUM_ALGORITHM_ID = 1;
    private static final int CHECKSUM_LENGTH = 32;
    private static final int MIN_KEY_HANDLE_LENGTH = 1;
    private static final int MAX_KEY_HANDLE_LENGTH = 255;
    private static final int MIN_AUTHORITY_LENGTH = AUTHORITY_FIXED_LENGTH + MIN_KEY_HANDLE_LENGTH;
    private static final int MAX_AUTHORITY_LENGTH = AUTHORITY_FIXED_LENGTH + MAX_KEY_HANDLE_LENGTH;
    private static final int FORMAT_VERSION_OFFSET = 8;
    private static final int AUTHORITY_LENGTH_OFFSET = 10;
    private static final int FLAGS_OFFSET = 12;
    private static final int CHECKSUM_ALGORITHM_OFFSET = 16;
    private static final int KEY_HANDLE_LENGTH_OFFSET = 17;
    private static final int FIXED_FIELD_OFFSET = 19;

    private NonceCodec() {
    }

    /** Encodes one exact canonical authority with a domain-separated SHA-256 checksum. */
    public static byte[] encode(NonceAuthority authority) {
        byte[] keyHandleBytes = encodeKeyHandle(authority.keyHandle().token());
        int authorityLength = AUTHORITY_FIXED_LENGTH + keyHandleBytes.length;
        byte[] prefix = ByteBuffer.allocate(PREFIX_FIXED_LENGTH + keyHandleBytes.length)
                .put(MAGIC)
                .putShort((short) FORMAT_VERSION)
                .putShort((short) authorityLength)
                .putInt(0)
                .put((byte) CHECKSUM_ALGORITHM_ID)
                .putShort((short) keyHandleBytes.length)
                .putLong(authority.fixedField().value())
                .put(keyHandleBytes)
                .array();
        return ByteBuffer.allocate(authorityLength)
                .put(prefix)
                .put(computeChecksum(prefix))
                .array();
    }

    /** Encodes the domain nonce components as a 96-bit network-byte-order value. */
    public static byte[] encodeNonce(NonceFixedField fixedField, long counter) {
        if (fixedField == null || counter < 0 || counter >= (1L << 32)) {
            throw new IllegalArgumentException("Invalid nonce value");
        }
        return ByteBuffer.allocate(12)
                .putLong(fixedField.value())
                .putInt((int) counter)
                .array();
    }

    /**
     * Parses a {@link NonceAuthority} from a {@link ByteBuffer} positioned at the start of an
     * encoded authority.
     *
     * @param buffer the buffer containing the encoded authority; remaining bytes are consumed
     * @return a reconstructed authority record
     * @throws IllegalArgumentException if the encoded data fails structural or checksum validation
     */
    public static NonceAuthority parse(ByteBuffer buffer) {
        if (buffer == null) {
            throw new IllegalArgumentException("Invalid nonce authority structure");
        }
        byte[] data = new byte[buffer.remaining()];
        buffer.get(data);
        if (!hasValidStructure(data)) {
            throw new IllegalArgumentException("Invalid nonce authority structure");
        }
        if (!hasValidChecksum(data)) {
            throw new IllegalArgumentException("Invalid nonce authority checksum");
        }

        int keyHandleLength = readUnsignedShort(data, KEY_HANDLE_LENGTH_OFFSET);
        try {
            String token = decodeCanonicalKeyHandle(data, keyHandleLength);
            long fixedField = ByteBuffer.wrap(
                            data, FIXED_FIELD_OFFSET, Long.BYTES)
                    .getLong();
            return new NonceAuthority(new KeyHandle(token), new NonceFixedField(fixedField));
        } catch (CharacterCodingException | IllegalArgumentException cause) {
            throw new IllegalArgumentException("Invalid nonce authority key handle", cause);
        }
    }

    /** Returns a defensive copy of the exact canonical authority checksum. */
    public static byte[] authorityChecksum(NonceAuthority authority) {
        byte[] encoded = encode(authority);
        return Arrays.copyOfRange(encoded, encoded.length - CHECKSUM_LENGTH, encoded.length);
    }

    private static byte[] computeChecksum(byte[] prefix) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(CHECKSUM_DOMAIN);
            return digest.digest(prefix);
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException("SHA-256 is unavailable", unavailable);
        }
    }

    /**
     * Checks whether the data starts with the expected magic bytes ({@code NONCAUTH}).
     *
     * @param data the binary data to check
     * @return true if the first 8 bytes match the magic
     */
    public static boolean hasMagic(byte[] data) {
        if (data == null || data.length < MAGIC.length) {
            return false;
        }
        for (int index = 0; index < MAGIC.length; index++) {
            if (data[index] != MAGIC[index]) {
                return false;
            }
        }
        return true;
    }

    /** Validates exact v1 structure and length, excluding checksum validity. */
    public static boolean hasValidStructure(byte[] data) {
        if (data == null
                || data.length < MIN_AUTHORITY_LENGTH
                || data.length > MAX_AUTHORITY_LENGTH
                || !hasMagic(data)
                || readUnsignedShort(data, FORMAT_VERSION_OFFSET) != FORMAT_VERSION
                || hasNonzeroFlags(data)
                || Byte.toUnsignedInt(data[CHECKSUM_ALGORITHM_OFFSET])
                        != CHECKSUM_ALGORITHM_ID) {
            return false;
        }
        int keyHandleLength = readUnsignedShort(data, KEY_HANDLE_LENGTH_OFFSET);
        if (keyHandleLength < MIN_KEY_HANDLE_LENGTH || keyHandleLength > MAX_KEY_HANDLE_LENGTH) {
            return false;
        }
        int computedLength;
        try {
            computedLength = Math.addExact(AUTHORITY_FIXED_LENGTH, keyHandleLength);
        } catch (ArithmeticException invalidLength) {
            return false;
        }
        return readUnsignedShort(data, AUTHORITY_LENGTH_OFFSET) == computedLength
                && data.length == computedLength;
    }

    /**
     * Reads a 2-byte unsigned short from the buffer at its current position.
     *
     * @param buffer the buffer positioned at the start of the unsigned short
     * @return the unsigned short value as an int
     */
    public static int readUnsignedShort(ByteBuffer buffer) {
        return Byte.toUnsignedInt(buffer.get()) << 8 | Byte.toUnsignedInt(buffer.get());
    }

    /** Validates the exact trailing domain-separated SHA-256 checksum. */
    public static boolean hasValidChecksum(byte[] data) {
        if (!hasValidStructure(data)) {
            return false;
        }
        int checksumOffset = data.length - CHECKSUM_LENGTH;
        byte[] expected = computeChecksum(Arrays.copyOf(data, checksumOffset));
        byte[] stored = Arrays.copyOfRange(data, checksumOffset, data.length);
        return MessageDigest.isEqual(expected, stored);
    }

    private static int readUnsignedShort(byte[] bytes, int offset) {
        return Byte.toUnsignedInt(bytes[offset]) << 8
                | Byte.toUnsignedInt(bytes[offset + 1]);
    }

    private static boolean hasNonzeroFlags(byte[] data) {
        for (int index = FLAGS_OFFSET; index < CHECKSUM_ALGORITHM_OFFSET; index++) {
            if (data[index] != 0) {
                return true;
            }
        }
        return false;
    }

    private static byte[] encodeKeyHandle(String token) {
        byte[] encoded = strictTextBytes(token, StandardCharsets.UTF_8, "key handle");
        if (encoded.length < MIN_KEY_HANDLE_LENGTH || encoded.length > MAX_KEY_HANDLE_LENGTH) {
            throw new IllegalArgumentException("Nonce authority key handle length is outside bounds");
        }
        return encoded;
    }

    private static byte[] asciiBytes(String value) {
        return strictTextBytes(value, StandardCharsets.US_ASCII, "format constant");
    }

    private static byte[] strictTextBytes(String value, Charset charset, String role) {
        try {
            return NonceAuthorityTextEncoder.encode(value, charset);
        } catch (CharacterCodingException malformedText) {
            throw new IllegalArgumentException("Invalid nonce authority " + role, malformedText);
        }
    }

    private static String decodeCanonicalKeyHandle(byte[] data, int keyHandleLength)
            throws CharacterCodingException {
        String token = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(data, PREFIX_FIXED_LENGTH, keyHandleLength))
                .toString();
        ByteBuffer reencoded = StandardCharsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .encode(CharBuffer.wrap(token));
        if (reencoded.remaining() != keyHandleLength) {
            throw new IllegalArgumentException("Key handle round-trip length mismatch");
        }
        for (int index = 0; index < keyHandleLength; index++) {
            if (reencoded.get(index) != data[PREFIX_FIXED_LENGTH + index]) {
                throw new IllegalArgumentException("Key handle round-trip content mismatch");
            }
        }
        return token;
    }
}
