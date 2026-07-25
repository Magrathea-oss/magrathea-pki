package com.magrathea.trustengine.infrastructure.kms.encryption;

import com.magrathea.trustengine.kms.encryption.NonceAuthority;
import com.magrathea.trustengine.kms.encryption.NonceFixedField;
import com.magrathea.trustengine.kms.key.KeyHandle;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.zip.CRC32;

/**
 * Stateless binary codec for nonce authority records.
 *
 * <p>Encodes and decodes {@link NonceAuthority} to a compact binary format with CRC32 integrity.
 * All methods are pure transformations with no domain logic, adapter behavior, or application
 * orchestration.</p>
 */
public final class NonceCodec {

    private static final byte[] MAGIC = "MAGNONCE".getBytes(StandardCharsets.US_ASCII);
    private static final int FORMAT_VERSION = 1;
    private static final int AUTHORITY_FIXED_LENGTH = 59;
    private static final int PREFIX_FIXED_LENGTH = 27;
    private static final int CRC32_LENGTH = 4;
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

    /**
     * Encodes a {@link NonceAuthority} to its compact binary format with a trailing CRC32.
     *
     * @param authority the authority record to encode; must not be null
     * @return a newly allocated byte array containing the encoded authority
     */
    public static byte[] encode(NonceAuthority authority) {
        byte[] keyHandleBytes = authority.keyHandle().token().getBytes(StandardCharsets.UTF_8);
        byte[] prefix = ByteBuffer.allocate(PREFIX_FIXED_LENGTH + keyHandleBytes.length)
                .put(MAGIC)
                .putShort((short) FORMAT_VERSION)
                .putShort((short) (AUTHORITY_FIXED_LENGTH + keyHandleBytes.length))
                .putInt(0)
                .put((byte) 1)
                .putShort((short) keyHandleBytes.length)
                .put(authority.fixedField().bytes())
                .put(keyHandleBytes)
                .array();

        long crc32 = computeChecksum(prefix);
        return ByteBuffer.allocate(prefix.length + CRC32_LENGTH)
                .put(prefix)
                .putInt((int) crc32)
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
        byte[] data = new byte[buffer.remaining()];
        buffer.get(data);

        if (!hasValidStructure(data)) {
            throw new IllegalArgumentException("Invalid nonce authority structure");
        }
        if (!hasValidChecksum(data)) {
            throw new IllegalArgumentException("Invalid nonce authority CRC32");
        }

        int keyHandleLength = readUnsignedShort(data, KEY_HANDLE_LENGTH_OFFSET);
        try {
            String token = decodeCanonicalKeyHandle(data, keyHandleLength);
            byte[] fixedField = Arrays.copyOfRange(data, FIXED_FIELD_OFFSET, PREFIX_FIXED_LENGTH);
            return new NonceAuthority(new KeyHandle(token), new NonceFixedField(fixedField));
        } catch (CharacterCodingException | IllegalArgumentException cause) {
            throw new IllegalArgumentException("Invalid nonce authority key handle", cause);
        }
    }

    /**
     * Computes a CRC32 checksum over the given byte array.
     *
     * @param data the data to checksum; must not be null
     * @return the CRC32 value as a 64-bit long (fits in 32 bits)
     */
    public static long computeChecksum(byte[] data) {
        CRC32 crc32 = new CRC32();
        crc32.update(data);
        return crc32.getValue();
    }

    /**
     * Checks whether the data starts with the expected magic bytes ({@code MAGNONCE}).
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

    /**
     * Validates the full binary structure of an encoded nonce authority, excluding the CRC32
     * trailer.
     *
     * <p>Checks magic, format version, flags, algorithm id, key handle bounds, and authority length
     * consistency.</p>
     *
     * @param data the binary data to validate (including trailing CRC32)
     * @return true if the structure is well-formed
     */
    public static boolean hasValidStructure(byte[] data) {
        if (data == null
                || data.length < MIN_AUTHORITY_LENGTH + CRC32_LENGTH
                || data.length > MAX_AUTHORITY_LENGTH + CRC32_LENGTH
                || !hasMagic(data)) {
            return false;
        }

        int prefixLength = data.length - CRC32_LENGTH;
        if (readUnsignedShort(data, FORMAT_VERSION_OFFSET) != FORMAT_VERSION) {
            return false;
        }
        if (hasNonzeroFlags(data)) {
            return false;
        }
        if (Byte.toUnsignedInt(data[CHECKSUM_ALGORITHM_OFFSET]) != 1) {
            return false;
        }

        int keyHandleLength = readUnsignedShort(data, KEY_HANDLE_LENGTH_OFFSET);
        if (keyHandleLength < MIN_KEY_HANDLE_LENGTH || keyHandleLength > MAX_KEY_HANDLE_LENGTH) {
            return false;
        }

        int computedLength;
        try {
            computedLength = Math.addExact(AUTHORITY_FIXED_LENGTH, keyHandleLength);
        } catch (ArithmeticException e) {
            return false;
        }
        return readUnsignedShort(data, AUTHORITY_LENGTH_OFFSET) == computedLength
                && prefixLength == computedLength;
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

    /**
     * Validates that the CRC32 at the end of the data matches the CRC32 of the prefix.
     *
     * @param data the binary data with a trailing CRC32
     * @return true if the checksum matches
     */
    public static boolean hasValidChecksum(byte[] data) {
        if (data == null || data.length < CRC32_LENGTH + 1) {
            return false;
        }
        int prefixLength = data.length - CRC32_LENGTH;
        long expected = computeChecksum(Arrays.copyOf(data, prefixLength));
        int stored = ByteBuffer.wrap(data, prefixLength, CRC32_LENGTH).getInt();
        return (int) expected == stored;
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
