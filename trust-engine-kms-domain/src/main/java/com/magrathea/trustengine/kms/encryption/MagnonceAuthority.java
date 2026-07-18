package com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.key.KeyHandle;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

public record MagnonceAuthority(KeyHandle keyHandle, NonceFixedField fixedField) {
    private static final byte[] MAGIC = "MAGNONCE".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CHECKSUM_DOMAIN =
            "MAGNONCE-AUTHORITY-V1".getBytes(StandardCharsets.US_ASCII);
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

    public MagnonceAuthority {
        if (keyHandle == null || fixedField == null) {
            throw new InvalidMagnonceAuthorityException();
        }
        fixedField = new NonceFixedField(fixedField.bytes());
    }

    public byte[] encode() {
        byte[] keyHandleBytes = keyHandle.token().getBytes(StandardCharsets.UTF_8);
        byte[] prefix = ByteBuffer.allocate(PREFIX_FIXED_LENGTH + keyHandleBytes.length)
                .put(MAGIC)
                .putShort((short) FORMAT_VERSION)
                .putShort((short) (AUTHORITY_FIXED_LENGTH + keyHandleBytes.length))
                .putInt(0)
                .put((byte) CHECKSUM_ALGORITHM_ID)
                .putShort((short) keyHandleBytes.length)
                .put(fixedField.bytes())
                .put(keyHandleBytes)
                .array();

        return ByteBuffer.allocate(AUTHORITY_FIXED_LENGTH + keyHandleBytes.length)
                .put(prefix)
                .put(checksum(prefix, prefix.length))
                .array();
    }

    public static MagnonceAuthority parse(byte[] encoded) {
        if (!hasValidStructure(encoded)) {
            throw new InvalidMagnonceAuthorityException();
        }

        byte[] authority = encoded.clone();
        if (!hasValidStructure(authority)) {
            throw new InvalidMagnonceAuthorityException();
        }

        int keyHandleLength = readUnsignedShort(authority, KEY_HANDLE_LENGTH_OFFSET);
        int checksumOffset = authority.length - CHECKSUM_LENGTH;
        if (!hasValidChecksum(authority, checksumOffset)) {
            throw new InvalidMagnonceAuthorityException();
        }

        try {
            String token = decodeCanonicalKeyHandle(authority, keyHandleLength);
            byte[] fixedField = Arrays.copyOfRange(
                    authority, FIXED_FIELD_OFFSET, PREFIX_FIXED_LENGTH);
            return new MagnonceAuthority(
                    new KeyHandle(token),
                    new NonceFixedField(fixedField));
        } catch (CharacterCodingException | IllegalArgumentException invalidAuthority) {
            throw new InvalidMagnonceAuthorityException();
        }
    }

    private static boolean hasValidStructure(byte[] authority) {
        if (authority == null
                || authority.length < MIN_AUTHORITY_LENGTH
                || authority.length > MAX_AUTHORITY_LENGTH
                || !hasMagic(authority)
                || readUnsignedShort(authority, FORMAT_VERSION_OFFSET) != FORMAT_VERSION
                || hasNonzeroFlags(authority)
                || Byte.toUnsignedInt(authority[CHECKSUM_ALGORITHM_OFFSET])
                        != CHECKSUM_ALGORITHM_ID) {
            return false;
        }

        int keyHandleLength = readUnsignedShort(authority, KEY_HANDLE_LENGTH_OFFSET);
        if (keyHandleLength < MIN_KEY_HANDLE_LENGTH || keyHandleLength > MAX_KEY_HANDLE_LENGTH) {
            return false;
        }

        int computedLength;
        try {
            computedLength = Math.addExact(AUTHORITY_FIXED_LENGTH, keyHandleLength);
        } catch (ArithmeticException invalidLength) {
            return false;
        }
        return readUnsignedShort(authority, AUTHORITY_LENGTH_OFFSET) == computedLength
                && authority.length == computedLength;
    }

    private static boolean hasMagic(byte[] authority) {
        for (int index = 0; index < MAGIC.length; index++) {
            if (authority[index] != MAGIC[index]) {
                return false;
            }
        }
        return true;
    }

    private static boolean hasNonzeroFlags(byte[] authority) {
        for (int index = FLAGS_OFFSET; index < CHECKSUM_ALGORITHM_OFFSET; index++) {
            if (authority[index] != 0) {
                return true;
            }
        }
        return false;
    }

    private static int readUnsignedShort(byte[] bytes, int offset) {
        return Byte.toUnsignedInt(bytes[offset]) << 8
                | Byte.toUnsignedInt(bytes[offset + 1]);
    }

    private static boolean hasValidChecksum(byte[] authority, int checksumOffset) {
        byte[] expected = checksum(authority, checksumOffset);
        int difference = 0;
        for (int index = 0; index < CHECKSUM_LENGTH; index++) {
            difference |= expected[index] ^ authority[checksumOffset + index];
        }
        return difference == 0;
    }

    private static String decodeCanonicalKeyHandle(byte[] authority, int keyHandleLength)
            throws CharacterCodingException {
        String token = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(authority, PREFIX_FIXED_LENGTH, keyHandleLength))
                .toString();
        ByteBuffer reencoded = StandardCharsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .encode(CharBuffer.wrap(token));
        if (reencoded.remaining() != keyHandleLength) {
            throw new InvalidMagnonceAuthorityException();
        }
        for (int index = 0; index < keyHandleLength; index++) {
            if (reencoded.get() != authority[PREFIX_FIXED_LENGTH + index]) {
                throw new InvalidMagnonceAuthorityException();
            }
        }
        return token;
    }

    private static byte[] checksum(byte[] bytes, int length) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(CHECKSUM_DOMAIN);
            digest.update(bytes, 0, length);
            return digest.digest();
        } catch (NoSuchAlgorithmException unavailableSha256) {
            throw new IllegalStateException("SHA-256 is unavailable", unavailableSha256);
        }
    }
}
