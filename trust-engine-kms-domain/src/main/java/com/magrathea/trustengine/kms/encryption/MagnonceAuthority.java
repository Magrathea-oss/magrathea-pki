package com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.key.KeyHandle;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public record MagnonceAuthority(KeyHandle keyHandle, NonceFixedField fixedField) {
    private static final byte[] MAGIC = "MAGNONCE".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CHECKSUM_DOMAIN =
            "MAGNONCE-AUTHORITY-V1".getBytes(StandardCharsets.US_ASCII);
    private static final int FORMAT_VERSION = 1;
    private static final int AUTHORITY_FIXED_LENGTH = 59;
    private static final int PREFIX_FIXED_LENGTH = 27;
    private static final int CHECKSUM_ALGORITHM_ID = 1;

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
                .put(checksum(prefix))
                .array();
    }

    private static byte[] checksum(byte[] prefix) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(CHECKSUM_DOMAIN);
            return digest.digest(prefix);
        } catch (NoSuchAlgorithmException unavailableSha256) {
            throw new IllegalStateException("SHA-256 is unavailable", unavailableSha256);
        }
    }
}
