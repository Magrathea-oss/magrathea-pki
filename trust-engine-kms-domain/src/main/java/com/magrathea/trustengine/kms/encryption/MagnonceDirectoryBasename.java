package com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.key.KeyHandle;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;

public record MagnonceDirectoryBasename(String value) {
    private static final byte[] DIGEST_DOMAIN =
            "MAGNONCE-DIR-V1".getBytes(StandardCharsets.US_ASCII);
    private static final String PREFIX = "magnonce-";
    private static final String SUFFIX = ".v1";
    private static final String CANONICAL_PATTERN = "magnonce-[0-9a-f]{64}\\.v1";

    public MagnonceDirectoryBasename {
        Objects.requireNonNull(value, "value must not be null");
        if (!value.matches(CANONICAL_PATTERN)) {
            throw new IllegalArgumentException("MAGNONCE directory basename is not canonical");
        }
    }

    public static MagnonceDirectoryBasename from(KeyHandle keyHandle) {
        Objects.requireNonNull(keyHandle, "keyHandle must not be null");
        byte[] keyHandleBytes = keyHandle.token().getBytes(StandardCharsets.UTF_8);
        byte[] digest = digest(keyHandleBytes);
        return new MagnonceDirectoryBasename(
                PREFIX + HexFormat.of().formatHex(digest) + SUFFIX);
    }

    private static byte[] digest(byte[] keyHandleBytes) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(DIGEST_DOMAIN);
            digest.update((byte) (keyHandleBytes.length >>> 8));
            digest.update((byte) keyHandleBytes.length);
            return digest.digest(keyHandleBytes);
        } catch (NoSuchAlgorithmException unavailableSha256) {
            throw new IllegalStateException("SHA-256 is unavailable", unavailableSha256);
        }
    }
}
