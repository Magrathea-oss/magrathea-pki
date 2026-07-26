package com.magrathea.trustengine.infrastructure.kms.nonce;

import com.magrathea.trustengine.kms.encryption.NonceAuthority;
import com.magrathea.trustengine.infrastructure.kms.encryption.NonceCodec;
import com.magrathea.trustengine.kms.encryption.NonceAuthorityStateBasename;
import com.magrathea.trustengine.kms.encryption.NonceAuthorityStateBasename.State;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Set;
import java.util.UUID;

/**
 * Serialization and deserialization of nonce authority data.
 * <p>
 * Handles authority encoding/decoding via NonceCodec, state basename parsing,
 * and SHA-256 hashing for path computation.
 */
final class NonceAuthoritySerializer {
    static final int MAX_AUTHORITY_BYTES = 314;
    static final byte[] LEGACY_PATH_DOMAIN = new byte[0];

    /**
     * Decodes authority bytes from a file path.
     */
    NonceAuthority parseAuthority(Path path) throws IOException {
        byte[] bytes = readBounded(path);
        return NonceCodec.parse(ByteBuffer.wrap(bytes));
    }

    /**
     * Parses a state basename from a file name.
     */
    NonceAuthorityStateBasename parseStateBasename(
            NonceAuthority authority, String fileName) throws IOException {
        return NonceAuthorityStateBasename.parse(authority, fileName);
    }

    /**
     * Reads bounded authority bytes from a file.
     */
    byte[] readBounded(Path path) throws IOException {
        Set<OpenOption> options = Set.of(
                StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);
        try (FileChannel channel = FileChannel.open(path, options)) {
            ByteBuffer buffer = ByteBuffer.allocate(MAX_AUTHORITY_BYTES + 1);
            while (buffer.hasRemaining()) {
                int count = channel.read(buffer);
                if (count < 0) {
                    break;
                }
                if (count == 0) {
                    throw new IOException("Nonce authority read returned zero bytes");
                }
            }
            if (buffer.position() == 0
                    || buffer.position() > MAX_AUTHORITY_BYTES) {
                throw new IOException(
                        "Nonce authority file size is outside bounds");
            }
            return Arrays.copyOf(buffer.array(), buffer.position());
        }
    }

    /**
     * Computes SHA-256 over multiple byte parts.
     */
    byte[] sha256(byte[]... parts) throws IOException {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            for (byte[] part : parts) {
                digest.update(part);
            }
            return digest.digest();
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IOException("SHA-256 is unavailable", unavailable);
        }
    }

    /**
     * Generates a fresh UUID v4 token.
     */
    UUID freshToken(java.util.function.Supplier<UUID> tokens) throws IOException {
        UUID token = tokens.get();
        if (token == null || token.version() != 4 || token.variant() != 2) {
            throw new IOException("Invalid nonce authority token");
        }
        return token;
    }
}
