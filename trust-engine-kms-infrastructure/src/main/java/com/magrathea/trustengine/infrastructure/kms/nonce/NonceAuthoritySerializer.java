package com.magrathea.trustengine.infrastructure.kms.nonce;

import com.magrathea.trustengine.kms.encryption.NonceAuthority;
import com.magrathea.trustengine.infrastructure.kms.encryption.NonceCodec;
import com.magrathea.trustengine.kms.encryption.NonceAuthorityStateBasename;
import com.magrathea.trustengine.kms.encryption.NonceAuthorityStateBasename.State;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Exact infrastructure serialization for Nonce Authority v1 paths and state filenames. */
final class NonceAuthoritySerializer {
    // @TODO: replace with proper FORMAT parser/encoder
    static final int MAX_AUTHORITY_BYTES = 314;
    static final byte[] LEGACY_PATH_DOMAIN = new byte[0];
    private static final byte[] DIRECTORY_NAME_DOMAIN =
            "NONCE-AUTHORITY-DIR-V1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] FORMER_BRANDED_DIRECTORY_NAME_DOMAIN =
            "MAGNONCE-DIR-V1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] STATE_NAME_DOMAIN =
            "NONCE-AUTHORITY-STATE-NAME-V1".getBytes(StandardCharsets.US_ASCII);
    private static final Pattern CANONICAL_STATE_BASENAME = Pattern.compile(
            "\\Anonce-authority-v1-(OPEN|CLOSED)-([0-9]{10})-"
                    + "([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-"
                    + "[0-9a-f]{12})-([0-9a-f]{64})\\.authority\\z");

    byte[] serializeAuthority(NonceAuthority authority) {
        return NonceCodec.encode(authority);
    }

    String serializeDirectoryBasename(KeyHandle keyHandle) throws IOException {
        return serializeDirectoryBasename(
                keyHandle, DIRECTORY_NAME_DOMAIN, "nonce-authority-");
    }

    String serializeFormerBrandedDirectoryBasename(KeyHandle keyHandle) throws IOException {
        return serializeDirectoryBasename(
                keyHandle, FORMER_BRANDED_DIRECTORY_NAME_DOMAIN, "magnonce-");
    }

    NonceAuthority parseAuthority(byte[] bytes) {
        return NonceCodec.parse(ByteBuffer.wrap(bytes));
    }

    String serializeStateBasename(NonceAuthorityStateBasename basename) throws IOException {
        if (basename == null) {
            throw invalidStateBasename(null);
        }
        ByteBuffer dynamicState = ByteBuffer.allocate(1 + Long.BYTES + 2 * Long.BYTES)
                .put((byte) (basename.state() == State.OPEN ? 0 : 1))
                .putLong(basename.nextCounter())
                .putLong(basename.token().getMostSignificantBits())
                .putLong(basename.token().getLeastSignificantBits());
        byte[] checksum = sha256(
                STATE_NAME_DOMAIN,
                NonceCodec.authorityChecksum(basename.authority()),
                dynamicState.array());
        return String.format(
                Locale.ROOT,
                "nonce-authority-v1-%s-%010d-%s-%s.authority",
                basename.state(), basename.nextCounter(), basename.token(),
                HexFormat.of().formatHex(checksum));
    }

    NonceAuthorityStateBasename parseStateBasename(
            NonceAuthority authority, String fileName) throws IOException {
        if (authority == null || fileName == null) {
            throw invalidStateBasename(null);
        }
        Matcher fields = CANONICAL_STATE_BASENAME.matcher(fileName);
        if (!fields.matches()) {
            throw invalidStateBasename(null);
        }
        try {
            NonceAuthorityStateBasename parsed = new NonceAuthorityStateBasename(
                    authority,
                    State.valueOf(fields.group(1)),
                    Long.parseLong(fields.group(2)),
                    UUID.fromString(fields.group(3)));
            if (!serializeStateBasename(parsed).equals(fileName)) {
                throw invalidStateBasename(null);
            }
            return parsed;
        } catch (IOException failure) {
            throw failure;
        } catch (RuntimeException invalidValue) {
            throw invalidStateBasename(invalidValue);
        }
    }

    private String serializeDirectoryBasename(
            KeyHandle keyHandle, byte[] domain, String prefix) throws IOException {
        byte[] handle = Objects.requireNonNull(keyHandle, "keyHandle")
                .token().getBytes(StandardCharsets.UTF_8);
        byte[] length = ByteBuffer.allocate(Short.BYTES)
                .putShort((short) handle.length)
                .array();
        return prefix + HexFormat.of().formatHex(sha256(domain, length, handle)) + ".v1";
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

    private IOException invalidStateBasename(Throwable cause) {
        String message = "Invalid nonce authority state filename";
        return cause == null ? new IOException(message) : new IOException(message, cause);
    }

    /** Generates a fresh UUID v4 token. */
    UUID freshToken(java.util.function.Supplier<UUID> tokens) throws IOException {
        UUID token = tokens.get();
        if (token == null || token.version() != 4 || token.variant() != 2) {
            throw new IOException("Invalid nonce authority token");
        }
        return token;
    }
}
