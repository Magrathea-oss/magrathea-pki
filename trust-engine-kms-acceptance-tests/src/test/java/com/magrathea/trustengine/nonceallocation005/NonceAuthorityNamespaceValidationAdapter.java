package com.magrathea.trustengine.nonceallocation005;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import com.magrathea.trustengine.kms.encryption.NonceAuthorityStateBasename;
import com.magrathea.trustengine.kms.encryption.NonceAuthorityStateBasename.State;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;

/** Independently verifies only the active Nonce Authority v1 namespace inputs. */
final class NonceAuthorityNamespaceValidationAdapter {
    private static final int CHECKSUM_BYTES = 32;

    private NonceAuthorityNamespaceValidationAdapter() {
    }

    static String directoryBasename(
            KeyHandle keyHandle, String domain, String prefix, String suffix) {
        byte[] handle = keyHandle.token().getBytes(StandardCharsets.UTF_8);
        byte[] length = ByteBuffer.allocate(Short.BYTES)
                .putShort((short) handle.length)
                .array();
        return prefix + HexFormat.of().formatHex(sha256(
                domain.getBytes(StandardCharsets.US_ASCII), length, handle)) + suffix;
    }

    static String formerBrandedDirectoryBasename(KeyHandle keyHandle) {
        return directoryBasename(keyHandle, "MAGNONCE-DIR-V1", "magnonce-", ".v1");
    }

    static void assertAuthorityNamespace(byte[] encoded, String domain) {
        byte[] expectedMagic = "NONCAUTH".getBytes(StandardCharsets.US_ASCII);
        assertArrayEquals(expectedMagic, Arrays.copyOf(encoded, expectedMagic.length));
        int checksumOffset = encoded.length - CHECKSUM_BYTES;
        byte[] expectedChecksum = sha256(
                domain.getBytes(StandardCharsets.US_ASCII),
                Arrays.copyOf(encoded, checksumOffset));
        assertArrayEquals(
                expectedChecksum, Arrays.copyOfRange(encoded, checksumOffset, encoded.length));
    }

    static void assertStateNamespace(
            byte[] encodedAuthority,
            NonceAuthorityStateBasename state,
            String basename,
            String domain) {
        byte[] authorityChecksum = Arrays.copyOfRange(
                encodedAuthority,
                encodedAuthority.length - CHECKSUM_BYTES,
                encodedAuthority.length);
        byte[] dynamicState = ByteBuffer.allocate(1 + Long.BYTES + 2 * Long.BYTES)
                .put((byte) (state.state() == State.OPEN ? 0 : 1))
                .putLong(state.nextCounter())
                .putLong(state.token().getMostSignificantBits())
                .putLong(state.token().getLeastSignificantBits())
                .array();
        String expectedChecksum = HexFormat.of().formatHex(sha256(
                domain.getBytes(StandardCharsets.US_ASCII),
                authorityChecksum,
                dynamicState));
        String expectedBasename = String.format(
                java.util.Locale.ROOT,
                "nonce-authority-v1-%s-%010d-%s-%s.authority",
                state.state(), state.nextCounter(), state.token(), expectedChecksum);
        assertEquals(expectedBasename, basename);
    }

    private static byte[] sha256(byte[]... parts) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            for (byte[] part : parts) {
                digest.update(part);
            }
            return digest.digest();
        } catch (NoSuchAlgorithmException unavailable) {
            throw new AssertionError("SHA-256 is unavailable", unavailable);
        }
    }
}
