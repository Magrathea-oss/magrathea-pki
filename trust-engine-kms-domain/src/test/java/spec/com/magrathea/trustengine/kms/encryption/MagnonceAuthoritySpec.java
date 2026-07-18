package spec.com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.encryption.MagnonceAuthority;
import com.magrathea.trustengine.kms.encryption.NonceFixedField;
import com.magrathea.trustengine.kms.key.KeyHandle;

import java.lang.reflect.InvocationTargetException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;

public class MagnonceAuthoritySpec extends MagnonceAuthoritySpecSupport {
    private static final byte[] MAGIC = "MAGNONCE".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CHECKSUM_DOMAIN =
            "MAGNONCE-AUTHORITY-V1".getBytes(StandardCharsets.US_ASCII);

    /**
     * Accepted ADR 0013; REQ-KMS-ENCRYPTION-005 cases 01 and 04 —
     * features/kms/key-encryption.feature.
     */
    public void it_creates_the_immutable_canonical_magnonce_version_1_authority() {
        byte[] suppliedFixedField = {0, 1, 2, 3, 4, 5, 6, (byte) 255};
        KeyHandle exactHandle = new KeyHandle("key-e\u0301");
        NonceFixedField fixedField = new NonceFixedField(suppliedFixedField);

        shouldBeARecord();
        beConstructedWith(exactHandle, fixedField);

        MagnonceAuthority authority = new MagnonceAuthority(exactHandle, fixedField);
        byte[] expected = HexFormat.of().parseHex(
                "4d41474e4f4e4345000100420000000001000700010203040506ff"
                        + "6b65792d65cc819e51113e4e31d363861d5837e26c821e2dcc4656633919"
                        + "396651388dbfc58fe8");
        shouldEqual(Arrays.equals(authority.encode(), expected), true);
        shouldEqual(authority.keyHandle(), exactHandle);
        shouldEqual(authority.fixedField(), fixedField);

        suppliedFixedField[0] = 99;
        byte[] exposedEncoding = authority.encode();
        exposedEncoding[0] = 0;
        byte[] exposedFixedField = authority.fixedField().bytes();
        exposedFixedField[0] = 99;
        shouldEqual(Arrays.equals(authority.encode(), expected), true);

        MagnonceAuthority equalAuthority = new MagnonceAuthority(
                new KeyHandle("key-e\u0301"),
                new NonceFixedField(new byte[] {0, 1, 2, 3, 4, 5, 6, (byte) 255}));
        shouldEqual(authority, equalAuthority);
        shouldEqual(authority.hashCode(), equalAuthority.hashCode());

        assertCanonicalBoundary(new MagnonceAuthority(
                new KeyHandle("a"), new NonceFixedField(new byte[8])), 1, 60);
        assertCanonicalBoundary(new MagnonceAuthority(
                new KeyHandle("h".repeat(255)), new NonceFixedField(new byte[8])), 255, 314);
        assertInvalidAuthority(() -> new MagnonceAuthority(null, fixedField));
        assertInvalidAuthority(() -> new MagnonceAuthority(exactHandle, null));
    }

    /**
     * Accepted ADR 0013; REQ-KMS-ENCRYPTION-005 case 24 —
     * features/kms/key-encryption.feature.
     */
    public void it_strictly_parses_only_canonical_magnonce_version_1_authorities() {
        MagnonceAuthority expected = new MagnonceAuthority(
                new KeyHandle("key-e\u0301"),
                new NonceFixedField(new byte[] {0, 1, 2, 3, 4, 5, 6, (byte) 255}));
        byte[] canonical = expected.encode();
        byte[] preservedCanonical = canonical.clone();

        MagnonceAuthority parsed = MagnonceAuthority.parse(canonical);
        shouldEqual(parsed, expected);
        shouldEqual(Arrays.equals(parsed.encode(), preservedCanonical), true);
        canonical[0] = 0;
        shouldEqual(Arrays.equals(parsed.encode(), preservedCanonical), true);

        MagnonceAuthority minimum = new MagnonceAuthority(
                new KeyHandle("a"), new NonceFixedField(new byte[8]));
        MagnonceAuthority maximum = new MagnonceAuthority(
                new KeyHandle("h".repeat(255)), new NonceFixedField(new byte[8]));
        shouldEqual(MagnonceAuthority.parse(minimum.encode()), minimum);
        shouldEqual(MagnonceAuthority.parse(maximum.encode()), maximum);

        assertInvalidAuthority(() -> MagnonceAuthority.parse(null));
        assertInvalidAuthority(() -> MagnonceAuthority.parse(
                Arrays.copyOf(preservedCanonical, preservedCanonical.length - 1)));
        assertInvalidAuthority(() -> MagnonceAuthority.parse(
                Arrays.copyOf(preservedCanonical, preservedCanonical.length + 1)));

        byte[] wrongMagic = preservedCanonical.clone();
        wrongMagic[0] ^= 1;
        assertInvalidAuthority(() -> MagnonceAuthority.parse(wrongMagic));

        byte[] wrongVersion = preservedCanonical.clone();
        wrongVersion[9] = 2;
        assertInvalidAuthority(() -> MagnonceAuthority.parse(wrongVersion));

        byte[] wrongAuthorityLength = preservedCanonical.clone();
        wrongAuthorityLength[11]--;
        assertInvalidAuthority(() -> MagnonceAuthority.parse(wrongAuthorityLength));

        byte[] wrongFlags = preservedCanonical.clone();
        wrongFlags[15] = 1;
        assertInvalidAuthority(() -> MagnonceAuthority.parse(wrongFlags));

        byte[] wrongChecksumAlgorithm = preservedCanonical.clone();
        wrongChecksumAlgorithm[16] = 2;
        assertInvalidAuthority(() -> MagnonceAuthority.parse(wrongChecksumAlgorithm));

        byte[] emptyHandle = preservedCanonical.clone();
        emptyHandle[17] = 0;
        emptyHandle[18] = 0;
        assertInvalidAuthority(() -> MagnonceAuthority.parse(emptyHandle));

        byte[] oversizedHandle = preservedCanonical.clone();
        oversizedHandle[17] = 1;
        oversizedHandle[18] = 0;
        assertInvalidAuthority(() -> MagnonceAuthority.parse(oversizedHandle));

        byte[] inconsistentHandleLength = preservedCanonical.clone();
        inconsistentHandleLength[18]--;
        assertInvalidAuthority(() -> MagnonceAuthority.parse(inconsistentHandleLength));

        byte[] malformedUtf8 = preservedCanonical.clone();
        int checksumOffset = malformedUtf8.length - 32;
        malformedUtf8[checksumOffset - 2] = (byte) 0xc3;
        malformedUtf8[checksumOffset - 1] = 0x28;
        rewriteChecksum(malformedUtf8);
        assertInvalidAuthority(() -> MagnonceAuthority.parse(malformedUtf8));

        byte[] wrongChecksum = preservedCanonical.clone();
        wrongChecksum[wrongChecksum.length - 1] ^= 1;
        assertInvalidAuthority(() -> MagnonceAuthority.parse(wrongChecksum));
    }

    private void rewriteChecksum(byte[] authority) {
        int checksumOffset = authority.length - 32;
        byte[] expectedChecksum = sha256(
                CHECKSUM_DOMAIN, Arrays.copyOf(authority, checksumOffset));
        System.arraycopy(expectedChecksum, 0, authority, checksumOffset, expectedChecksum.length);
    }

    private void assertCanonicalBoundary(
            MagnonceAuthority authority, int expectedHandleLength, int expectedAuthorityLength) {
        byte[] encoded = authority.encode();
        ByteBuffer fields = ByteBuffer.wrap(encoded);
        byte[] magic = new byte[MAGIC.length];
        fields.get(magic);
        shouldEqual(Arrays.equals(magic, MAGIC), true);
        shouldEqual(Short.toUnsignedInt(fields.getShort()), 1);
        shouldEqual(Short.toUnsignedInt(fields.getShort()), expectedAuthorityLength);
        shouldEqual(fields.getInt(), 0);
        shouldEqual(Byte.toUnsignedInt(fields.get()), 1);
        shouldEqual(Short.toUnsignedInt(fields.getShort()), expectedHandleLength);
        shouldEqual(encoded.length, expectedAuthorityLength);

        int checksumOffset = encoded.length - 32;
        byte[] expectedChecksum = sha256(
                CHECKSUM_DOMAIN, Arrays.copyOf(encoded, checksumOffset));
        shouldEqual(Arrays.equals(
                Arrays.copyOfRange(encoded, checksumOffset, encoded.length), expectedChecksum), true);
    }

    private void assertInvalidAuthority(Runnable construction) {
        try {
            construction.run();
            throw new AssertionError("Expected an invalid MAGNONCE authority to be rejected");
        } catch (IllegalArgumentException invalidAuthority) {
            shouldEqual(
                    invalidAuthority.getClass().getName(),
                    "com.magrathea.trustengine.kms.encryption.InvalidMagnonceAuthorityException");
            shouldEqual(readCode(invalidAuthority), "INVALID_MAGNONCE_AUTHORITY");
            shouldEqual(invalidAuthority.getMessage(), "MAGNONCE authority values are invalid");
            shouldEqual(invalidAuthority.getMessage().contains("key-e"), false);
        }
    }

    private String readCode(IllegalArgumentException invalidAuthority) {
        try {
            return (String) invalidAuthority.getClass().getMethod("code").invoke(invalidAuthority);
        } catch (NoSuchMethodException | IllegalAccessException | InvocationTargetException reflectionFailure) {
            throw new AssertionError("Expected a stable typed MAGNONCE authority failure", reflectionFailure);
        }
    }

    private byte[] sha256(byte[] first, byte[] second) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(first);
            return digest.digest(second);
        } catch (NoSuchAlgorithmException unavailableSha256) {
            throw new AssertionError("SHA-256 must be available", unavailableSha256);
        }
    }
}
