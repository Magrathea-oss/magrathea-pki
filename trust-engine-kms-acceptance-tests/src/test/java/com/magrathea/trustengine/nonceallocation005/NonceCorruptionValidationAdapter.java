package com.magrathea.trustengine.nonceallocation005;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

/** Creates bounded malformed fixtures only after canonical serialization has delegated. */
final class NonceCorruptionValidationAdapter {
    private NonceCorruptionValidationAdapter() {
    }

    static Path differentDirectory(Path canonicalDirectory) {
        String canonical = canonicalDirectory.getFileName().toString();
        int index = lastLowercaseHex(canonical);
        String malformed = canonical.substring(0, index)
                + alternateHex(canonical.charAt(index))
                + canonical.substring(index + 1);
        return canonicalDirectory.resolveSibling(malformed);
    }

    static String impossibleOpenCounter(String canonicalStateBasename) {
        String marker = "-0000000000-";
        if (!canonicalStateBasename.contains(marker)) {
            throw new IllegalArgumentException("Fixture is not OPEN counter zero");
        }
        return canonicalStateBasename.replace(marker, "-4294967296-");
    }

    static String corruptStateChecksum(String canonicalStateBasename) {
        int index = lastLowercaseHex(canonicalStateBasename);
        return canonicalStateBasename.substring(0, index)
                + alternateHex(canonicalStateBasename.charAt(index))
                + canonicalStateBasename.substring(index + 1);
    }

    static byte[] alterFirstByte(byte[] canonicalAuthority) {
        if (canonicalAuthority.length == 0) {
            throw new IllegalArgumentException("Canonical authority is empty");
        }
        byte[] malformed = canonicalAuthority.clone();
        malformed[0] ^= 1;
        return malformed;
    }

    static byte[] formerBrandedAuthorityMagic(byte[] canonicalAuthority) {
        byte[] malformed = canonicalAuthority.clone();
        byte[] formerMagic = "MAGNONCE".getBytes(StandardCharsets.US_ASCII);
        if (malformed.length < formerMagic.length) {
            throw new IllegalArgumentException("Canonical authority is too short");
        }
        System.arraycopy(formerMagic, 0, malformed, 0, formerMagic.length);
        return malformed;
    }

    static String formerBrandedStateBasename(String canonicalStateBasename) {
        String activePrefix = "nonce-authority-v1-";
        if (!canonicalStateBasename.startsWith(activePrefix)) {
            throw new IllegalArgumentException("State basename is not active Nonce Authority v1");
        }
        return "magnonce-v1-" + canonicalStateBasename.substring(activePrefix.length());
    }

    private static int lastLowercaseHex(String value) {
        for (int index = value.length() - 1; index >= 0; index--) {
            char candidate = value.charAt(index);
            if (candidate >= '0' && candidate <= '9'
                    || candidate >= 'a' && candidate <= 'f') {
                return index;
            }
        }
        throw new IllegalArgumentException("Fixture has no lowercase hexadecimal character");
    }

    private static char alternateHex(char value) {
        return value == '0' ? '1' : '0';
    }
}
