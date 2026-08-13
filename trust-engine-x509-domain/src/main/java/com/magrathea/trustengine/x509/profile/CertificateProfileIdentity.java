package com.magrathea.trustengine.x509.profile;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

public record CertificateProfileIdentity(
        String canonicalJson,
        String sha256DigestHex,
        CertificateProfileId certificateProfileId) {
    private static final String ID_PREFIX = "x509-profile-v1-sha256-";

    public CertificateProfileIdentity {
        if (canonicalJson == null || sha256DigestHex == null || certificateProfileId == null) {
            throw new IllegalArgumentException("Certificate profile identity fields must not be null");
        }
        String derivedDigest = sha256Hex(canonicalJson);
        if (!sha256DigestHex.equals(derivedDigest)
                || !certificateProfileId.value().equals(ID_PREFIX + derivedDigest)) {
            throw new IllegalArgumentException(
                    "Certificate profile identity must match its canonical JSON");
        }
    }

    /**
     * Derives the content-addressed identity for a canonical certificate profile JSON string.
     * Called by the application/infrastructure serialization adapter; the domain record itself
     * no longer produces canonical JSON.
     */
    public static CertificateProfileIdentity derivedFrom(String canonicalJson) {
        String digest = sha256Hex(canonicalJson);
        return new CertificateProfileIdentity(
                canonicalJson, digest, new CertificateProfileId(ID_PREFIX + digest));
    }

    private static String sha256Hex(String canonicalJson) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(canonicalJson.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is required by the Java platform", impossible);
        }
    }
}
