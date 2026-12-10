package com.magrathea.trustengine.infrastructure.x509.profile;

import com.magrathea.trustengine.application.x509.profile.CertificateProfileIdentity;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIdentityPort;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;

/** Infrastructure adapter deriving the v1 SHA-256 identity from canonical JSON UTF-8 bytes. */
public final class Sha256CertificateProfileIdentityAdapter implements CertificateProfileIdentityPort {
    private static final String ID_PREFIX = "x509-profile-v1-sha256-";

    @Override
    public CertificateProfileIdentity derive(String canonicalJson) {
        Objects.requireNonNull(canonicalJson, "canonicalJson");
        try {
            String digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(canonicalJson.getBytes(StandardCharsets.UTF_8)));
            return new CertificateProfileIdentity(
                    canonicalJson, digest, new CertificateProfileId(ID_PREFIX + digest));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is required by the Java platform", impossible);
        }
    }
}
