package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Immutable application projection of canonical profile content and its derived identity.
 *
 * <p>Traceability: `features/x509/certificate-profile-integrity.feature`,
 * REQ-X509-PROFILE-INTEGRITY-001 and -015; ADR 0014.</p>
 */
public record CertificateProfileIdentity(
        String canonicalJson,
        String sha256DigestHex,
        CertificateProfileId certificateProfileId) {
    private static final String ID_PREFIX = "x509-profile-v1-sha256-";
    private static final Pattern SHA256_HEX = Pattern.compile("[0-9a-f]{64}");

    public CertificateProfileIdentity {
        Objects.requireNonNull(canonicalJson, "canonicalJson");
        Objects.requireNonNull(sha256DigestHex, "sha256DigestHex");
        Objects.requireNonNull(certificateProfileId, "certificateProfileId");
        if (!SHA256_HEX.matcher(sha256DigestHex).matches()
                || !certificateProfileId.value().equals(ID_PREFIX + sha256DigestHex)) {
            throw new IllegalArgumentException("Certificate profile identity fields do not agree");
        }
    }
}
