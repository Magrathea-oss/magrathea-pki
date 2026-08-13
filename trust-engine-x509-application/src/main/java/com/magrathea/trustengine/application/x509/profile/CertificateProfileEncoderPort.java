package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfile;

/**
 * Port for encoding a {@link CertificateProfile} into canonical JSON.
 *
 * <p>This is the application-layer boundary that separates domain profile
 * logic from serialization concerns. The implementation delegates to a
 * standard library JSON encoder (Jackson) and returns the canonical UTF-8
 * JSON string for identity derivation and integrity verification.
 */
public interface CertificateProfileEncoderPort {

    /**
     * Encodes the given {@link CertificateProfile} into its canonical JSON
     * representation.
     *
     * @param profile the certificate profile to encode; must not be null
     * @return the canonical JSON string for identity derivation
     */
    String encodeCanonicalJson(CertificateProfile profile);
}
