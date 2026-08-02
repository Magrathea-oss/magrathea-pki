package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfile;
import reactor.core.publisher.Mono;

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
     * @return a {@link Mono} emitting the canonical JSON string on success,
     *         or an error signal on failure
     */
    Mono<String> encodeCanonicalJson(CertificateProfile profile);
}
