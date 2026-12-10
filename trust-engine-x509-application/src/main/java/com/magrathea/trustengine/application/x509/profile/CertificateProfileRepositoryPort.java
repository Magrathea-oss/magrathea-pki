package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * Application-owned read-only boundary for certificate-profile lookup and listing.
 *
 * <p>{@link Mono} preserves zero-or-one lookup cardinality and {@link Flux} preserves
 * zero-to-many listing cardinality. Persistence and profile loading are infrastructure
 * concerns.
 *
 * <p>Traceability: UC-X509-PROFILE-LIST; feature
 * {@code features/platform/web-interface.feature}; ARC42 requirement
 * {@code REQ-PLATFORM-WEB-INTERFACE-021}.
 */
public interface CertificateProfileRepositoryPort {
    Mono<CertificateProfile> findById(CertificateProfileId profileId);

    Flux<CertificateProfile> findAll();
}
