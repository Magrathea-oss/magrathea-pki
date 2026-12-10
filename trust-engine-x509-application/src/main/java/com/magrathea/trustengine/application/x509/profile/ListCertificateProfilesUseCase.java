package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.util.Objects;
import reactor.core.publisher.Flux;

/**
 * Lists all certificate profiles paired with the content-addressed identity
 * derived from their canonical JSON representation.
 *
 * <p>This use case owns repository access and identity-formation orchestration so
 * that the inbound adapter performs no inline derivation. The adapter follows the
 * {@code extract -> delegate -> response} pattern and delegates here.
 *
 * <p>Traceability: UC-X509-PROFILE-LIST; feature
 * {@code features/platform/web-interface.feature}; ARC42 requirements appendix,
 * REQ-PLATFORM-WEB-INTERFACE-021.
 */
public final class ListCertificateProfilesUseCase {

    private final CertificateProfileRepositoryPort repositoryPort;
    private final CertificateProfileEncoderPort encoderPort;
    private final CertificateProfileIdentityPort identityPort;

    public ListCertificateProfilesUseCase(
            CertificateProfileRepositoryPort repositoryPort,
            CertificateProfileEncoderPort encoderPort,
            CertificateProfileIdentityPort identityPort) {
        this.repositoryPort = Objects.requireNonNull(repositoryPort, "repositoryPort must not be null");
        this.encoderPort = Objects.requireNonNull(encoderPort, "encoderPort must not be null");
        this.identityPort = Objects.requireNonNull(identityPort, "identityPort must not be null");
    }

    /** Returns every certificate profile with its derived identity. */
    public Flux<ListedCertificateProfile> list() {
        return repositoryPort.findAll()
                .map(profile -> {
                    CertificateProfileId profileId = identityPort.derive(
                            encoderPort.encodeCanonicalJson(profile)).certificateProfileId();
                    return new ListedCertificateProfile(profile, profileId);
                });
    }

    /** A certificate profile paired with the identity derived from its canonical JSON. */
    public record ListedCertificateProfile(
            CertificateProfile profile,
            CertificateProfileId profileId) {
        public ListedCertificateProfile {
            Objects.requireNonNull(profile, "profile must not be null");
            Objects.requireNonNull(profileId, "profileId must not be null");
        }
    }
}
