package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.CertificateProfileIdentity;
import java.util.List;
import java.util.Objects;

/**
 * Lists all certificate profiles paired with the content-addressed identity
 * derived from their canonical JSON representation.
 *
 * <p>This use case owns repository access and identity-formation orchestration so
 * that the inbound adapter performs no inline derivation. The adapter follows the
 * {@code extract -> delegate -> response} pattern and delegates here.
 *
 * <p>Traceability: UC-X509-PROFILE-LIST; feature
 * {@code features/x509/certificate-profile-lifecycle.feature}; ARC42 requirements appendix,
 * REQ-X509-PROFILE-LIST-001.
 */
public final class ListCertificateProfilesUseCase {

    private final CertificateProfileRepositoryPort repositoryPort;
    private final CertificateProfileEncoderPort encoderPort;

    public ListCertificateProfilesUseCase(
            CertificateProfileRepositoryPort repositoryPort,
            CertificateProfileEncoderPort encoderPort) {
        this.repositoryPort = Objects.requireNonNull(repositoryPort, "repositoryPort must not be null");
        this.encoderPort = Objects.requireNonNull(encoderPort, "encoderPort must not be null");
    }

    /** Returns every certificate profile with its derived identity. */
    public List<ListedCertificateProfile> list() {
        List<CertificateProfile> profiles = repositoryPort.findAll();
        return profiles.stream()
                .map(profile -> {
                    CertificateProfileId profileId = CertificateProfileIdentity.derivedFrom(
                            encoderPort.encodeCanonicalJson(profile)).certificateProfileId();
                    return new ListedCertificateProfile(profile, profileId);
                })
                .toList();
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
