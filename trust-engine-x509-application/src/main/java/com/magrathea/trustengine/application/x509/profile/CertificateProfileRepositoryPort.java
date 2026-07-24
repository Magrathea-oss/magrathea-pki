package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.util.List;
import java.util.Optional;

/**
 * Provider-neutral read-only boundary for loading admitted certificate profiles.
 *
 * <p>Traceability: UC-X509-PROFILE-ADMIT, UC-X509-PROFILE-LIST;
 * features/x509/certificate-profile-lifecycle.feature; ARC42 requirements appendix,
 * REQ-X509-PROFILE-LIST-001.
 */
public interface CertificateProfileRepositoryPort {
    Optional<CertificateProfile> findById(CertificateProfileId profileId);

    List<CertificateProfile> findAll();
}
