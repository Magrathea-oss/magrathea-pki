package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfileRepository;

/**
 * Application-level read-only port that extends the domain
 * {@link CertificateProfileRepository}.
 *
 * <p>Traceability: UC-X509-PROFILE-ADMIT, UC-X509-PROFILE-LIST;
 * features/x509/certificate-profile-lifecycle.feature; ARC42 requirements appendix,
 * REQ-X509-PROFILE-LIST-001.
 */
public interface CertificateProfileRepositoryPort extends CertificateProfileRepository {
    // Additional application-only methods may be added here
}
