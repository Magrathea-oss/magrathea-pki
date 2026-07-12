package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfileIntegrityResult;
import java.util.Objects;
import java.util.Optional;

/**
 * Verifies an already loaded approved manifest entry against retained CertificateProfile YAML bytes.
 *
 * <p>Traceability: UC-X509-PROFILE-INTEGRITY; feature
 * {@code features/x509/certificate-profile-integrity.feature}; ARC42 requirements appendix,
 * REQ-X509-PROFILE-INTEGRITY-001.
 */
public final class VerifyApprovedCertificateProfileIntegrityUseCase {
    private final CertificateProfileYamlAdmissionPort admissionPort;

    public VerifyApprovedCertificateProfileIntegrityUseCase(
            CertificateProfileYamlAdmissionPort admissionPort) {
        this.admissionPort = Objects.requireNonNull(admissionPort, "admissionPort must not be null");
    }

    public CertificateProfileIntegrityVerification verify(
            ApprovedCertificateProfileManifestEntry manifestEntry,
            byte[] retainedYamlBytes) {
        Objects.requireNonNull(manifestEntry, "manifestEntry must not be null");
        Objects.requireNonNull(retainedYamlBytes, "retainedYamlBytes must not be null");

        CertificateProfileAdmissionResult admissionResult = admissionPort.admit(retainedYamlBytes.clone());
        if (admissionResult.identity().isEmpty()) {
            return new CertificateProfileIntegrityVerification(
                    manifestEntry, admissionResult, Optional.empty());
        }

        CertificateProfileIntegrityResult integrityResult = CertificateProfileIntegrityResult.compare(
                manifestEntry.expectedProfileId(),
                admissionResult.identity().orElseThrow().certificateProfileId());
        return new CertificateProfileIntegrityVerification(
                manifestEntry, admissionResult, Optional.of(integrityResult));
    }
}
