package com.magrathea.trustengine.application.x509.profile;

import java.util.Objects;

/**
 * Admits CertificateProfile YAML before identity formation.
 *
 * <p>Traceability: UC-X509-PROFILE-INTEGRITY; feature
 * {@code features/x509/certificate-profile-integrity.feature}; ARC42 requirements appendix,
 * REQ-X509-PROFILE-INTEGRITY-004.
 */
public final class AdmitCertificateProfileForIdentityFormationUseCase {
    private final CertificateProfileYamlAdmissionPort admissionPort;

    public AdmitCertificateProfileForIdentityFormationUseCase(CertificateProfileYamlAdmissionPort admissionPort) {
        this.admissionPort = Objects.requireNonNull(admissionPort, "admissionPort must not be null");
    }

    public CertificateProfileAdmissionResult admit(byte[] yamlBytes) {
        Objects.requireNonNull(yamlBytes, "yamlBytes must not be null");
        byte[] retainedYamlBytes = yamlBytes.clone();
        return admissionPort.admit(retainedYamlBytes);
    }
}
