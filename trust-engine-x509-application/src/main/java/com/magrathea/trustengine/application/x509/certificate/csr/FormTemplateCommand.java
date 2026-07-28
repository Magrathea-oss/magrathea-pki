package com.magrathea.trustengine.application.x509.certificate.csr;

import com.magrathea.trustengine.x509.certificate.csr.CertificateSigningRequest;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.util.Objects;

/**
 * Command to form a certificate template from a CSR and a certificate profile.
 *
 * <p>Traceability: UC-X509-CSR-TEMPLATE; feature
 * {@code features/x509/csr-handling.feature}; ARC42 requirements appendix,
 * REQ-X509-CSR-TEMPLATE-001.
 *
 * @param csr              the parsed certificate signing request
 * @param profileId        the certificate profile identifier
 * @param profile          the resolved certificate profile
 * @param domainConstraint optional domain constraint for subject validation
 *                         (e.g., "magrathea-pki.test"), or null to skip
 */
public record FormTemplateCommand(
        CertificateSigningRequest csr,
        CertificateProfileId profileId,
        CertificateProfile profile,
        String domainConstraint) {

    public FormTemplateCommand {
        Objects.requireNonNull(csr, "csr must not be null");
        Objects.requireNonNull(profileId, "profileId must not be null");
        Objects.requireNonNull(profile, "profile must not be null");
    }

    /**
     * Convenience factory for commands without a domain constraint.
     */
    public static FormTemplateCommand withoutConstraint(
            CertificateSigningRequest csr,
            CertificateProfileId profileId,
            CertificateProfile profile) {
        return new FormTemplateCommand(csr, profileId, profile, null);
    }
}
