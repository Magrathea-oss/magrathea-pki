package com.magrathea.trustengine.application.x509.certificate.csr;

/**
 * Inbound port for certificate template formation from a CSR and profile.
 *
 * <p>Traceability: UC-X509-CSR-TEMPLATE; feature
 * {@code features/x509/csr-handling.feature}; ARC42 requirements appendix,
 * REQ-X509-CSR-TEMPLATE-001.
 */
public interface CertificateTemplateFormationPort {

    /**
     * Form a certificate template from a CSR and profile.
     *
     * @param command the template formation command containing CSR, profileId, and profile
     * @return the formation result, either a template or a failure error
     */
    TemplateFormationResult formTemplate(FormTemplateCommand command);
}
