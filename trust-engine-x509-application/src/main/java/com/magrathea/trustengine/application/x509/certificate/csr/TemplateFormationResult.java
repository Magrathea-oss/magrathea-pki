package com.magrathea.trustengine.application.x509.certificate.csr;

import com.magrathea.trustengine.x509.certificate.csr.CertificateTemplate;
import com.magrathea.trustengine.x509.certificate.csr.CsrError;

/**
 * Sealed result type for certificate template formation operations.
 *
 * <p>Traceability: UC-X509-CSR-TEMPLATE; feature
 * {@code features/x509/csr-handling.feature}; ARC42 requirements appendix,
 * REQ-X509-CSR-TEMPLATE-001.
 */
public sealed interface TemplateFormationResult {

    /**
     * Successful template formation.
     *
     * @param certificateTemplate the formed certificate template
     */
    record Success(CertificateTemplate certificateTemplate) implements TemplateFormationResult {}

    /**
     * Template formation failed.
     *
     * @param error details of the failure
     */
    record Failure(CsrError error) implements TemplateFormationResult {}
}
