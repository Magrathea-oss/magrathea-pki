package com.magrathea.trustengine.application.x509.certificate.csr;

/**
 * Inbound port for CSR signature validation.
 *
 * <p>Traceability: UC-X509-CSR-VALIDATE; feature
 * {@code features/x509/csr-handling.feature}; ARC42 requirements appendix,
 * REQ-X509-CSR-VALIDATE-001.
 */
public interface CsrValidationPort {

    /**
     * Validate a CSR's signature against an expected algorithm.
     *
     * @param command the validation command containing CSR and expected algorithm
     * @return the validation result, either success or a failure error
     */
    CsrValidationResult validate(ValidateCsrCommand command);
}
