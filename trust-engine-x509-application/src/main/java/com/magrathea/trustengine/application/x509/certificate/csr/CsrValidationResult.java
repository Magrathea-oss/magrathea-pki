package com.magrathea.trustengine.application.x509.certificate.csr;

import com.magrathea.trustengine.x509.certificate.csr.CsrError;

/**
 * Sealed result type for CSR validation operations.
 *
 * <p>Traceability: UC-X509-CSR-VALIDATE; feature
 * {@code features/x509/csr-handling.feature}; ARC42 requirements appendix,
 * REQ-X509-CSR-VALIDATE-001.
 */
public sealed interface CsrValidationResult {

    /**
     * Successful validation — CSR signature and algorithm are valid.
     */
    record Success() implements CsrValidationResult {}

    /**
     * CSR validation failed.
     *
     * @param error details of the validation failure
     */
    record Failure(CsrError error) implements CsrValidationResult {}
}
