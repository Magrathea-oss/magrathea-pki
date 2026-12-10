package com.magrathea.trustengine.application.x509.certificate.csr;

/**
 * Inbound application port for validating a parsed CSR.
 *
 * <p>Traceability: UC-X509-CSR-VALIDATE; feature
 * {@code features/x509/csr-handling.feature}; ARC42 requirements appendix,
 * REQ-X509-CSR-HANDLING-002/003.
 */
public interface CsrValidationPort {
    CsrValidationResult validate(ValidateCsrCommand command);
}
