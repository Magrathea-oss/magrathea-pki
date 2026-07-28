package com.magrathea.trustengine.application.x509.certificate.csr;

import com.magrathea.trustengine.x509.certificate.csr.CertificateSigningRequest;
import java.util.Objects;

/**
 * Command to validate a CSR against an expected signature algorithm.
 *
 * <p>Traceability: UC-X509-CSR-VALIDATE; feature
 * {@code features/x509/csr-handling.feature}; ARC42 requirements appendix,
 * REQ-X509-CSR-VALIDATE-001.
 *
 * @param csr                the parsed certificate signing request
 * @param expectedAlgorithm  the expected signature algorithm
 * @param rawBytes           the original CSR DER or PEM bytes (for cryptographic verification)
 */
public record ValidateCsrCommand(
        CertificateSigningRequest csr,
        String expectedAlgorithm,
        byte[] rawBytes) {

    public ValidateCsrCommand {
        Objects.requireNonNull(csr, "csr must not be null");
        Objects.requireNonNull(expectedAlgorithm, "expectedAlgorithm must not be null");
        if (expectedAlgorithm.isEmpty()) {
            throw new IllegalArgumentException("expectedAlgorithm must not be empty");
        }
    }

    /**
     * Convenience factory for commands without raw bytes (structural validation only).
     */
    public static ValidateCsrCommand structuralOnly(
            CertificateSigningRequest csr, String expectedAlgorithm) {
        return new ValidateCsrCommand(csr, expectedAlgorithm, null);
    }
}
