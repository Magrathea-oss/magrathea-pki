package com.magrathea.trustengine.application.x509.certificate.csr;

import java.util.Objects;

/**
 * Command to parse a PKCS#10 CSR from raw PEM or DER bytes.
 *
 * <p>Traceability: UC-X509-CSR-PARSE; feature
 * {@code features/x509/csr-handling.feature}; ARC42 requirements appendix,
 * REQ-X509-CSR-PARSE-001.
 *
 * @param rawBytes the raw PEM or DER bytes of the CSR
 */
public record ParseCsrCommand(
        byte[] rawBytes) {

    public ParseCsrCommand {
        Objects.requireNonNull(rawBytes, "rawBytes must not be null");
        if (rawBytes.length == 0) {
            throw new IllegalArgumentException("rawBytes must not be empty");
        }
    }
}
