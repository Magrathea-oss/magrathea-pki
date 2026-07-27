package com.magrathea.trustengine.application.x509.certificate.revocation;

import java.util.Objects;

/**
 * Command to check the revocation status of a certificate via OCSP.
 *
 * <p>Traceability: UC-X509-OCSP-STATUS; feature
 * {@code features/x509/certificate-revocation.feature}; ARC42 requirements appendix,
 * REQ-X509-REVOCATION-OCSP-001.
 *
 * @param serialNumber the serial number of the certificate to check
 */
public record CheckStatusCommand(
        String serialNumber) {

    public CheckStatusCommand {
        Objects.requireNonNull(serialNumber, "serialNumber must not be null");
    }
}
