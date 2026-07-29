package com.magrathea.trustengine.application.x509.distribution;

import com.magrathea.trustengine.x509.distribution.CertificateEncoding;
import java.util.Objects;

/**
 * Command to download an issued certificate in a specific encoding.
 *
 * <p>Traceability: UC-X509-CERT-DISTRIBUTION; feature
 * {@code features/x509/certificate-distribution.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-DISTRIBUTION-001, REQ-X509-CERT-DISTRIBUTION-002.
 *
 * @param serialNumber the serial number of the certificate to download
 * @param encoding     the requested encoding (DER or PEM)
 */
public record DownloadCertificateCommand(
        String serialNumber,
        CertificateEncoding encoding) {

    public DownloadCertificateCommand {
        Objects.requireNonNull(serialNumber, "serialNumber must not be null");
        Objects.requireNonNull(encoding, "encoding must not be null");
    }
}
