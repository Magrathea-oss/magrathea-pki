package com.magrathea.trustengine.application.x509.distribution;

import com.magrathea.trustengine.x509.distribution.ChainFormat;
import java.util.Objects;

/**
 * Command to download a certificate chain in a specific format.
 *
 * <p>Traceability: UC-X509-CERT-DISTRIBUTION; feature
 * {@code features/x509/certificate-distribution.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-DISTRIBUTION-003, REQ-X509-CERT-DISTRIBUTION-004.
 *
 * @param serialNumber the serial number of the leaf certificate
 * @param chainFormat  the requested chain format (PEM_BUNDLE or PKCS7_CERTIFICATE_CHAIN)
 */
public record DownloadChainCommand(
        String serialNumber,
        ChainFormat chainFormat) {

    public DownloadChainCommand {
        Objects.requireNonNull(serialNumber, "serialNumber must not be null");
        Objects.requireNonNull(chainFormat, "chainFormat must not be null");
    }
}
