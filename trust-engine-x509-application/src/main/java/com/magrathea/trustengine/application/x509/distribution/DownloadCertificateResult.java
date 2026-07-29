package com.magrathea.trustengine.application.x509.distribution;

import com.magrathea.trustengine.x509.distribution.DistributionError;

/**
 * Sealed result type for download-certificate operations.
 *
 * <p>Traceability: UC-X509-CERT-DISTRIBUTION; feature
 * {@code features/x509/certificate-distribution.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-DISTRIBUTION-001, REQ-X509-CERT-DISTRIBUTION-002, REQ-X509-CERT-DISTRIBUTION-005.
 */
public sealed interface DownloadCertificateResult {

    /**
     * Successful download of a certificate.
     *
     * @param data the encoded certificate bytes (DER or PEM)
     */
    record Success(byte[] data) implements DownloadCertificateResult {}

    /**
     * Certificate download failed with a typed error.
     *
     * @param error the typed distribution error
     */
    record Failure(DistributionError error) implements DownloadCertificateResult {}
}
