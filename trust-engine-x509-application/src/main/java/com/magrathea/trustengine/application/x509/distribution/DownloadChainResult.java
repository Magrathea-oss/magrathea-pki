package com.magrathea.trustengine.application.x509.distribution;

import com.magrathea.trustengine.x509.distribution.DistributionError;

/**
 * Sealed result type for download-chain operations.
 *
 * <p>Traceability: UC-X509-CERT-DISTRIBUTION; feature
 * {@code features/x509/certificate-distribution.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-DISTRIBUTION-003, REQ-X509-CERT-DISTRIBUTION-004, REQ-X509-CERT-DISTRIBUTION-006.
 */
public sealed interface DownloadChainResult {

    /**
     * Successful download of a certificate chain.
     *
     * @param data the encoded chain bytes (PEM bundle or PKCS#7 CERTIFICATE-CHAIN PBM)
     */
    record Success(byte[] data) implements DownloadChainResult {}

    /**
     * Chain download failed with a typed error.
     *
     * @param error the typed distribution error
     */
    record Failure(DistributionError error) implements DownloadChainResult {}
}
