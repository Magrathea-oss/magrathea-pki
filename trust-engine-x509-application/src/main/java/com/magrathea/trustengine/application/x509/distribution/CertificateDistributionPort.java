package com.magrathea.trustengine.application.x509.distribution;

/**
 * Inbound port for certificate distribution operations.
 *
 * <p>Traceability: UC-X509-CERT-DISTRIBUTION; feature
 * {@code features/x509/certificate-distribution.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-DISTRIBUTION-001 through REQ-X509-CERT-DISTRIBUTION-006.
 */
public interface CertificateDistributionPort {

    /**
     * Downloads an issued certificate in the requested encoding (DER or PEM).
     *
     * @param command the download-certificate command specifying serial number and encoding
     * @return the download result, either a success with the encoded bytes or a typed error
     */
    DownloadCertificateResult downloadCertificate(DownloadCertificateCommand command);

    /**
     * Downloads a certificate chain (leaf + intermediates + root) in the requested format
     * (PEM bundle or PKCS#7 CERTIFICATE-CHAIN PBM).
     *
     * @param command the download-chain command specifying serial number and chain format
     * @return the download result, either a success with the encoded chain bytes or a typed error
     */
    DownloadChainResult downloadChain(DownloadChainCommand command);
}
