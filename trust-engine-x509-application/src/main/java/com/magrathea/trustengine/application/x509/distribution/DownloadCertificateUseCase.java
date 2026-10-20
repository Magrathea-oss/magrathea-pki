package com.magrathea.trustengine.application.x509.distribution;

import com.magrathea.trustengine.x509.distribution.CertificateDistributionService;
import com.magrathea.trustengine.x509.distribution.CertificateDownloadRequest;
import java.util.Objects;

/**
 * Use case that delegates single-certificate lookup to the domain service.
 *
 * <p>Traceability: UC-X509-CERT-DISTRIBUTION; feature
 * {@code features/x509/certificate-distribution.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-DISTRIBUTION-001, REQ-X509-CERT-DISTRIBUTION-002, REQ-X509-CERT-DISTRIBUTION-005.
 */
public final class DownloadCertificateUseCase implements DownloadCertificatePort {

    private final CertificateDistributionService distributionService;

    public DownloadCertificateUseCase(CertificateDistributionService distributionService) {
        this.distributionService = Objects.requireNonNull(
                distributionService, "distributionService must not be null");
    }

    @Override
    public DownloadCertificateResult downloadCertificate(DownloadCertificateCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        var request = new CertificateDownloadRequest(command.serialNumber(), command.encoding());
        var result = distributionService.downloadCertificate(request);
        if (result instanceof com.magrathea.trustengine.x509.distribution.DownloadResult.Success success) {
            return new DownloadCertificateResult.Success(success.data());
        }
        var failure = (com.magrathea.trustengine.x509.distribution.DownloadResult.Failure) result;
        return new DownloadCertificateResult.Failure(failure.error());
    }
}
