package com.magrathea.trustengine.application.x509.distribution;

import com.magrathea.trustengine.x509.distribution.CertificateDistributionService;
import com.magrathea.trustengine.x509.distribution.CertificateDownloadRequest;
import com.magrathea.trustengine.x509.distribution.CertificateRepository;
import java.util.Objects;

/**
 * Use case that orchestrates certificate download by delegating to the domain
 * {@link CertificateDistributionService}.
 *
 * <p>Traceability: UC-X509-CERT-DISTRIBUTION; feature
 * {@code features/x509/certificate-distribution.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-DISTRIBUTION-001, REQ-X509-CERT-DISTRIBUTION-002, REQ-X509-CERT-DISTRIBUTION-005.
 */
public final class DownloadCertificateUseCase implements CertificateDistributionPort {

    private final CertificateDistributionService distributionService;

    public DownloadCertificateUseCase(CertificateDistributionService distributionService) {
        this.distributionService = Objects.requireNonNull(
                distributionService, "distributionService must not be null");
    }

    @Override
    public DownloadCertificateResult downloadCertificate(DownloadCertificateCommand command) {
        Objects.requireNonNull(command, "command must not be null");

        CertificateDownloadRequest domainRequest = new CertificateDownloadRequest(
                command.serialNumber(),
                command.encoding());

        var domainResult = distributionService.downloadCertificate(domainRequest);

        if (domainResult instanceof com.magrathea.trustengine.x509.distribution.DownloadResult.Success s) {
            return new DownloadCertificateResult.Success(s.data());
        } else if (domainResult instanceof com.magrathea.trustengine.x509.distribution.DownloadResult.Failure f) {
            return new DownloadCertificateResult.Failure(f.error());
        } else {
            throw new IllegalStateException("Unexpected DownloadResult variant: " + domainResult);
        }
    }

    @Override
    public DownloadChainResult downloadChain(DownloadChainCommand command) {
        throw new UnsupportedOperationException("Use DownloadChainUseCase");
    }
}
