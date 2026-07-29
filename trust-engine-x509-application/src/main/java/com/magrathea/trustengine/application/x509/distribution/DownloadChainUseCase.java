package com.magrathea.trustengine.application.x509.distribution;

import com.magrathea.trustengine.x509.distribution.CertificateChainRequest;
import com.magrathea.trustengine.x509.distribution.CertificateDistributionService;
import com.magrathea.trustengine.x509.distribution.CertificateRepository;
import java.util.Objects;

/**
 * Use case that orchestrates certificate chain download by delegating to the domain
 * {@link CertificateDistributionService}.
 *
 * <p>Traceability: UC-X509-CERT-DISTRIBUTION; feature
 * {@code features/x509/certificate-distribution.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-DISTRIBUTION-003, REQ-X509-CERT-DISTRIBUTION-004, REQ-X509-CERT-DISTRIBUTION-006.
 */
public final class DownloadChainUseCase implements CertificateDistributionPort {

    private final CertificateDistributionService distributionService;

    public DownloadChainUseCase(CertificateDistributionService distributionService) {
        this.distributionService = Objects.requireNonNull(
                distributionService, "distributionService must not be null");
    }

    @Override
    public DownloadCertificateResult downloadCertificate(DownloadCertificateCommand command) {
        throw new UnsupportedOperationException("Use DownloadCertificateUseCase");
    }

    @Override
    public DownloadChainResult downloadChain(DownloadChainCommand command) {
        Objects.requireNonNull(command, "command must not be null");

        CertificateChainRequest domainRequest = new CertificateChainRequest(
                command.serialNumber(),
                command.chainFormat());

        var domainResult = distributionService.downloadCertificateChain(domainRequest);

        if (domainResult instanceof com.magrathea.trustengine.x509.distribution.DownloadResult.Success s) {
            return new DownloadChainResult.Success(s.data());
        } else if (domainResult instanceof com.magrathea.trustengine.x509.distribution.DownloadResult.Failure f) {
            return new DownloadChainResult.Failure(f.error());
        } else {
            throw new IllegalStateException("Unexpected DownloadResult variant: " + domainResult);
        }
    }
}
