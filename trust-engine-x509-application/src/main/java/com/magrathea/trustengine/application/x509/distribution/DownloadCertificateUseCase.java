package com.magrathea.trustengine.application.x509.distribution;

import java.util.Objects;
import reactor.core.publisher.Mono;

/**
 * Retrieves one certificate and delegates optional PEM formatting to infrastructure.
 *
 * <p>Traceability: UC-X509-CERT-DISTRIBUTION; feature
 * {@code features/x509/certificate-distribution.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-DISTRIBUTION-001, REQ-X509-CERT-DISTRIBUTION-002, REQ-X509-CERT-DISTRIBUTION-005.
 */
public final class DownloadCertificateUseCase implements DownloadCertificatePort {

    private final CertificateSourcePort source;
    private final CertificatePemEncoderPort pemEncoder;

    public DownloadCertificateUseCase(CertificateSourcePort source, CertificatePemEncoderPort pemEncoder) {
        this.source = Objects.requireNonNull(source, "source must not be null");
        this.pemEncoder = Objects.requireNonNull(pemEncoder, "pemEncoder must not be null");
    }

    @Override
    public Mono<DownloadCertificateResult> downloadCertificate(DownloadCertificateCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        return source.loadCertificate(command.serialNumber())
                .flatMap(certificate -> encode(command, certificate))
                .switchIfEmpty(Mono.just(new DownloadCertificateResult.Failure(
                        new DistributionError.CertificateNotFound(command.serialNumber()))));
    }

    private Mono<DownloadCertificateResult> encode(DownloadCertificateCommand command, byte[] certificate) {
        if (command.encoding() == CertificateEncoding.DER) {
            return Mono.just(new DownloadCertificateResult.Success(certificate));
        }
        return pemEncoder.encodePemCertificate(certificate)
                .map(encoded -> (DownloadCertificateResult) new DownloadCertificateResult.Success(encoded));
    }
}
