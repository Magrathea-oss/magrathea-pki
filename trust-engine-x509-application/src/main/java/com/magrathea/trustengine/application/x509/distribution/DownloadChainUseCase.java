package com.magrathea.trustengine.application.x509.distribution;

import com.magrathea.trustengine.x509.distribution.DistributionError;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import reactor.core.publisher.Mono;

/**
 * Downloads and encodes a leaf certificate with its issuer chain.
 *
 * <p>Traceability: UC-X509-CERT-DISTRIBUTION; feature
 * {@code features/x509/certificate-distribution.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-DISTRIBUTION-003, REQ-X509-CERT-DISTRIBUTION-004, REQ-X509-CERT-DISTRIBUTION-006.
 */
public final class DownloadChainUseCase implements DownloadChainPort {

    private final CertificateChainSourcePort source;
    private final CertificateChainEncoderPort encoder;

    public DownloadChainUseCase(CertificateChainSourcePort source, CertificateChainEncoderPort encoder) {
        this.source = Objects.requireNonNull(source, "source must not be null");
        this.encoder = Objects.requireNonNull(encoder, "encoder must not be null");
    }

    @Override
    public Mono<DownloadChainResult> downloadChain(DownloadChainCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        return source.loadCertificate(command.serialNumber())
                .flatMap(leaf -> source.loadIssuerChain(command.serialNumber())
                        .flatMap(issuers -> encode(command, leaf, issuers))
                        .switchIfEmpty(Mono.just(new DownloadChainResult.Failure(
                                new DistributionError.CaCertificateNotFound(command.serialNumber())))))
                .switchIfEmpty(Mono.just(new DownloadChainResult.Failure(
                        new DistributionError.CertificateNotFound(command.serialNumber()))));
    }

    private Mono<DownloadChainResult> encode(DownloadChainCommand command, byte[] leaf, List<byte[]> issuers) {
        List<byte[]> certificates = new ArrayList<>(issuers.size() + 1);
        certificates.add(leaf);
        certificates.addAll(issuers);
        Mono<byte[]> encoded = switch (command.chainFormat()) {
            case PEM_BUNDLE -> encoder.encodePemBundle(List.copyOf(certificates));
            case PKCS7_CERTIFICATE_CHAIN -> encoder.encodePkcs7CertificateChain(List.copyOf(certificates));
        };
        return encoded.map(bytes -> (DownloadChainResult) new DownloadChainResult.Success(bytes));
    }
}
