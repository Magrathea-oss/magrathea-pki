package com.magrathea.trustengine.application.x509.distribution;

import java.util.List;
import reactor.core.publisher.Mono;

/** Outbound wire-format encoder for an ordered leaf-and-issuer certificate chain. */
public interface CertificateChainEncoderPort {

    Mono<byte[]> encodePemBundle(List<byte[]> certificatesDer);

    Mono<byte[]> encodePkcs7CertificateChain(List<byte[]> certificatesDer);
}
