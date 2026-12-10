package com.magrathea.trustengine.application.x509.distribution;

import reactor.core.publisher.Mono;

/** Infrastructure encoder port for a single X.509 certificate's PEM representation. */
public interface CertificatePemEncoderPort {

    Mono<byte[]> encodePemCertificate(byte[] certificateDer);
}
