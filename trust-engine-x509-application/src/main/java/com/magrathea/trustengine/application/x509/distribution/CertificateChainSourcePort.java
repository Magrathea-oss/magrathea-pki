package com.magrathea.trustengine.application.x509.distribution;

import java.util.List;
import reactor.core.publisher.Mono;

/** Reactive source of immutable certificate artifacts used by chain-download use cases. */
public interface CertificateChainSourcePort {

    Mono<byte[]> loadCertificate(String serialNumber);

    Mono<List<byte[]>> loadIssuerChain(String serialNumber);
}
