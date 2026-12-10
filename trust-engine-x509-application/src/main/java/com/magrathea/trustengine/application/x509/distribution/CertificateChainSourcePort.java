package com.magrathea.trustengine.application.x509.distribution;

import java.util.List;
import reactor.core.publisher.Mono;

/** Reactive source of certificate artifacts and issuer chains used by distribution use cases. */
public interface CertificateChainSourcePort extends CertificateSourcePort {

    Mono<List<byte[]>> loadIssuerChain(String serialNumber);
}
