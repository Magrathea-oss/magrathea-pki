package com.magrathea.trustengine.application.x509.distribution;

import reactor.core.publisher.Mono;

/** Outbound application port for loading an issued certificate artifact by serial number. */
public interface CertificateSourcePort {

    Mono<byte[]> loadCertificate(String serialNumber);
}
