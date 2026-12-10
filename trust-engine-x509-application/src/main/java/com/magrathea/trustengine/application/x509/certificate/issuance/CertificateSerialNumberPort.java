package com.magrathea.trustengine.application.x509.certificate.issuance;

import java.math.BigInteger;
import reactor.core.publisher.Mono;

/** Reserves a positive certificate serial in the PKI deployment's durable namespace. */
@FunctionalInterface
public interface CertificateSerialNumberPort {
    Mono<BigInteger> reserve();
}
