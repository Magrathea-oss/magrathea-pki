package com.magrathea.trustengine.application.x509.certificate.revocation;

import reactor.core.publisher.Mono;

/** Application boundary for generating a signed CRL document. */
public interface CrlGenerationPort {

    /** Generate one signed CRL document from the supplied application command. */
    Mono<GenerateCrlResult> generateCrl(GenerateCrlCommand command);
}
