package com.magrathea.trustengine.application.x509.distribution;

import reactor.core.publisher.Mono;

/** Inbound application port for certificate-chain downloads. */
public interface DownloadChainPort {

    Mono<DownloadChainResult> downloadChain(DownloadChainCommand command);
}
