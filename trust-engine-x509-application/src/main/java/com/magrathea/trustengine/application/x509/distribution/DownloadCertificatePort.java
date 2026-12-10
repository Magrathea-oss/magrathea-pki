package com.magrathea.trustengine.application.x509.distribution;

import reactor.core.publisher.Mono;

/** Inbound application port for downloading one issued certificate. */
public interface DownloadCertificatePort {

    Mono<DownloadCertificateResult> downloadCertificate(DownloadCertificateCommand command);
}
