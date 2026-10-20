package com.magrathea.trustengine.application.x509.distribution;

/** Inbound application port for downloading one issued certificate. */
public interface DownloadCertificatePort {

    DownloadCertificateResult downloadCertificate(DownloadCertificateCommand command);
}
