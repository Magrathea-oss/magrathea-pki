package com.magrathea.trustengine.x509.distribution;

public record CertificateDownloadRequest(
        String serialNumber,
        CertificateEncoding encoding) {
}
