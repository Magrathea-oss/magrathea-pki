package com.magrathea.trustengine.x509.distribution;

public record CertificateChainRequest(
        String serialNumber,
        ChainFormat chainFormat) {
}
