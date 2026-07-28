package com.magrathea.trustengine.x509.distribution;

public sealed interface DistributionError {
    record CertificateNotFound(String serialNumber) implements DistributionError {}
    record CaCertificateNotFound(String serialNumber) implements DistributionError {}
}
