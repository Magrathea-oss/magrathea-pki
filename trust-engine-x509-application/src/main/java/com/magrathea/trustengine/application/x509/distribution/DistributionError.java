package com.magrathea.trustengine.application.x509.distribution;

/** Typed failures returned by certificate distribution use cases. */
public sealed interface DistributionError {

    /** A certificate with the requested serial number is unavailable. */
    record CertificateNotFound(String serialNumber) implements DistributionError {}

    /** A certificate in the requested issuer chain is unavailable. */
    record CaCertificateNotFound(String serialNumber) implements DistributionError {}
}
