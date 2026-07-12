package com.magrathea.trustengine.application.x509.profile;

/** Supplies a new identifier for each certificate-profile lifecycle event envelope. */
@FunctionalInterface
public interface CertificateProfileLifecycleEventIdGeneratorPort {
    String nextEventId();
}
