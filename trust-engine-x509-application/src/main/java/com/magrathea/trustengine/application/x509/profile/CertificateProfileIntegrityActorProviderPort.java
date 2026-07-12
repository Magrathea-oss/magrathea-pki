package com.magrathea.trustengine.application.x509.profile;

/** Supplies the actor or system identity responsible for integrity verification. */
@FunctionalInterface
public interface CertificateProfileIntegrityActorProviderPort {
    String actorOrSystemIdentity();
}
