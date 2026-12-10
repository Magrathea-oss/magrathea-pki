package com.magrathea.trustengine.application.x509.profile;

/** Stable event-type token in the certificate-profile lifecycle envelope contract. */
public enum CertificateProfileLifecycleEventType {
    CERTIFICATE_PROFILE_REGISTERED("CERTIFICATE_PROFILE_REGISTERED");

    private final String wireToken;

    CertificateProfileLifecycleEventType(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }
}
