package com.magrathea.trustengine.x509.profile;

public enum CertificateProfileLifecycleEventType {
    CERTIFICATE_PROFILE_REGISTERED("CERTIFICATE_PROFILE_REGISTERED");

    private final String wireToken;

    private CertificateProfileLifecycleEventType(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }
}
