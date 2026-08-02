package com.magrathea.trustengine.x509.certificate.authority;

public record CertificateLifecycleVersion(long value) {

    public CertificateLifecycleVersion {
        if (value < 1) {
            throw new IllegalArgumentException("CertificateLifecycleVersion must be at least 1");
        }
    }
}
