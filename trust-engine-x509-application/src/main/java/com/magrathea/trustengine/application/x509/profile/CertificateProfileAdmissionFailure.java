package com.magrathea.trustengine.application.x509.profile;

import java.util.Objects;

public record CertificateProfileAdmissionFailure(
        CertificateProfileAdmissionFailureCode code,
        String fieldName) {

    public CertificateProfileAdmissionFailure {
        Objects.requireNonNull(code, "code must not be null");
        Objects.requireNonNull(fieldName, "fieldName must not be null");
    }
}
