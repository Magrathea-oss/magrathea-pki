package com.magrathea.trustengine.application.x509.profile;

public enum CertificateProfileAdmissionFailureCode {
    EXPLICIT_NULL,
    UNKNOWN_FIELD,
    INVALID_YAML,
    DUPLICATE_MAPPING_KEY,
    RESOURCE_LIMIT_EXCEEDED,
    PROFILE_MAPPING_NOT_AVAILABLE
}
