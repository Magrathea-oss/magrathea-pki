package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfile;
import java.util.Objects;
import java.util.Optional;

public record CertificateProfileAdmissionResult(
        Optional<CertificateProfile> certificateProfile,
        Optional<String> canonicalJson,
        Optional<String> digest,
        Optional<String> profileId,
        Optional<CertificateProfileAdmissionFailure> failure,
        boolean integrityGatePassed) {

    public CertificateProfileAdmissionResult {
        Objects.requireNonNull(certificateProfile, "certificateProfile must not be null");
        Objects.requireNonNull(canonicalJson, "canonicalJson must not be null");
        Objects.requireNonNull(digest, "digest must not be null");
        Objects.requireNonNull(profileId, "profileId must not be null");
        Objects.requireNonNull(failure, "failure must not be null");
    }

    public static CertificateProfileAdmissionResult rejected(CertificateProfileAdmissionFailure failure) {
        return new CertificateProfileAdmissionResult(
                Optional.empty(),
                Optional.empty(),
                Optional.empty(),
                Optional.empty(),
                Optional.of(failure),
                false);
    }
}
