package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileIdentity;
import java.util.Objects;
import java.util.Optional;

public record CertificateProfileAdmissionResult(
        Optional<CertificateProfile> certificateProfile,
        Optional<CertificateProfileIdentity> identity,
        Optional<CertificateProfileAdmissionFailure> failure) {

    public CertificateProfileAdmissionResult {
        Objects.requireNonNull(certificateProfile, "certificateProfile must not be null");
        Objects.requireNonNull(identity, "identity must not be null");
        Objects.requireNonNull(failure, "failure must not be null");
        boolean admitted = certificateProfile.isPresent() && identity.isPresent() && failure.isEmpty();
        boolean rejected = certificateProfile.isEmpty() && identity.isEmpty() && failure.isPresent();
        if (!admitted && !rejected) {
            throw new IllegalArgumentException("Admission must be exactly one admitted or rejected state");
        }
        if (admitted && !certificateProfile.orElseThrow().identity().equals(identity.orElseThrow())) {
            throw new IllegalArgumentException("identity must be derived from certificateProfile");
        }
    }

    public static CertificateProfileAdmissionResult admitted(
            CertificateProfile certificateProfile,
            CertificateProfileIdentity identity) {
        return new CertificateProfileAdmissionResult(
                Optional.of(Objects.requireNonNull(certificateProfile, "certificateProfile must not be null")),
                Optional.of(Objects.requireNonNull(identity, "identity must not be null")),
                Optional.empty());
    }

    public static CertificateProfileAdmissionResult rejected(CertificateProfileAdmissionFailure failure) {
        return new CertificateProfileAdmissionResult(
                Optional.empty(),
                Optional.empty(),
                Optional.of(Objects.requireNonNull(failure, "failure must not be null")));
    }

    public Optional<String> canonicalJson() {
        return identity.map(CertificateProfileIdentity::canonicalJson);
    }

    public Optional<String> digest() {
        return identity.map(CertificateProfileIdentity::sha256DigestHex);
    }

    public Optional<String> profileId() {
        return identity.map(value -> value.certificateProfileId().value());
    }

    public boolean integrityGatePassed() {
        return false;
    }
}
