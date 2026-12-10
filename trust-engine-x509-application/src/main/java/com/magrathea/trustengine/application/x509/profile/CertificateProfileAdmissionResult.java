package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfile;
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
    }

    public static CertificateProfileAdmissionResult admitted(
            CertificateProfile certificateProfile,
            CertificateProfileEncoderPort encoderPort,
            CertificateProfileIdentityPort identityPort,
            String canonicalJson,
            CertificateProfileIdentity identity) {
        Objects.requireNonNull(certificateProfile, "certificateProfile must not be null");
        Objects.requireNonNull(encoderPort, "encoderPort must not be null");
        Objects.requireNonNull(identityPort, "identityPort must not be null");
        Objects.requireNonNull(canonicalJson, "canonicalJson must not be null");
        Objects.requireNonNull(identity, "identity must not be null");
        if (!encoderPort.encodeCanonicalJson(certificateProfile).equals(canonicalJson)) {
            throw new IllegalArgumentException(
                    "canonicalJson must be the profile's canonical JSON");
        }
        if (!identityPort.derive(canonicalJson).equals(identity)
                || !identity.canonicalJson().equals(canonicalJson)) {
            throw new IllegalArgumentException(
                    "Certificate profile identity must be derived from its canonical JSON");
        }
        return new CertificateProfileAdmissionResult(
                Optional.of(certificateProfile),
                Optional.of(identity),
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
