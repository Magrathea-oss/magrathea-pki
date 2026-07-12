package com.magrathea.trustengine.application.x509.profile;

import java.util.Objects;
import java.util.Optional;

public record ApprovedCertificateProfileManifestEntryValidationResult(
        Status status,
        Optional<CertificateProfileIntegrityVerification> verification) {

    public enum Status {
        MALFORMED_EXPECTED_PROFILE_ID,
        VERIFIED
    }

    public ApprovedCertificateProfileManifestEntryValidationResult {
        Objects.requireNonNull(status, "status must not be null");
        Objects.requireNonNull(verification, "verification must not be null");
        if ((status == Status.VERIFIED) != verification.isPresent()) {
            throw new IllegalArgumentException("verification must be present only for VERIFIED status");
        }
    }

    public static ApprovedCertificateProfileManifestEntryValidationResult malformedExpectedProfileId() {
        return new ApprovedCertificateProfileManifestEntryValidationResult(
                Status.MALFORMED_EXPECTED_PROFILE_ID, Optional.empty());
    }

    public static ApprovedCertificateProfileManifestEntryValidationResult verified(
            CertificateProfileIntegrityVerification verification) {
        return new ApprovedCertificateProfileManifestEntryValidationResult(
                Status.VERIFIED, Optional.of(Objects.requireNonNull(verification)));
    }
}
