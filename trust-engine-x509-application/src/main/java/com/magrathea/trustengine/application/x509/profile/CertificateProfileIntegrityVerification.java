package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfileIntegrityOutcome;
import com.magrathea.trustengine.x509.profile.CertificateProfileIntegrityResult;
import java.util.Objects;
import java.util.Optional;

public record CertificateProfileIntegrityVerification(
        ApprovedCertificateProfileManifestEntry manifestEntry,
        CertificateProfileAdmissionResult admissionResult,
        Optional<CertificateProfileIntegrityResult> integrityResult) {

    public CertificateProfileIntegrityVerification {
        Objects.requireNonNull(manifestEntry, "manifestEntry must not be null");
        Objects.requireNonNull(admissionResult, "admissionResult must not be null");
        Objects.requireNonNull(integrityResult, "integrityResult must not be null");

        if (admissionResult.identity().isEmpty()) {
            if (integrityResult.isPresent()) {
                throw new IllegalArgumentException(
                        "Rejected admission must not have an integrity result");
            }
        } else {
            CertificateProfileIntegrityResult result = integrityResult.orElseThrow(() ->
                    new IllegalArgumentException(
                            "Admitted identity must have an integrity result"));
            if (!result.expectedProfileId().equals(manifestEntry.expectedProfileId())) {
                throw new IllegalArgumentException(
                        "Integrity expected profile ID must match the manifest entry");
            }
            if (!result.computedProfileId().equals(
                    admissionResult.identity().orElseThrow().certificateProfileId())) {
                throw new IllegalArgumentException(
                        "Integrity computed profile ID must match the admitted identity");
            }
        }
    }

    public Optional<String> canonicalJson() {
        return admissionResult.canonicalJson();
    }

    public Optional<String> digest() {
        return admissionResult.digest();
    }

    public Optional<String> profileId() {
        return admissionResult.profileId();
    }

    public boolean integrityGatePassed() {
        return integrityResult
                .map(result -> result.outcome() == CertificateProfileIntegrityOutcome.MATCH)
                .orElse(false);
    }
}
