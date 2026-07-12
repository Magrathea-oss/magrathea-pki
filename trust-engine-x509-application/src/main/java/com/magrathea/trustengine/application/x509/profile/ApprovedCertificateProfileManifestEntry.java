package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleState;
import java.util.Objects;

public record ApprovedCertificateProfileManifestEntry(
        String profilePath,
        CertificateProfileId expectedProfileId,
        CertificateProfileLifecycleState lifecycleState) {

    public ApprovedCertificateProfileManifestEntry {
        Objects.requireNonNull(profilePath, "profilePath must not be null");
        Objects.requireNonNull(expectedProfileId, "expectedProfileId must not be null");
        Objects.requireNonNull(lifecycleState, "lifecycleState must not be null");
        if (profilePath.isBlank()) {
            throw new IllegalArgumentException("profilePath must not be blank");
        }
    }
}
