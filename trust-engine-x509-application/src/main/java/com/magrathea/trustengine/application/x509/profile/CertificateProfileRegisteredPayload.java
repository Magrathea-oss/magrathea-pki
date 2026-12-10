package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleState;
import java.util.Objects;

/** Structured application payload for a registered certificate-profile lifecycle event. */
public record CertificateProfileRegisteredPayload(
        String profileId,
        String profilePath,
        CertificateProfileLifecycleState lifecycleState,
        String reason) {

    public CertificateProfileRegisteredPayload {
        profileId = requireText(profileId, "profileId");
        profilePath = requireText(profilePath, "profilePath");
        Objects.requireNonNull(lifecycleState, "lifecycleState");
        reason = requireText(reason, "reason");
    }

    private static String requireText(String value, String field) {
        Objects.requireNonNull(value, field);
        if (value.isBlank()) {
            throw new IllegalArgumentException(field + " must not be blank");
        }
        return value;
    }
}
