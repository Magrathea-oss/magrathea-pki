package com.magrathea.trustengine.x509.profile.lifecycle;

import com.magrathea.trustengine.x509.profile.CertificateProfileId;

import java.time.Instant;
import java.util.Objects;

public record RegisterCertificateProfile(
        ProfileLifecycleId id,
        CertificateProfileId profileId,
        Instant registeredAt,
        String reason) {

    public RegisterCertificateProfile {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(profileId, "profileId");
        Objects.requireNonNull(registeredAt, "registeredAt");
        Objects.requireNonNull(reason, "reason");
        if (reason.isBlank()) {
            throw new IllegalArgumentException("reason must not be blank");
        }
    }
}
