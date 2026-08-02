package com.magrathea.trustengine.x509.profile.lifecycle;

import com.magrathea.trustengine.x509.profile.CertificateProfileId;

import java.time.Instant;
import java.util.Objects;

record ProfileRevisionState(
        ProfileLifecycleId id,
        CertificateProfileId profileId,
        CertificateProfileLifecycleState state,
        Instant registeredAt,
        String reason,
        ProfileLifecycleVersion version) {

    ProfileRevisionState {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(profileId, "profileId");
        Objects.requireNonNull(state, "state");
        Objects.requireNonNull(registeredAt, "registeredAt");
        Objects.requireNonNull(reason, "reason");
        Objects.requireNonNull(version, "version");
    }
}
