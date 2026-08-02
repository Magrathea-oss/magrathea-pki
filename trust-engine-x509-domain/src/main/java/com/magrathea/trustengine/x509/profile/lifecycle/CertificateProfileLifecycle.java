package com.magrathea.trustengine.x509.profile.lifecycle;

import com.magrathea.trustengine.x509.profile.CertificateProfileId;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

public final class CertificateProfileLifecycle {

    private final ProfileLifecycleId id;
    private final CertificateProfileId profileId;
    private final CertificateProfileLifecycleState state;
    private final Instant registeredAt;
    private final String reason;
    private final ProfileLifecycleVersion version;

    private CertificateProfileLifecycle(
            ProfileLifecycleId id,
            CertificateProfileId profileId,
            CertificateProfileLifecycleState state,
            Instant registeredAt,
            String reason,
            ProfileLifecycleVersion version) {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(profileId, "profileId");
        Objects.requireNonNull(state, "state");
        Objects.requireNonNull(registeredAt, "registeredAt");
        Objects.requireNonNull(reason, "reason");
        Objects.requireNonNull(version, "version");
        this.id = id;
        this.profileId = profileId;
        this.state = state;
        this.registeredAt = registeredAt;
        this.reason = reason;
        this.version = version;
    }

    public ProfileLifecycleId id() {
        return id;
    }

    public CertificateProfileId profileId() {
        return profileId;
    }

    public CertificateProfileLifecycleState state() {
        return state;
    }

    public Instant registeredAt() {
        return registeredAt;
    }

    public String reason() {
        return reason;
    }

    public ProfileLifecycleVersion version() {
        return version;
    }

    public static CertificateProfileLifecycle fold(CertificateProfileLifecycle state, CertificateProfileLifecycleEvent event) {
        Objects.requireNonNull(event, "event must not be null");
        if (state == null && event instanceof CertificateProfileRegistered registered) {
            return new CertificateProfileLifecycle(
                    registered.id(),
                    registered.profileId(),
                    CertificateProfileLifecycleState.REGISTERED,
                    registered.registeredAt(),
                    registered.reason(),
                    new ProfileLifecycleVersion(1L));
        }
        if (state == null) {
            throw new IllegalArgumentException(
                    "Cannot apply " + event.getClass().getSimpleName() + " to null state");
        }
        if (event instanceof CertificateProfileRegistered) {
            throw new IllegalArgumentException(
                    "Cannot apply CertificateProfileRegistered to non-null state");
        }
        throw new IllegalArgumentException(
                "Unknown event type: " + event.getClass().getSimpleName());
    }

    public static List<CertificateProfileLifecycleEvent> decide(RegisterCertificateProfile command) {
        Objects.requireNonNull(command, "command must not be null");
        Objects.requireNonNull(command.id(), "id must not be null");
        Objects.requireNonNull(command.profileId(), "profileId must not be null");
        Objects.requireNonNull(command.registeredAt(), "registeredAt must not be null");
        Objects.requireNonNull(command.reason(), "reason must not be null");
        if (command.reason().isBlank()) {
            throw new IllegalArgumentException("reason must not be blank");
        }
        CertificateProfileRegistered event = new CertificateProfileRegistered(
                command.id(),
                command.profileId(),
                command.registeredAt(),
                command.reason());
        return List.of(event);
    }

    @Override
    public boolean equals(Object obj) {
        return this == obj;
    }

    @Override
    public int hashCode() {
        return System.identityHashCode(this);
    }

    @Override
    public String toString() {
        return "CertificateProfileLifecycle(" + id + ")";
    }
}
