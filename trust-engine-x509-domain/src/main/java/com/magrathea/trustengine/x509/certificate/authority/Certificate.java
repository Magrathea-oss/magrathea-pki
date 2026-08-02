package com.magrathea.trustengine.x509.certificate.authority;

import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.ca.authority.CaKeyGenerationId;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

public final class Certificate {

    private final CertificateId certificateId;
    private final CaId caId;
    private final CaKeyGenerationId caKeyGenerationId;
    private final CertificateProfileId profileId;
    private final Instant issuedAt;
    private final Instant timestamp;
    private final CertificateStatus status;
    private final CertificateLifecycleVersion version;

    private Certificate(
            CertificateId certificateId,
            CaId caId,
            CaKeyGenerationId caKeyGenerationId,
            CertificateProfileId profileId,
            Instant issuedAt,
            Instant timestamp,
            CertificateStatus status,
            CertificateLifecycleVersion version) {
        Objects.requireNonNull(certificateId, "certificateId");
        Objects.requireNonNull(caId, "caId");
        Objects.requireNonNull(caKeyGenerationId, "caKeyGenerationId");
        Objects.requireNonNull(profileId, "profileId");
        Objects.requireNonNull(issuedAt, "issuedAt");
        Objects.requireNonNull(timestamp, "timestamp");
        Objects.requireNonNull(status, "status");
        Objects.requireNonNull(version, "version");
        this.certificateId = certificateId;
        this.caId = caId;
        this.caKeyGenerationId = caKeyGenerationId;
        this.profileId = profileId;
        this.issuedAt = issuedAt;
        this.timestamp = timestamp;
        this.status = status;
        this.version = version;
    }

    public CertificateId certificateId() {
        return certificateId;
    }

    public CaId caId() {
        return caId;
    }

    public CaKeyGenerationId caKeyGenerationId() {
        return caKeyGenerationId;
    }

    public CertificateProfileId profileId() {
        return profileId;
    }

    public Instant issuedAt() {
        return issuedAt;
    }

    public Instant timestamp() {
        return timestamp;
    }

    public CertificateStatus status() {
        return status;
    }

    public CertificateLifecycleVersion version() {
        return version;
    }

    public static Certificate fold(Certificate state, CertificateEvent event) {
        Objects.requireNonNull(event, "event must not be null");
        if (state == null && event instanceof CertificateIssued issued) {
            return new Certificate(
                    issued.certificateId(),
                    issued.caId(),
                    issued.caKeyGenerationId(),
                    issued.profileId(),
                    issued.issuedAt(),
                    issued.timestamp(),
                    CertificateStatus.ISSUED,
                    new CertificateLifecycleVersion(1L));
        }
        if (state == null) {
            throw new IllegalArgumentException(
                    "Cannot apply " + event.getClass().getSimpleName() + " to null state");
        }
        if (event instanceof CertificateIssued) {
            throw new IllegalArgumentException(
                    "Cannot apply CertificateIssued to non-null state");
        }
        throw new IllegalArgumentException(
                "Unknown event type: " + event.getClass().getSimpleName());
    }

    public static List<CertificateEvent> decide(IssueCertificateCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        Objects.requireNonNull(command.certificateId(), "certificateId must not be null");
        Objects.requireNonNull(command.caId(), "caId must not be null");
        Objects.requireNonNull(command.caKeyGenerationId(), "caKeyGenerationId must not be null");
        Objects.requireNonNull(command.profileId(), "profileId must not be null");
        Objects.requireNonNull(command.issuedAt(), "issuedAt must not be null");
        CertificateIssued event = new CertificateIssued(
                command.certificateId(),
                command.caId(),
                command.caKeyGenerationId(),
                command.profileId(),
                command.issuedAt(),
                command.issuedAt());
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
        return "Certificate(" + certificateId + ")";
    }
}
