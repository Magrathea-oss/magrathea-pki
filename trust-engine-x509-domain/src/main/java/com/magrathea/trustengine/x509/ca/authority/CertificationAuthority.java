package com.magrathea.trustengine.x509.ca.authority;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

public final class CertificationAuthority {

    private final CaId id;
    private final CaType type;
    private final CaId parentCaId;
    private final int pathLength;
    private final CaStatus status;
    private final Instant createdAt;

    private CertificationAuthority(
            CaId id,
            CaType type,
            CaId parentCaId,
            int pathLength,
            CaStatus status,
            Instant createdAt) {
        if (id == null) throw new IllegalArgumentException("id must not be null");
        if (type == null) throw new IllegalArgumentException("type must not be null");
        if (status == null) throw new IllegalArgumentException("status must not be null");
        if (createdAt == null) throw new IllegalArgumentException("createdAt must not be null");
        this.id = id;
        this.type = type;
        this.parentCaId = parentCaId;
        this.pathLength = pathLength;
        this.status = status;
        this.createdAt = createdAt;
    }

    public static CertificationAuthority createRoot(
            CaId id,
            int pathLength,
            Instant createdAt) {
        if (id == null) throw new IllegalArgumentException("id must not be null");
        if (createdAt == null) throw new IllegalArgumentException("createdAt must not be null");
        if (pathLength < 0) {
            throw new IllegalArgumentException("pathLength must be >= 0: " + pathLength);
        }
        return new CertificationAuthority(
                id,
                CaType.ROOT,
                null,
                pathLength,
                CaStatus.PROVISIONING,
                createdAt);
    }

    public static CertificationAuthority createIntermediate(
            CaId id,
            CaId parentCaId,
            int pathLength,
            Instant createdAt) {
        if (id == null) throw new IllegalArgumentException("id must not be null");
        if (parentCaId == null) throw new IllegalArgumentException("parentCaId must not be null");
        if (createdAt == null) throw new IllegalArgumentException("createdAt must not be null");
        if (pathLength < 0) {
            throw new IllegalArgumentException("pathLength must be >= 0: " + pathLength);
        }
        return new CertificationAuthority(
                id,
                CaType.INTERMEDIATE,
                parentCaId,
                pathLength,
                CaStatus.PROVISIONING,
                createdAt);
    }

    public CaId id() {
        return id;
    }

    public CaType type() {
        return type;
    }

    public CaId parentCaId() {
        return parentCaId;
    }

    public int pathLength() {
        return pathLength;
    }

    public CaStatus status() {
        return status;
    }

    public Instant createdAt() {
        return createdAt;
    }

    public CertificationAuthority withStatus(CaStatus newStatus) {
        if (newStatus == null) throw new IllegalArgumentException("newStatus must not be null");
        if (this.status == newStatus) {
            return this;
        }
        return new CertificationAuthority(
                this.id,
                this.type,
                this.parentCaId,
                this.pathLength,
                newStatus,
                this.createdAt);
    }

    public static CertificationAuthority fold(CertificationAuthority state, CaEvent event) {
        if (state == null && event instanceof CaCreated created) {
            return new CertificationAuthority(
                    created.id(),
                    created.type(),
                    created.parentCaId(),
                    created.pathLength(),
                    CaStatus.PROVISIONING,
                    created.createdAt());
        }
        if (state != null && event instanceof CaStatusChanged changed) {
            if (changed.newStatus() == null) {
                throw new IllegalArgumentException("newStatus must not be null");
            }
            return state.withStatus(changed.newStatus());
        }
        if (state != null && event instanceof CaKeyGenerationBound) {
            // Key generation bound — no aggregate-level state change
            return state;
        }
        if (state != null && event instanceof CaInitialCertificateAttached) {
            // Initial certificate attached — no aggregate-level state change
            return state;
        }
        if (state != null && event instanceof CaActivated) {
            // CaActivated transitions from PROVISIONING to ACTIVE
            return state.withStatus(CaStatus.ACTIVE);
        }
        if (state == null) {
            throw new IllegalArgumentException("Cannot apply " + event.getClass().getSimpleName() + " to null state");
        }
        if (event instanceof CaCreated) {
            throw new IllegalArgumentException("Cannot apply CaCreated to non-null state");
        }
        throw new IllegalArgumentException("Unknown event type: " + event.getClass().getSimpleName());
    }

    public static List<CaEvent> decide(CreateCaCommand command) {
        if (command.id() == null) throw new IllegalArgumentException("id must not be null");
        if (command.type() == null) throw new IllegalArgumentException("type must not be null");
        if (command.createdAt() == null) throw new IllegalArgumentException("createdAt must not be null");
        if (command.pathLength() < 0) {
            throw new IllegalArgumentException("pathLength must be >= 0: " + command.pathLength());
        }
        if (CaType.ROOT.equals(command.type()) && command.parentCaId() != null) {
            throw new IllegalArgumentException("Root CA must not have a parent CA");
        }
        if (CaType.INTERMEDIATE.equals(command.type()) && command.parentCaId() == null) {
            throw new IllegalArgumentException("Intermediate CA must have a parent CA");
        }
        CaCreated event = new CaCreated(
                command.id(),
                command.type(),
                command.parentCaId(),
                command.pathLength(),
                command.createdAt());
        return List.of(event);
    }

    public static List<CaEvent> decide(BindKeyGenerationCommand command) {
        if (command.caId() == null) throw new IllegalArgumentException("caId must not be null");
        if (command.keyGenerationId() == null) throw new IllegalArgumentException("keyGenerationId must not be null");
        if (command.signingKey() == null) throw new IllegalArgumentException("signingKey must not be null");
        CaKeyGenerationBound event = new CaKeyGenerationBound(
                command.caId(),
                command.keyGenerationId(),
                command.signingKey());
        return List.of(event);
    }

    public static List<CaEvent> decide(AttachInitialCertificateCommand command) {
        if (command.caId() == null) throw new IllegalArgumentException("caId must not be null");
        if (command.keyGenerationId() == null) throw new IllegalArgumentException("keyGenerationId must not be null");
        if (command.attachedAt() == null) throw new IllegalArgumentException("attachedAt must not be null");
        CaInitialCertificateAttached event = new CaInitialCertificateAttached(
                command.caId(),
                command.keyGenerationId(),
                command.attachedAt());
        return List.of(event);
    }

    public static List<CaEvent> decide(ActivateCaCommand command) {
        if (command.caId() == null) throw new IllegalArgumentException("caId must not be null");
        if (command.activatedAt() == null) throw new IllegalArgumentException("activatedAt must not be null");
        CaActivated event = new CaActivated(
                command.caId(),
                command.activatedAt());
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
        return "CertificationAuthority(" + id + ")";
    }
}
