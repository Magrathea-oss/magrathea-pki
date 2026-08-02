package com.magrathea.trustengine.x509.ca.authority;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

public final class CertificationAuthority {

    private final CaId id;
    private final SigningKeyReference signingKey;
    private final CaType type;
    private final CaId parentCaId;
    private final int pathLength;
    private final CaStatus status;
    private final Instant createdAt;

    private CertificationAuthority(
            CaId id,
            SigningKeyReference signingKey,
            CaType type,
            CaId parentCaId,
            int pathLength,
            CaStatus status,
            Instant createdAt) {
        if (id == null) throw new IllegalArgumentException("id must not be null");
        if (signingKey == null) throw new IllegalArgumentException("signingKey must not be null");
        if (type == null) throw new IllegalArgumentException("type must not be null");
        if (status == null) throw new IllegalArgumentException("status must not be null");
        if (createdAt == null) throw new IllegalArgumentException("createdAt must not be null");
        this.id = id;
        this.signingKey = signingKey;
        this.type = type;
        this.parentCaId = parentCaId;
        this.pathLength = pathLength;
        this.status = status;
        this.createdAt = createdAt;
    }

    public static CertificationAuthority createRoot(
            CaId id,
            SigningKeyReference signingKey,
            int pathLength,
            Instant createdAt) {
        if (id == null) throw new IllegalArgumentException("id must not be null");
        if (signingKey == null) throw new IllegalArgumentException("signingKey must not be null");
        if (createdAt == null) throw new IllegalArgumentException("createdAt must not be null");
        if (pathLength < 0) {
            throw new IllegalArgumentException("pathLength must be >= 0: " + pathLength);
        }
        return new CertificationAuthority(
                id,
                signingKey,
                CaType.ROOT,
                null,
                pathLength,
                CaStatus.ACTIVE,
                createdAt);
    }

    public static CertificationAuthority createIntermediate(
            CaId id,
            SigningKeyReference signingKey,
            CaId parentCaId,
            int pathLength,
            Instant createdAt) {
        if (id == null) throw new IllegalArgumentException("id must not be null");
        if (signingKey == null) throw new IllegalArgumentException("signingKey must not be null");
        if (parentCaId == null) throw new IllegalArgumentException("parentCaId must not be null");
        if (createdAt == null) throw new IllegalArgumentException("createdAt must not be null");
        if (pathLength < 0) {
            throw new IllegalArgumentException("pathLength must be >= 0: " + pathLength);
        }
        return new CertificationAuthority(
                id,
                signingKey,
                CaType.INTERMEDIATE,
                parentCaId,
                pathLength,
                CaStatus.ACTIVE,
                createdAt);
    }

    public CaId id() {
        return id;
    }

    public SigningKeyReference signingKey() {
        return signingKey;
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
                this.signingKey,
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
                    created.signingKey(),
                    created.type(),
                    created.parentCaId(),
                    created.pathLength(),
                    CaStatus.ACTIVE,
                    created.createdAt());
        }
        if (state != null && event instanceof CaStatusChanged changed) {
            if (changed.newStatus() == null) {
                throw new IllegalArgumentException("newStatus must not be null");
            }
            return state.withStatus(changed.newStatus());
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
        if (command.signingKey() == null) throw new IllegalArgumentException("signingKey must not be null");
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
                command.signingKey(),
                command.type(),
                command.parentCaId(),
                command.pathLength(),
                command.createdAt());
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
