package com.magrathea.trustengine.x509.ca.authority;

import com.magrathea.trustengine.x509.ca.identity.CaId;

import java.time.Instant;

public record CaStatusChanged(
        CaId id,
        CaStatus oldStatus,
        CaStatus newStatus,
        Instant changedAt
) implements CaEvent {

    public CaStatusChanged {
        if (id == null) throw new IllegalArgumentException("id must not be null");
        if (oldStatus == null) throw new IllegalArgumentException("oldStatus must not be null");
        if (changedAt == null) throw new IllegalArgumentException("changedAt must not be null");
        // newStatus may be null — validated in fold
    }
}
