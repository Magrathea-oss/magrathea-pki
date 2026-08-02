package com.magrathea.trustengine.x509.ca.authority;

import com.magrathea.trustengine.x509.ca.identity.CaId;

import java.time.Instant;

public record ActivateCaCommand(
        CaId caId,
        Instant activatedAt
) {

    public ActivateCaCommand {
        if (caId == null) throw new IllegalArgumentException("caId must not be null");
        if (activatedAt == null) throw new IllegalArgumentException("activatedAt must not be null");
    }
}
