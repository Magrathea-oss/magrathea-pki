package com.magrathea.trustengine.x509.ca.authority;

import com.magrathea.trustengine.x509.ca.identity.CaId;

import java.time.Instant;

public record CaInitialCertificateAttached(
        CaId caId,
        CaKeyGenerationId keyGenerationId,
        Instant attachedAt
) implements CaEvent {

    public CaInitialCertificateAttached {
        if (caId == null) throw new IllegalArgumentException("caId must not be null");
        if (keyGenerationId == null) throw new IllegalArgumentException("keyGenerationId must not be null");
        if (attachedAt == null) throw new IllegalArgumentException("attachedAt must not be null");
    }
}
