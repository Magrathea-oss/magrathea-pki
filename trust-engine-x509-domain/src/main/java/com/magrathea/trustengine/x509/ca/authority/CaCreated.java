package com.magrathea.trustengine.x509.ca.authority;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;

import java.time.Instant;

public record CaCreated(
        CaId id,
        SigningKeyReference signingKey,
        CaType type,
        CaId parentCaId,
        int pathLength,
        Instant createdAt
) implements CaEvent {

    public CaCreated {
        if (id == null) throw new IllegalArgumentException("id must not be null");
        if (signingKey == null) throw new IllegalArgumentException("signingKey must not be null");
        if (type == null) throw new IllegalArgumentException("type must not be null");
        if (createdAt == null) throw new IllegalArgumentException("createdAt must not be null");
        if (pathLength < 0) throw new IllegalArgumentException("pathLength must be >= 0: " + pathLength);
    }
}
