package com.magrathea.trustengine.x509.ca.authority;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;

import java.time.Instant;

public record CreateCaCommand(
        CaId id,
        CaType type,
        CaId parentCaId,
        int pathLength,
        Instant createdAt
) {

    public CreateCaCommand {
        // No validation — all invariants enforced in decide
    }
}
