package com.magrathea.trustengine.x509.ca.authority;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;

import java.time.Instant;

public record CreateCaCommand(
        CaId id,
        SigningKeyReference signingKey,
        CaType type,
        CaId parentCaId,
        int pathLength,
        Instant createdAt
) {

    public CreateCaCommand {
        // No validation — all invariants enforced in decide
    }
}
