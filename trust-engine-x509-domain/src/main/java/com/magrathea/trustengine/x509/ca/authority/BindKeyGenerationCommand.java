package com.magrathea.trustengine.x509.ca.authority;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;

public record BindKeyGenerationCommand(
        CaId caId,
        CaKeyGenerationId keyGenerationId,
        SigningKeyReference signingKey
) {

    public BindKeyGenerationCommand {
        if (caId == null) throw new IllegalArgumentException("caId must not be null");
        if (keyGenerationId == null) throw new IllegalArgumentException("keyGenerationId must not be null");
        if (signingKey == null) throw new IllegalArgumentException("signingKey must not be null");
    }
}
