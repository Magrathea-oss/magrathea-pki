package com.magrathea.trustengine.x509.ca.authority;

import com.magrathea.trustengine.x509.ca.identity.CaId;

import java.time.Instant;

public record AttachInitialCertificateCommand(
        CaId caId,
        CaKeyGenerationId keyGenerationId,
        Instant attachedAt
) {

    public AttachInitialCertificateCommand {
        if (caId == null) throw new IllegalArgumentException("caId must not be null");
        if (keyGenerationId == null) throw new IllegalArgumentException("keyGenerationId must not be null");
        if (attachedAt == null) throw new IllegalArgumentException("attachedAt must not be null");
    }
}
