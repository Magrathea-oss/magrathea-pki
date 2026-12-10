package com.magrathea.trustengine.x509.certificate.revocation;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

/** Semantic CRL facts without protocol encoding or signing material. */
public record Crl(CaId issuerCaId, Instant thisUpdate, Instant nextUpdate, List<CrlEntry> entries) {

    public Crl {
        Objects.requireNonNull(issuerCaId, "issuerCaId must not be null");
        Objects.requireNonNull(thisUpdate, "thisUpdate must not be null");
        Objects.requireNonNull(nextUpdate, "nextUpdate must not be null");
        if (!nextUpdate.isAfter(thisUpdate)) {
            throw new IllegalArgumentException("nextUpdate must be after thisUpdate");
        }
        entries = List.copyOf(Objects.requireNonNull(entries, "entries must not be null"));
    }
}
