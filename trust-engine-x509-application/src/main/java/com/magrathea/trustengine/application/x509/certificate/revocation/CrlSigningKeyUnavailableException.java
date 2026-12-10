package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import java.util.Objects;

/** Typed application boundary failure when no signing key is available for a CRL issuer. */
public final class CrlSigningKeyUnavailableException extends RuntimeException {

    private final CaId issuerCaId;

    public CrlSigningKeyUnavailableException(CaId issuerCaId) {
        super("No CRL signing key is available for issuer " + Objects.requireNonNull(issuerCaId));
        this.issuerCaId = issuerCaId;
    }

    public CaId issuerCaId() {
        return issuerCaId;
    }
}
