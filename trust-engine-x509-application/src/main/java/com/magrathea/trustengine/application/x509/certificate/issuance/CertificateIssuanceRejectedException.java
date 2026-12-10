package com.magrathea.trustengine.application.x509.certificate.issuance;

import com.magrathea.trustengine.x509.certificate.issuance.IssuanceError;
import java.util.Objects;

/** Application-level rejection carrying the domain reason for a certificate issuance request. */
public final class CertificateIssuanceRejectedException extends IllegalArgumentException {
    private final IssuanceError error;

    public CertificateIssuanceRejectedException(IssuanceError error) {
        super("Certificate issuance rejected");
        this.error = Objects.requireNonNull(error, "error must not be null");
    }

    public IssuanceError error() {
        return error;
    }
}
