package com.magrathea.trustengine.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.profile.BasicConstraints;
import java.time.Instant;

/** Semantic certificate facts needed to admit an intermediate CA; excludes signed-document data. */
public record CaIssuerCertificateFacts(BasicConstraints basicConstraints, Instant notBefore, Instant notAfter) {

    public CaIssuerCertificateFacts {
        if (basicConstraints == null || notBefore == null || notAfter == null) {
            throw new IllegalArgumentException("CA issuer certificate facts must not contain null fields");
        }
    }
}
