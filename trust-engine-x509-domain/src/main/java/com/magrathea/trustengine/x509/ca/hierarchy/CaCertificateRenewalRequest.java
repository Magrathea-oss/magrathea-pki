package com.magrathea.trustengine.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;

import java.time.Instant;

public record CaCertificateRenewalRequest(
        CaIdentity identity,
        IssuedCertificate currentCertificate,
        Instant newNotBefore,
        Instant newNotAfter) {

    public CaCertificateRenewalRequest {
        if (identity == null) {
            throw new IllegalArgumentException("identity must not be null");
        }
        if (currentCertificate == null) {
            throw new IllegalArgumentException("currentCertificate must not be null");
        }
        if (newNotBefore == null) {
            throw new IllegalArgumentException("newNotBefore must not be null");
        }
        if (newNotAfter == null) {
            throw new IllegalArgumentException("newNotAfter must not be null");
        }
    }
}
