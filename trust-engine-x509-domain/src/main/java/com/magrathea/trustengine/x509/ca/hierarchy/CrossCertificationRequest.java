package com.magrathea.trustengine.x509.ca.hierarchy;

public record CrossCertificationRequest(
        CaIdentity firstIdentity,
        CaIdentity secondIdentity) {

    public CrossCertificationRequest {
        if (firstIdentity == null) {
            throw new IllegalArgumentException("firstIdentity must not be null");
        }
        if (secondIdentity == null) {
            throw new IllegalArgumentException("secondIdentity must not be null");
        }
    }
}
