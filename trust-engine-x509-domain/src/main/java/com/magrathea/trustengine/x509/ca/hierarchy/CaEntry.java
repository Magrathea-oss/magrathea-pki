package com.magrathea.trustengine.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;

import java.util.List;

public record CaEntry(
        CaIdentity identity,
        IssuedCertificate certificate,
        List<CaEntry> children) {

    public CaEntry {
        if (identity == null) {
            throw new IllegalArgumentException("identity must not be null");
        }
        if (certificate == null) {
            throw new IllegalArgumentException("certificate must not be null");
        }
        if (children == null) {
            throw new IllegalArgumentException("children must not be null");
        }
        children = List.copyOf(children);
    }
}
