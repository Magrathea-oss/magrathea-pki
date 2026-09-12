package com.magrathea.trustengine.x509.certificate.issuance;

/**
 * Pure data carrier for an X.509 extension specification.
 * Carries a semantic extension value; DER encoding is delegated to a
 * DER encoder/parser adapter (ADR 0020).
 */
public record ExtensionSpec(
        String oid,
        boolean critical,
        ExtensionValue value) {
}
