package com.magrathea.trustengine.x509.certificate.issuance;

/**
 * Pure data carrier for an X.509 extension specification.
 * Carries raw extension bytes for delegation to a DER encoder/parser adapter.
 *
 * // @TODO: replace with proper FORMAT parser/encoder
 */
public record ExtensionSpec(
        String oid,
        boolean critical,
        byte[] value) {
}
