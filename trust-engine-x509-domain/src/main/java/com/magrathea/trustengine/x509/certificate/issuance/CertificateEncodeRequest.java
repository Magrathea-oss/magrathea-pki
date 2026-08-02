package com.magrathea.trustengine.x509.certificate.issuance;

/**
 * Pure data carrier for a certificate encoding request.
 * Carries the pre-built TBSCertificate DER bytes and the signature bytes
 * for delegation to a DER certificate encoder/parser adapter.
 *
 * // @TODO: replace with proper FORMAT parser/encoder
 */
public record CertificateEncodeRequest(
        byte[] tbsCertDer,
        byte[] signature) {
}
