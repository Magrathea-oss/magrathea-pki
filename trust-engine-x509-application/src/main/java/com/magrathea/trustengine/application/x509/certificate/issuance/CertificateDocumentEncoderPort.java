package com.magrathea.trustengine.application.x509.certificate.issuance;

import com.magrathea.trustengine.x509.certificate.issuance.CertificateEncodeRequest;

import reactor.core.publisher.Mono;

/**
 * Port for DER-encoding a complete X.509 certificate from its TBS DER bytes
 * and signature.
 *
 * <p>The implementation uses a proper ASN.1 library (e.g. BouncyCastle
 * {@code X509v3CertificateBuilder} or {@code ASN1OutputStream}) to assemble
 * the final certificate DER structure.
 *
 * <p>Traceability: ADR 0016 §5 — serialization delegation to infrastructure.
 */
public interface CertificateDocumentEncoderPort {

    /**
     * Encode the complete X.509 certificate DER from TBS bytes and signature.
     *
     * @param request the encode request containing TBS DER bytes and signature
     * @return the DER-encoded complete X.509 certificate bytes
     */
    Mono<byte[]> encodeCertificate(CertificateEncodeRequest request);
}
