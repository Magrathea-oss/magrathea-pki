package com.magrathea.trustengine.application.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSignatureSuite;
import com.magrathea.trustengine.x509.certificate.issuance.TbsCertificateStruct;

import reactor.core.publisher.Mono;

/**
 * Port for DER-encoding a TBSCertificate structure into DER bytes.
 *
 * <p>The implementation delegates to an infrastructure adapter that uses
 * a proper ASN.1 library (e.g. BouncyCastle X509v3CertificateBuilder) instead
 * of manual DER tag writing.
 *
 * <p>Traceability: ADR 0016 §5 — serialization delegation to infrastructure.
 */
public interface TbsDerEncoderPort {

    /**
     * Encode the given TBSCertificate structure into DER-encoded bytes.
     *
     * @param struct the pure domain TBS certificate structure
     * @param suite the admitted issuer signature suite
     * @return the DER-encoded TBSCertificate bytes
     */
    Mono<byte[]> encodeTbsDer(TbsCertificateStruct struct, IssuerSignatureSuite suite);
}
