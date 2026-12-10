package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSignatureSuite;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlSigningIssuerPort.Issuer;
import com.magrathea.trustengine.x509.certificate.revocation.Crl;
import reactor.core.publisher.Mono;

/** Outbound DER encoding boundary for unsigned CRL facts and a completed issuer signature. */
public interface CrlDocumentEncoderPort {
    Mono<byte[]> encodeTbs(Crl facts, Issuer issuer, IssuerSignatureSuite suite);

    Mono<byte[]> encodeSigned(byte[] tbsDer, byte[] signature);
}
