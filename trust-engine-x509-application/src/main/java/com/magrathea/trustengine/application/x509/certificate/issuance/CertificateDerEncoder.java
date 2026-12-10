package com.magrathea.trustengine.application.x509.certificate.issuance;

/** Assembles a DER certificate from the exact signed TBS bytes and its signature. */
@FunctionalInterface
public interface CertificateDerEncoder {
    byte[] encode(SignedCertificate signedCertificate);
}
