package com.magrathea.trustengine.application.x509.certificate.csr;

/** Outbound verification of one complete PKCS#10 document against the admitted proof suite. */
@FunctionalInterface
public interface CsrSignatureValidationPort {
    void verify(byte[] rawBytes, CsrProofProfile.Suite suite);
}
