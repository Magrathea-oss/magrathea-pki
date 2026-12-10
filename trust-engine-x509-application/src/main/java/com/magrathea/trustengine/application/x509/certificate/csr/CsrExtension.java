package com.magrathea.trustengine.application.x509.certificate.csr;

/** An extension in a parsed PKCS#10 protocol document. */
public record CsrExtension(String oid, boolean critical, byte[] value) {

    public CsrExtension {
        value = value == null ? null : value.clone();
    }

    @Override
    public byte[] value() {
        return value == null ? null : value.clone();
    }
}
