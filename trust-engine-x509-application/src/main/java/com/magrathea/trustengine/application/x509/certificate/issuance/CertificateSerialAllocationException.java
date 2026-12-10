package com.magrathea.trustengine.application.x509.certificate.issuance;

/** Issuance cannot proceed when a fresh serial cannot be reserved durably. */
public final class CertificateSerialAllocationException extends RuntimeException {
    public CertificateSerialAllocationException() {
        this(null);
    }

    public CertificateSerialAllocationException(Throwable cause) {
        super("Certificate serial allocation is unavailable", cause);
    }
}
