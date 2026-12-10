package com.magrathea.trustengine.application.x509.certificate.enrollment;

public final class PrivateCertificateException extends RuntimeException {
    public enum Reason {
        CERTIFICATE_NOT_FOUND, ISSUER_UNAVAILABLE, PROFILE_UNAVAILABLE, CSR_REJECTED,
        CONFLICT, INVALID_REVOCATION_REASON, REVOCATION_CAPACITY_EXCEEDED, STATE_UNAVAILABLE
    }

    private final Reason reason;

    public PrivateCertificateException(Reason reason) {
        this(reason, null);
    }

    public PrivateCertificateException(Reason reason, Throwable cause) {
        super(reason.name(), cause);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
