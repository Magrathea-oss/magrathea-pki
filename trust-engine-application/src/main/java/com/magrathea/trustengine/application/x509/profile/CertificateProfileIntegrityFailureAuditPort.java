package com.magrathea.trustengine.application.x509.profile;

/** Outbound port for recording a certificate-profile integrity failure. */
@FunctionalInterface
public interface CertificateProfileIntegrityFailureAuditPort {
    void record(CertificateProfileIntegrityFailureAuditEvent event);
}
