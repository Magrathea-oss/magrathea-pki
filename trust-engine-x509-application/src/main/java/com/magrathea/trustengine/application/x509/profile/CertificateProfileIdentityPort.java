package com.magrathea.trustengine.application.x509.profile;

/**
 * Derives the approved content-addressed identity for canonical profile JSON.
 *
 * <p>Traceability: `features/x509/certificate-profile-integrity.feature`,
 * REQ-X509-PROFILE-INTEGRITY-001 and -015; ADR 0014.</p>
 */
public interface CertificateProfileIdentityPort {
    CertificateProfileIdentity derive(String canonicalJson);
}
