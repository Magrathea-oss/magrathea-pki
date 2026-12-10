package com.magrathea.trustengine.x509.certificate.csr;

import java.util.List;

/**
 * A certificate template formed from a CSR and a profile.
 */
public record CertificateTemplate(
        String subject,
        int validityDays,
        List<String> keyUsage,
        List<String> extendedKeyUsage,
        List<String> subjectAlternativeNames,
        String profileId) {

    public CertificateTemplate {
        keyUsage = List.copyOf(keyUsage);
        extendedKeyUsage = List.copyOf(extendedKeyUsage);
        subjectAlternativeNames = List.copyOf(subjectAlternativeNames);
    }
}
