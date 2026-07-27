package com.magrathea.trustengine.x509.certificate.csr;

import java.util.List;

/**
 * Pure domain service for forming certificate templates from CSRs and profiles.
 * <p>
 * Combines subject from the CSR with fields from the selected profile.
 * Validates subject against profile constraints (e.g., allowed domain names).
 * </p>
 */
public class CertificateTemplateService {

    /**
     * Form a certificate template from a CSR and profile fields.
     *
     * @param csr             the parsed certificate signing request
     * @param profileId       the certificate profile identifier
     * @param validityDays    validity period from the profile
     * @param keyUsage        key usage values from the profile
     * @param extendedKeyUsage extended key usage values from the profile
     * @return the formed certificate template
     */
    public static CertificateTemplate formTemplate(
            CertificateSigningRequest csr,
            String profileId,
            int validityDays,
            List<String> keyUsage,
            List<String> extendedKeyUsage) {
        return formTemplateWithConstraint(
                csr, profileId, validityDays, keyUsage, extendedKeyUsage, null);
    }

    /**
     * Form a certificate template with subject constraint validation.
     * <p>
     * Validates that the CSR subject matches the profile domain constraint.
     * A constraint of null or empty skips validation.
     *
     * @param csr             the parsed certificate signing request
     * @param profileId       the certificate profile identifier
     * @param validityDays    validity period from the profile
     * @param keyUsage        key usage values from the profile
     * @param extendedKeyUsage extended key usage values from the profile
     * @param domainConstraint the required domain in the subject (e.g., "magrathea-pki.test"),
     *                         or null to skip constraint validation
     * @return the formed certificate template
     * @throws CsrError.SubjectDoesNotMatchProfileConstraints if the subject does not match
     */
    public static CertificateTemplate formTemplateWithConstraint(
            CertificateSigningRequest csr,
            String profileId,
            int validityDays,
            List<String> keyUsage,
            List<String> extendedKeyUsage,
            String domainConstraint) {
        String subject = csr.subject();

        // Validate subject against domain constraint if present
        if (domainConstraint != null && !domainConstraint.isEmpty()) {
            if (!subjectContainsDomain(subject, domainConstraint)) {
                throw new CsrError.SubjectDoesNotMatchProfileConstraints(subject, domainConstraint);
            }
        }

        // Extract SAN from CSR extensions
        List<String> sanValues = extractSanFromExtensions(csr.extensions());

        return new CertificateTemplate(
                subject,
                validityDays,
                List.copyOf(keyUsage),
                List.copyOf(extendedKeyUsage),
                List.copyOf(sanValues),
                profileId);
    }

    /**
     * Check if the subject contains the required domain.
     * <p>
     * Performs a simple containment check on the subject DN string.
     * The domain constraint must appear within the subject value
     * (e.g., "CN=server.magrathea-pki.test,O=Magrathea PKI" contains "magrathea-pki.test").
     * </p>
     */
    private static boolean subjectContainsDomain(String subject, String domain) {
        return subject != null && subject.contains(domain);
    }

    /**
     * Extract SubjectAlternativeName values from CSR extensions.
     */
    private static List<String> extractSanFromExtensions(List<CsrExtension> extensions) {
        if (extensions == null) {
            return List.of();
        }
        return extensions.stream()
                .filter(ext -> ext.oid().equals("2.5.29.17")) // SubjectAlternativeName OID
                .map(ext -> extractDnsNames(ext.value()))
                .flatMap(List::stream)
                .toList();
    }

    /**
     * Extract DNS names from SAN extension value bytes.
     * <p>
     * SAN is a SEQUENCE of GeneralName. DNS name type is 2 (context tag 0x82).
     * For domain purity, we perform a simple extraction.
     * Full parsing is delegated to an adapter.
     * </p>
     */
    private static List<String> extractDnsNames(byte[] sanValue) {
        if (sanValue == null || sanValue.length == 0) {
            return List.of();
        }
        // For domain purity, return the raw bytes as a placeholder.
        // Adapter performs full GeneralName parsing.
        return List.of("dns:" + new String(sanValue, java.nio.charset.StandardCharsets.UTF_8));
    }
}
