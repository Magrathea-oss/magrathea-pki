package com.magrathea.trustengine.x509.certificate.csr;

import java.util.List;

/** Forms a certificate template from semantic CSR values and a profile. */
public class CertificateTemplateService {

    public static CertificateTemplate formTemplate(
            String subject,
            String profileId,
            int validityDays,
            List<String> keyUsage,
            List<String> extendedKeyUsage,
            List<String> subjectAlternativeNames) {
        return formTemplateWithConstraint(
                subject, profileId, validityDays, keyUsage, extendedKeyUsage,
                subjectAlternativeNames, null);
    }

    public static CertificateTemplate formTemplateWithConstraint(
            String subject,
            String profileId,
            int validityDays,
            List<String> keyUsage,
            List<String> extendedKeyUsage,
            List<String> subjectAlternativeNames,
            String domainConstraint) {
        if (domainConstraint != null && !domainConstraint.isEmpty()
                && (subject == null || !subject.contains(domainConstraint))) {
            throw new CertificateTemplateError.SubjectDoesNotMatchProfileConstraints(subject, domainConstraint);
        }
        return new CertificateTemplate(
                subject, validityDays, List.copyOf(keyUsage), List.copyOf(extendedKeyUsage),
                List.copyOf(subjectAlternativeNames), profileId);
    }
}
