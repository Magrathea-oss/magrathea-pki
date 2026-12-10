package com.magrathea.trustengine.application.x509.certificate.csr;

import com.magrathea.trustengine.x509.certificate.csr.CertificateTemplate;
import com.magrathea.trustengine.x509.certificate.csr.CertificateTemplateError;
import com.magrathea.trustengine.x509.certificate.csr.CertificateTemplateService;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import java.util.List;
import java.util.Objects;

/**
 * Forms a certificate template from a parsed CSR and resolved profile.
 *
 * <p>Traceability: UC-X509-CSR-TEMPLATE; feature
 * {@code features/x509/csr-handling.feature}; ARC42 requirements appendix,
 * REQ-X509-CSR-TEMPLATE-001.
 */
public final class FormTemplateUseCase implements CertificateTemplateFormationPort {

    @Override
    public TemplateFormationResult formTemplate(FormTemplateCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        List<String> keyUsage = command.profile().keyUsages().stream()
                .map(KeyUsage::wireToken)
                .toList();
        List<String> extendedKeyUsage = command.profile().extendedKeyUsages().stream()
                .map(ExtendedKeyUsage::wireToken)
                .toList();
        try {
            CertificateTemplate template = CertificateTemplateService.formTemplateWithConstraint(
                    command.csr().subject(), command.profileId().value(),
                    command.profile().validityDays().value(), keyUsage, extendedKeyUsage,
                    command.csr().subjectAlternativeNames(), command.domainConstraint());
            return new TemplateFormationResult.Success(template);
        } catch (CertificateTemplateError.SubjectDoesNotMatchProfileConstraints error) {
            return new TemplateFormationResult.Failure(
                    new CsrError.SubjectDoesNotMatchProfileConstraints(
                            error.subject(), error.constraint()));
        }
    }
}
