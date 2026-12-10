package spec.com.magrathea.trustengine.x509.certificate.csr;

import com.magrathea.trustengine.x509.certificate.csr.CertificateTemplate;
import com.magrathea.trustengine.x509.certificate.csr.CertificateTemplateService;
import com.magrathea.trustengine.x509.certificate.csr.CertificateTemplateError;

import java.util.List;

public class CertificateTemplateServiceSpec extends CertificateTemplateServiceSpecSupport {

    public void it_is_initializable() {
        shouldHaveType(CertificateTemplateService.class);
    }

    public void it_forms_certificate_template_from_semantic_csr_and_profile_values() {
        String subject = "CN=webserver.magrathea-pki.test,O=Magrathea PKI";
        List<String> sanNames = List.of(
                "webserver.magrathea-pki.test", "api.magrathea-pki.test");
        String profileId = "profiles/x509/tls-server-baseline.yaml";

        CertificateTemplate template = CertificateTemplateService.formTemplate(
                subject, profileId, 365, List.of("digitalAuth"), List.of("serverAuth"), sanNames);

        shouldEqual(template.subject(), subject);
        shouldEqual(template.validityDays(), 365);
        shouldEqual(template.keyUsage(), List.of("digitalAuth"));
        shouldEqual(template.extendedKeyUsage(), List.of("serverAuth"));
        shouldEqual(template.subjectAlternativeNames(), sanNames);
        shouldEqual(template.profileId(), profileId);
    }

    public void it_rejects_subject_when_domain_constraint_does_not_match() {
        String subject = "CN=untrusted.example.net,O=External Corp";
        String domainConstraint = "magrathea-pki.test";

        try {
            CertificateTemplateService.formTemplateWithConstraint(
                    subject, "profiles/x509/tls-server-baseline.yaml", 365,
                    List.of("digitalAuth"), List.of("serverAuth"), List.of(), domainConstraint);
            throw new AssertionError("Expected CertificateTemplateError for subject not matching constraints");
        } catch (CertificateTemplateError e) {
            shouldEqual(e instanceof CertificateTemplateError.SubjectDoesNotMatchProfileConstraints, true);
            CertificateTemplateError.SubjectDoesNotMatchProfileConstraints violation =
                    (CertificateTemplateError.SubjectDoesNotMatchProfileConstraints) e;
            shouldEqual(violation.subject(), subject);
            shouldEqual(violation.constraint(), domainConstraint);
        }
    }

    public void it_accepts_subject_when_domain_constraint_matches() {
        String subject = "CN=server.magrathea-pki.test,O=Magrathea PKI";

        CertificateTemplate template = CertificateTemplateService.formTemplateWithConstraint(
                subject, "profiles/x509/tls-server-baseline.yaml", 365,
                List.of("digitalAuth"), List.of("serverAuth"), List.of(), "magrathea-pki.test");

        shouldEqual(template.subject(), subject);
        shouldEqual(template.profileId(), "profiles/x509/tls-server-baseline.yaml");
    }
}
