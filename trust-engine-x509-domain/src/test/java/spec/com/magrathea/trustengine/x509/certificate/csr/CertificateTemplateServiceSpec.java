package spec.com.magrathea.trustengine.x509.certificate.csr;

import com.magrathea.trustengine.x509.certificate.csr.CertificateSigningRequest;
import com.magrathea.trustengine.x509.certificate.csr.CertificateTemplate;
import com.magrathea.trustengine.x509.certificate.csr.CertificateTemplateService;
import com.magrathea.trustengine.x509.certificate.csr.CsrAttribute;
import com.magrathea.trustengine.x509.certificate.csr.CsrError;
import com.magrathea.trustengine.x509.certificate.csr.CsrExtension;
import com.magrathea.trustengine.x509.certificate.csr.SubjectPublicKeyInfo;

import java.util.List;

public class CertificateTemplateServiceSpec extends CertificateTemplateServiceSpecSupport {

    public void it_is_initializable() {
        shouldHaveType(CertificateTemplateService.class);
    }

    public void it_forms_certificate_template_from_csr_and_profile() {
        // Given a valid CSR with SAN extension
        List<CsrExtension> extensions = List.of(
                new CsrExtension("2.5.29.17", false, new byte[]{0x00})); // SAN
        CertificateSigningRequest csr = new CertificateSigningRequest(
                "CN=webserver.magrathea-pki.test,O=Magrathea PKI",
                new SubjectPublicKeyInfo("EC_P256", new byte[]{0x04, 0x00}),
                List.of(),
                extensions);

        // Given a profile with validityDays 365, keyUsage, extendedKeyUsage
        String profileId = "profiles/x509/tls-server-baseline.yaml";
        int validityDays = 365;
        List<String> keyUsage = List.of("digitalAuth");
        List<String> extendedKeyUsage = List.of("serverAuth");

        // When the CA operator requests formation of a certificate template
        CertificateTemplate template = CertificateTemplateService.formTemplate(
                csr, profileId, validityDays, keyUsage, extendedKeyUsage);

        // Then the certificate template has subject from the CSR
        shouldEqual(template.subject(), "CN=webserver.magrathea-pki.test,O=Magrathea PKI");
        // And validityDays is from the profile
        shouldEqual(template.validityDays(), 365);
        // And keyUsage includes "digitalAuth" from the profile
        shouldEqual(template.keyUsage(), List.of("digitalAuth"));
        // And extendedKeyUsage includes "serverAuth" from the profile
        shouldEqual(template.extendedKeyUsage(), List.of("serverAuth"));
        // And profileId matches
        shouldEqual(template.profileId(), "profiles/x509/tls-server-baseline.yaml");
    }

    public void it_rejects_csr_when_subject_does_not_match_profile_constraints() {
        // Given a CSR with subject outside the allowed domain
        CertificateSigningRequest csr = new CertificateSigningRequest(
                "CN=untrusted.example.net,O=External Corp",
                new SubjectPublicKeyInfo("EC_P256", new byte[]{0x04, 0x00}),
                List.of(),
                List.of());

        String profileId = "profiles/x509/tls-server-baseline.yaml";
        String domainConstraint = "magrathea-pki.test";

        // When the CA operator requests formation with a domain constraint
        try {
            CertificateTemplateService.formTemplateWithConstraint(
                    csr, profileId, 365, List.of("digitalAuth"), List.of("serverAuth"), domainConstraint);
            throw new AssertionError("Expected CsrError for subject not matching profile constraints");
        } catch (CsrError e) {
            shouldEqual(e instanceof CsrError.SubjectDoesNotMatchProfileConstraints, true);
            CsrError.SubjectDoesNotMatchProfileConstraints violation =
                    (CsrError.SubjectDoesNotMatchProfileConstraints) e;
            shouldEqual(violation.subject(), "CN=untrusted.example.net,O=External Corp");
            shouldEqual(violation.constraint(), "magrathea-pki.test");
        }
    }

    public void it_accepts_csr_when_subject_matches_profile_constraints() {
        // Given a CSR with subject inside the allowed domain
        CertificateSigningRequest csr = new CertificateSigningRequest(
                "CN=server.magrathea-pki.test,O=Magrathea PKI",
                new SubjectPublicKeyInfo("EC_P256", new byte[]{0x04, 0x00}),
                List.of(),
                List.of());

        String profileId = "profiles/x509/tls-server-baseline.yaml";
        String domainConstraint = "magrathea-pki.test";

        // When the subject matches the constraint
        CertificateTemplate template = CertificateTemplateService.formTemplateWithConstraint(
                csr, profileId, 365, List.of("digitalAuth"), List.of("serverAuth"), domainConstraint);

        // Then the template is formed successfully
        shouldEqual(template.subject(), "CN=server.magrathea-pki.test,O=Magrathea PKI");
        shouldEqual(template.profileId(), "profiles/x509/tls-server-baseline.yaml");
    }
}
