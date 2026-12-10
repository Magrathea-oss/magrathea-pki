package spec.com.magrathea.trustengine.x509.certificate.csr;

import com.magrathea.trustengine.x509.certificate.csr.CertificateTemplate;
import java.util.ArrayList;
import java.util.List;

public class CertificateTemplateSpec extends CertificateTemplateSpecSupport {

    public void it_snapshots_all_collection_components_at_construction() {
        List<String> keyUsage = new ArrayList<>(List.of("digitalAuth"));
        List<String> extendedKeyUsage = new ArrayList<>(List.of("serverAuth"));
        List<String> subjectAlternativeNames = new ArrayList<>(List.of("api.example.test"));
        CertificateTemplate template = new CertificateTemplate(
                "CN=api.example.test,O=Example PKI", 365,
                keyUsage, extendedKeyUsage, subjectAlternativeNames, "profile-1");

        keyUsage.add("keyEncipherment");
        extendedKeyUsage.add("clientAuth");
        subjectAlternativeNames.add("www.example.test");

        shouldEqual(template.keyUsage().size(), 1);
        shouldEqual(template.extendedKeyUsage().size(), 1);
        shouldEqual(template.subjectAlternativeNames().size(), 1);
    }

    public void it_exposes_all_collection_components_as_immutable_lists() {
        CertificateTemplate template = new CertificateTemplate(
                "CN=api.example.test,O=Example PKI", 365,
                new ArrayList<>(List.of("digitalAuth")),
                new ArrayList<>(List.of("serverAuth")),
                new ArrayList<>(List.of("api.example.test")), "profile-1");

        shouldThrow(UnsupportedOperationException.class)
                .during(() -> template.keyUsage().add("keyEncipherment"));
        shouldThrow(UnsupportedOperationException.class)
                .during(() -> template.extendedKeyUsage().add("clientAuth"));
        shouldThrow(UnsupportedOperationException.class)
                .during(() -> template.subjectAlternativeNames().add("www.example.test"));
    }
}
