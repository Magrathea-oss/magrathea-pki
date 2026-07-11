package spec.com.magrathea.trustengine.x509.profile;

import com.magrathea.trustengine.x509.profile.SubjectTemplate;

public class SubjectTemplateSpec extends SubjectTemplateSpecSupport {
    public void it_normalizes_canonically_equivalent_text_to_nfc_without_other_changes() {
        String composed = "CN=Café,O=Example PKI";
        String decomposed = "CN=Cafe\u0301,O=Example PKI";
        String baseline = "CN=${commonName}, O=Example PKI";

        shouldBeARecord();
        beConstructedWith(decomposed);

        value().shouldReturn(composed);
        shouldEqual(new SubjectTemplate(composed), new SubjectTemplate(decomposed));
        shouldEqual(new SubjectTemplate(decomposed).value().codePoints().boxed().toList(),
                composed.codePoints().boxed().toList());
        shouldEqual(new SubjectTemplate(baseline).value(), baseline);
    }
}
