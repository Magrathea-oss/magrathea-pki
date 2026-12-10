package spec.com.magrathea.trustengine.x509.profile;

import com.magrathea.trustengine.x509.profile.SubjectTemplate;

public class SubjectTemplateSpec extends SubjectTemplateSpecSupport {
    public void it_admits_safe_unicode_and_rejects_malformed_or_control_text() {
        String[][] acceptedValues = {
                {"A", "A"},
                {"e\u0301".repeat(512), "é".repeat(512)},
                {"\uD83D\uDE00", "\uD83D\uDE00"}
        };
        for (String[] acceptedValue : acceptedValues) {
            SubjectTemplateSpec row = new SubjectTemplateSpec();
            row.beConstructedWith(acceptedValue[0]);
            row.value().shouldReturn(acceptedValue[1]);
        }

        java.util.List<String> rejectedValues = new java.util.ArrayList<>();
        rejectedValues.add(null);
        rejectedValues.add("");
        rejectedValues.add("\uD800A");
        rejectedValues.add("A\uDC00");
        java.util.stream.IntStream.rangeClosed(0x0000, 0x001F)
                .mapToObj(Character::toString)
                .forEach(rejectedValues::add);
        java.util.stream.IntStream.rangeClosed(0x007F, 0x009F)
                .mapToObj(Character::toString)
                .forEach(rejectedValues::add);
        java.util.stream.IntStream.rangeClosed(0xD800, 0xDFFF)
                .mapToObj(codeUnit -> String.valueOf((char) codeUnit))
                .forEach(rejectedValues::add);

        for (String rejectedValue : rejectedValues) {
            SubjectTemplateSpec row = new SubjectTemplateSpec();
            row.beConstructedWith(rejectedValue);
            row.shouldThrow(IllegalArgumentException.class).duringInstantiation();
        }
    }

    /** ADR 0014 and D-M2-01; the YAML infrastructure adapter owns byte-length admission. */
    public void it_does_not_enforce_the_yaml_utf8_byte_limit_in_the_domain_value() {
        String overLimit = "é".repeat(513);
        boolean accepted;
        try {
            accepted = new SubjectTemplate(overLimit).value().equals(overLimit);
        } catch (IllegalArgumentException rejected) {
            accepted = false;
        }

        shouldEqual(accepted, true);
    }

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
