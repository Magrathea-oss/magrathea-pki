package spec.com.magrathea.trustengine.x509.profile;

import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;

import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class CertificateProfileSpec extends CertificateProfileSpecSupport {
    public void it_is_a_valid_by_construction_deterministic_six_field_profile() {
        SubjectTemplate subject = new SubjectTemplate("CN=${commonName},O=Example PKI");
        List<SubjectPublicKeyProfile> publicKeys = List.of(
                SubjectPublicKeyProfile.RSA_3072, SubjectPublicKeyProfile.EC_P256);
        ValidityDays validity = new ValidityDays(397);
        List<KeyUsage> keyUsages = List.of(KeyUsage.keyEncipherment, KeyUsage.digitalSignature);
        List<ExtendedKeyUsage> extendedKeyUsages = List.of(
                ExtendedKeyUsage.serverAuth, ExtendedKeyUsage.clientAuth);
        BasicConstraints constraints = new BasicConstraints(false);

        shouldBeARecord();
        beConstructedWith(subject, publicKeys, validity, keyUsages, extendedKeyUsages, constraints);

        subjectTemplate().shouldReturn(subject);
        publicKeyAlgorithms().shouldReturn(List.of(
                SubjectPublicKeyProfile.EC_P256, SubjectPublicKeyProfile.RSA_3072));
        validityDays().shouldReturn(validity);
        keyUsages().shouldReturn(List.of(KeyUsage.digitalSignature, KeyUsage.keyEncipherment));
        extendedKeyUsages().shouldReturn(List.of(
                ExtendedKeyUsage.clientAuth, ExtendedKeyUsage.serverAuth));
        basicConstraints().shouldReturn(constraints);

        RecordComponent[] components = CertificateProfile.class.getRecordComponents();
        shouldEqual(Arrays.stream(components).map(RecordComponent::getName).toList(), List.of(
                "subjectTemplate", "publicKeyAlgorithms", "validityDays", "keyUsages",
                "extendedKeyUsages", "basicConstraints"));
        shouldEqual(Arrays.stream(components).map(RecordComponent::getType).toList(), List.of(
                SubjectTemplate.class, List.class, ValidityDays.class, List.class, List.class,
                BasicConstraints.class));

        CertificateProfile explicitDefaults = new CertificateProfile(
                subject, publicKeys, validity, keyUsages, List.of(), new BasicConstraints(false));
        shouldEqual(new CertificateProfile(subject, publicKeys, validity, keyUsages), explicitDefaults);
        shouldEqual(new CertificateProfile(subject, publicKeys, validity, keyUsages, List.of()),
                explicitDefaults);

        shouldEqual(rejects(() -> new CertificateProfile(
                null, publicKeys, validity, keyUsages, extendedKeyUsages, constraints)), true);
        shouldEqual(rejects(() -> new CertificateProfile(
                subject, null, validity, keyUsages, extendedKeyUsages, constraints)), true);
        shouldEqual(rejects(() -> new CertificateProfile(
                subject, publicKeys, null, keyUsages, extendedKeyUsages, constraints)), true);
        shouldEqual(rejects(() -> new CertificateProfile(
                subject, publicKeys, validity, null, extendedKeyUsages, constraints)), true);
        shouldEqual(rejects(() -> new CertificateProfile(
                subject, publicKeys, validity, keyUsages, null, constraints)), true);
        shouldEqual(rejects(() -> new CertificateProfile(
                subject, publicKeys, validity, keyUsages, extendedKeyUsages, null)), true);

        shouldEqual(rejects(() -> new CertificateProfile(
                subject, List.of(), validity, keyUsages, extendedKeyUsages, constraints)), true);
        shouldEqual(rejects(() -> new CertificateProfile(
                subject, publicKeys, validity, List.of(), extendedKeyUsages, constraints)), true);
        shouldEqual(rejects(() -> new CertificateProfile(
                subject, Arrays.asList(SubjectPublicKeyProfile.EC_P256, null), validity,
                keyUsages, extendedKeyUsages, constraints)), true);
        shouldEqual(rejects(() -> new CertificateProfile(
                subject, publicKeys, validity, Arrays.asList(KeyUsage.digitalSignature, null),
                extendedKeyUsages, constraints)), true);
        shouldEqual(rejects(() -> new CertificateProfile(
                subject, publicKeys, validity, keyUsages,
                Arrays.asList(ExtendedKeyUsage.serverAuth, null), constraints)), true);

        shouldEqual(rejects(() -> new CertificateProfile(
                subject, List.of(SubjectPublicKeyProfile.EC_P256, SubjectPublicKeyProfile.EC_P256),
                validity, keyUsages, extendedKeyUsages, constraints)), true);
        shouldEqual(rejects(() -> new CertificateProfile(
                subject, publicKeys, validity,
                List.of(KeyUsage.digitalSignature, KeyUsage.digitalSignature),
                extendedKeyUsages, constraints)), true);
        shouldEqual(rejects(() -> new CertificateProfile(
                subject, publicKeys, validity, keyUsages,
                List.of(ExtendedKeyUsage.serverAuth, ExtendedKeyUsage.serverAuth), constraints)), true);

        ArrayList<KeyUsage> mutableInput = new ArrayList<>(keyUsages);
        CertificateProfile immutableProfile = new CertificateProfile(
                subject, publicKeys, validity, mutableInput, extendedKeyUsages, constraints);
        mutableInput.clear();
        shouldEqual(immutableProfile.keyUsages(),
                List.of(KeyUsage.digitalSignature, KeyUsage.keyEncipherment));
        shouldEqual(isImmutable(immutableProfile.publicKeyAlgorithms()), true);
        shouldEqual(isImmutable(immutableProfile.keyUsages()), true);
        shouldEqual(isImmutable(immutableProfile.extendedKeyUsages()), true);
    }

    public void it_serializes_the_six_field_profile_as_exact_jcs_utf8_bytes() {
        CertificateProfile baseline = new CertificateProfile(
                new SubjectTemplate("CN=${commonName},O=Example PKI"),
                List.of(SubjectPublicKeyProfile.RSA_3072, SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(397),
                List.of(KeyUsage.keyEncipherment, KeyUsage.digitalSignature),
                List.of(ExtendedKeyUsage.serverAuth),
                new BasicConstraints(false));
        String expectedBaseline = "{\"basicConstraints\":{\"ca\":false,\"pathLength\":0},"
                + "\"extendedKeyUsages\":[\"serverAuth\"],"
                + "\"keyUsages\":[\"digitalSignature\",\"keyEncipherment\"],"
                + "\"publicKeyAlgorithms\":[\"EC_P256\",\"RSA_3072\"],"
                + "\"subjectTemplate\":\"CN=${commonName},O=Example PKI\","
                + "\"validityDays\":397}";

        shouldEqual(Arrays.equals(baseline.canonicalJson(),
                expectedBaseline.getBytes(StandardCharsets.UTF_8)), true);

        String significantSubject = "CN=\"Café\\Root" + Character.toString(0x2028)
                + ",O=Example PKI";
        CertificateProfile escaped = new CertificateProfile(
                new SubjectTemplate(significantSubject),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(1),
                List.of(KeyUsage.digitalSignature));
        String expectedEscaped = "{\"basicConstraints\":{\"ca\":false,\"pathLength\":0},"
                + "\"extendedKeyUsages\":[],\"keyUsages\":[\"digitalSignature\"],"
                + "\"publicKeyAlgorithms\":[\"EC_P256\"],"
                + "\"subjectTemplate\":\"CN=\\\"Café\\\\Root"
                + Character.toString(0x2028) + ",O=Example PKI\",\"validityDays\":1}";

        shouldEqual(Arrays.equals(escaped.canonicalJson(),
                expectedEscaped.getBytes(StandardCharsets.UTF_8)), true);
    }

    private static boolean rejects(Runnable construction) {
        try {
            construction.run();
            return false;
        } catch (IllegalArgumentException expected) {
            return true;
        }
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    public void it_rejects_duplicate_extended_key_usages() {
        SubjectTemplate subject = new SubjectTemplate("CN=test,O=Test");
        List<SubjectPublicKeyProfile> publicKeys = List.of(SubjectPublicKeyProfile.EC_P256);
        ValidityDays validity = new ValidityDays(365);
        List<KeyUsage> keyUsages = List.of(KeyUsage.digitalSignature);

        // Duplicate extendedKeyUsages should be rejected
        shouldEqual(rejects(() -> new CertificateProfile(
                subject, publicKeys, validity, keyUsages,
                List.of(ExtendedKeyUsage.serverAuth, ExtendedKeyUsage.serverAuth),
                new BasicConstraints(false, 0))), true);
    }

    public void it_rejects_null_extended_key_usages_list() {
        SubjectTemplate subject = new SubjectTemplate("CN=test,O=Test");
        List<SubjectPublicKeyProfile> publicKeys = List.of(SubjectPublicKeyProfile.EC_P256);
        ValidityDays validity = new ValidityDays(365);
        List<KeyUsage> keyUsages = List.of(KeyUsage.digitalSignature);

        // Null extendedKeyUsages should be rejected
        shouldEqual(rejects(() -> new CertificateProfile(
                subject, publicKeys, validity, keyUsages, null,
                new BasicConstraints(false, 0))), true);
    }

    private static boolean isImmutable(List<?> values) {
        try {
            ((List) values).add(values.isEmpty() ? null : values.getFirst());
            return false;
        } catch (UnsupportedOperationException expected) {
            return true;
        }
    }
}
