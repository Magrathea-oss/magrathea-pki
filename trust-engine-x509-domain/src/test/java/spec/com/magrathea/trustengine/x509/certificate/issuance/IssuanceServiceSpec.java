package spec.com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.x509.certificate.issuance.IssuanceError;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceService;
import com.magrathea.trustengine.x509.certificate.issuance.KeyUsageIntersector;
import com.magrathea.trustengine.x509.certificate.issuance.SubjectExpander;
import com.magrathea.trustengine.x509.certificate.issuance.ValidityComputer;
import com.magrathea.trustengine.x509.certificate.issuance.ExtensionValue.BasicConstraintsValue;
import com.magrathea.trustengine.x509.certificate.issuance.ExtensionValue.ExtendedKeyUsageValue;
import com.magrathea.trustengine.x509.certificate.issuance.ExtensionValue.KeyUsageValue;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

public class IssuanceServiceSpec extends IssuanceServiceSpecSupport {
    public void it_derives_semantic_extension_values_from_a_ca_profile() {
        var extensions = IssuanceService.extensionValuesFromProfile(profile(true, 2));

        shouldEqual(extensions, List.of(
                new BasicConstraintsValue(true, 2),
                new KeyUsageValue(List.of(KeyUsage.cRLSign, KeyUsage.keyCertSign)),
                new ExtendedKeyUsageValue(List.of(ExtendedKeyUsage.serverAuth))));
    }

    public void it_derives_semantic_extension_values_for_an_end_entity_profile() {
        var extensions = IssuanceService.extensionValuesFromProfile(profile(false, 0));

        shouldEqual(extensions, List.of(
                new BasicConstraintsValue(false, 0),
                new KeyUsageValue(List.of(KeyUsage.digitalSignature)),
                new ExtendedKeyUsageValue(List.of(ExtendedKeyUsage.serverAuth))));
    }

    public void it_snapshots_key_usage_extension_values() {
        List<KeyUsage> usages = new ArrayList<>(List.of(KeyUsage.keyCertSign));
        KeyUsageValue value = new KeyUsageValue(usages);

        usages.add(KeyUsage.digitalSignature);

        shouldEqual(value.keyUsages().size(), 1);
        shouldThrow(UnsupportedOperationException.class)
                .during(() -> value.keyUsages().add(KeyUsage.digitalSignature));
    }

    public void it_snapshots_extended_key_usage_extension_values() {
        List<ExtendedKeyUsage> usages = new ArrayList<>(List.of(ExtendedKeyUsage.serverAuth));
        ExtendedKeyUsageValue value = new ExtendedKeyUsageValue(usages);

        usages.add(ExtendedKeyUsage.clientAuth);

        shouldEqual(value.extendedKeyUsages().size(), 1);
        shouldThrow(UnsupportedOperationException.class)
                .during(() -> value.extendedKeyUsages().add(ExtendedKeyUsage.clientAuth));
    }

    public void it_accepts_a_self_issued_root_request() {
        IssuanceService.requireSelfIssuedRoot(true);
    }

    public void it_rejects_a_root_request_that_is_not_self_issued() {
        try {
            IssuanceService.requireSelfIssuedRoot(false);
            throw new AssertionError("Expected IllegalArgumentException for non-self-issued request");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "selfIssueRoot requires a self-issued request");
        }
    }

    public void it_accepts_an_issuer_with_ca_constraints() {
        IssuanceService.requireCaIssuer(new BasicConstraints(true, 1));
    }

    public void it_rejects_an_issuer_without_ca_constraints() {
        try {
            IssuanceService.requireCaIssuer(new BasicConstraints(false, 0));
            throw new AssertionError("Expected IllegalArgumentException for a non-CA issuer");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "Issuing CA must have CA:TRUE basic constraint");
        }
    }

    public void it_returns_a_typed_path_length_violation_when_the_child_exceeds_the_parent() {
        var violation = IssuanceService.pathLengthViolation(1, new BasicConstraints(true, 0));

        shouldEqual(violation.isPresent(), true);
        shouldEqual(violation.orElseThrow(), new IssuanceError.PathLengthViolation(1, 0));
    }

    public void it_allows_a_child_path_length_within_the_parent_constraint() {
        shouldEqual(IssuanceService.pathLengthViolation(1, new BasicConstraints(true, 2)).isEmpty(), true);
    }

    public void it_intersects_profile_key_usages_with_ca_constraints() {
        List<KeyUsage> effective = KeyUsageIntersector.intersectKeyUsages(
                List.of(KeyUsage.digitalSignature, KeyUsage.keyEncipherment, KeyUsage.dataEncipherment),
                List.of(KeyUsage.digitalSignature, KeyUsage.keyEncipherment));

        shouldEqual(effective, List.of(KeyUsage.digitalSignature, KeyUsage.keyEncipherment));
    }

    public void it_rejects_an_empty_key_usage_intersection() {
        try {
            KeyUsageIntersector.intersectKeyUsages(
                    List.of(KeyUsage.dataEncipherment), List.of(KeyUsage.digitalSignature));
            throw new AssertionError("Expected IllegalArgumentException for an empty intersection");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "Key usage intersection is empty");
        }
    }

    public void it_expands_subject_template_variables() {
        shouldEqual(SubjectExpander.expandSubject(
                new SubjectTemplate("CN=${commonName},O=Example PKI"), "commonName", "www.example.test"),
                "CN=www.example.test,O=Example PKI");
    }

    public void it_computes_not_after_from_not_before_and_validity_days() {
        Instant notBefore = Instant.parse("2026-01-01T00:00:00Z");
        shouldEqual(ValidityComputer.computeNotAfter(notBefore, 397),
                Instant.parse("2027-02-02T00:00:00Z"));
    }

    private static CertificateProfile profile(boolean ca, int pathLength) {
        List<KeyUsage> usages = ca
                ? List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign)
                : List.of(KeyUsage.digitalSignature);
        return new CertificateProfile(
                new SubjectTemplate("CN=Magrathea Root CA 2026,O=Magrathea PKI"),
                List.of(SubjectPublicKeyProfile.EC_P256), new ValidityDays(397),
                usages, List.of(ExtendedKeyUsage.serverAuth), new BasicConstraints(ca, pathLength));
    }
}
