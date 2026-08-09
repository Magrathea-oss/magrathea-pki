package spec.com.magrathea.trustengine.x509.certificate.authority;

import com.magrathea.trustengine.x509.certificate.authority.CertificateStatus;

import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;

public class CertificateStatusSpec extends CertificateStatusSpecSupport {

    public void it_defines_the_exact_certificate_status_vocabulary() throws Exception {
        shouldBeAnEnum();

        Set<String> expectedNames = Set.of(
                "ISSUED", "ACTIVE", "SUSPENDED", "HOLD", "REVOKED", "EXPIRED");

        Set<String> actualNames = Arrays.stream(CertificateStatus.values())
                .map(CertificateStatus::name)
                .collect(Collectors.toUnmodifiableSet());
        shouldEqual(actualNames, expectedNames);

        shouldEqual(CertificateStatus.values().length, 6);
    }

    public void it_each_status_has_a_consistent_string_representation() throws Exception {
        shouldEqual(CertificateStatus.ISSUED.name(), "ISSUED");
        shouldEqual(CertificateStatus.ACTIVE.name(), "ACTIVE");
        shouldEqual(CertificateStatus.SUSPENDED.name(), "SUSPENDED");
        shouldEqual(CertificateStatus.HOLD.name(), "HOLD");
        shouldEqual(CertificateStatus.REVOKED.name(), "REVOKED");
        shouldEqual(CertificateStatus.EXPIRED.name(), "EXPIRED");

        shouldEqual(CertificateStatus.valueOf("ISSUED"), CertificateStatus.ISSUED);
        shouldEqual(CertificateStatus.valueOf("REVOKED"), CertificateStatus.REVOKED);
    }

    public void it_rejects_invalid_status_names() throws Exception {
        var invalidNames = new String[]{"issued", "Active", " SUSPENDED", "", null};
        for (String invalid : invalidNames) {
            if (invalid == null) {
                try {
                    CertificateStatus.valueOf(null);
                    shouldThrow(AssertionError.class);
                } catch (NullPointerException e) {
                    // expected
                } catch (IllegalArgumentException e) {
                    // expected
                }
            } else {
                try {
                    CertificateStatus.valueOf(invalid);
                    shouldThrow(AssertionError.class);
                } catch (IllegalArgumentException e) {
                    // expected
                }
            }
        }
    }
}
