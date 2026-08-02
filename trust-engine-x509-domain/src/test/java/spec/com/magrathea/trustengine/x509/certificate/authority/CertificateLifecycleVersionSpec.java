package spec.com.magrathea.trustengine.x509.certificate.authority;

import com.magrathea.trustengine.x509.certificate.authority.CertificateLifecycleVersion;

public class CertificateLifecycleVersionSpec extends CertificateLifecycleVersionSpecSupport {

    public void accepts_valid_version_values() throws Exception {
        shouldEqual(new CertificateLifecycleVersion(1).value(), 1L);
        shouldEqual(new CertificateLifecycleVersion(42).value(), 42L);
        shouldEqual(new CertificateLifecycleVersion(Long.MAX_VALUE).value(), Long.MAX_VALUE);
    }

    public void rejects_version_below_minimum() throws Exception {
        var invalidValues = new long[]{0L, -1L, -42L, Long.MIN_VALUE};
        for (long invalid : invalidValues) {
            try {
                new CertificateLifecycleVersion(invalid);
                shouldThrow(AssertionError.class);
            } catch (IllegalArgumentException e) {
                shouldEqual(e.getMessage(), "CertificateLifecycleVersion must be at least 1");
            }
        }
    }

    public void has_record_semantics() throws Exception {
        var v1 = new CertificateLifecycleVersion(5);
        var v2 = new CertificateLifecycleVersion(5);
        var v3 = new CertificateLifecycleVersion(10);

        shouldEqual(v1, v2);
        shouldNotEqual(v1, v3);
        shouldEqual(v1.hashCode(), v2.hashCode());
        shouldEqual(v1.toString(), "CertificateLifecycleVersion[value=5]");
    }
}
