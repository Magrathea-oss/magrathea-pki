package spec.com.magrathea.trustengine.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaIssuerCertificateFacts;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import java.time.Instant;

public class CaIssuerCertificateFactsSpec extends CaIssuerCertificateFactsSpecSupport {
    private static final BasicConstraints CONSTRAINTS = new BasicConstraints(true, 2);
    private static final Instant NOT_BEFORE = Instant.parse("2026-10-01T00:00:00Z");
    private static final Instant NOT_AFTER = Instant.parse("2036-10-01T00:00:00Z");

    public void it_carries_semantic_constraints_and_validity() {
        beConstructedWith(CONSTRAINTS, NOT_BEFORE, NOT_AFTER);

        basicConstraints().shouldReturn(CONSTRAINTS);
        notBefore().shouldReturn(NOT_BEFORE);
        notAfter().shouldReturn(NOT_AFTER);
    }

    public void it_rejects_null_basic_constraints() {
        beConstructedWith(null, NOT_BEFORE, NOT_AFTER);
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_null_not_before() {
        beConstructedWith(CONSTRAINTS, null, NOT_AFTER);
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_null_not_after() {
        beConstructedWith(CONSTRAINTS, NOT_BEFORE, null);
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }
}
