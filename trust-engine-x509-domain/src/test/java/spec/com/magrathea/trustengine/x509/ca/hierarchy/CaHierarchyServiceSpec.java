package spec.com.magrathea.trustengine.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyError;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIssuerCertificateFacts;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyService;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

public class CaHierarchyServiceSpec extends CaHierarchyServiceSpecSupport {
    private static final CaIdentity ROOT = new CaIdentity(
            "CN=Magrathea Root CA 2026,O=Magrathea PKI", CaType.ROOT);
    private static final CaIdentity INTERMEDIATE = new CaIdentity(
            "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI", CaType.INTERMEDIATE);
    private static final Instant NOW = Instant.parse("2026-10-20T00:00:00Z");

    public void it_admits_an_intermediate_ca_with_a_current_parent_and_permitted_path_length() {
        var rejection = CaHierarchyService.intermediateCaRejection(
                INTERMEDIATE, profile(1), ROOT, NOW, Optional.of(parent(2, NOW, NOW.plus(3650, ChronoUnit.DAYS))));

        shouldEqual(rejection.isEmpty(), true);
    }

    public void it_rejects_an_identity_that_is_not_intermediate() {
        var invalidIdentity = new CaIdentity(INTERMEDIATE.subject(), CaType.ROOT);
        var rejection = CaHierarchyService.intermediateCaRejection(
                invalidIdentity, profile(1), ROOT, NOW, Optional.of(parent(2, NOW, NOW.plus(3650, ChronoUnit.DAYS))));

        shouldEqual(rejection.orElseThrow() instanceof CaHierarchyError.IdentityMustBeIntermediate, true);
        shouldEqual(((CaHierarchyError.IdentityMustBeIntermediate) rejection.orElseThrow()).identity(), invalidIdentity);
    }

    public void it_rejects_creation_when_the_parent_is_missing() {
        var rejection = CaHierarchyService.intermediateCaRejection(
                INTERMEDIATE, profile(1), ROOT, NOW, Optional.empty());

        shouldEqual(rejection.orElseThrow() instanceof CaHierarchyError.ParentIsNotCa, true);
    }

    public void it_rejects_a_parent_certificate_without_the_ca_constraint() {
        var rejection = CaHierarchyService.intermediateCaRejection(
                INTERMEDIATE, profile(1), ROOT, NOW,
                Optional.of(parent(new BasicConstraints(false, 0), NOW.minus(1, ChronoUnit.DAYS),
                        NOW.plus(3650, ChronoUnit.DAYS))));

        shouldEqual(rejection.orElseThrow() instanceof CaHierarchyError.ParentIsNotCa, true);
    }

    public void it_rejects_an_expired_parent_certificate() {
        var rejection = CaHierarchyService.intermediateCaRejection(
                INTERMEDIATE, profile(1), ROOT, NOW,
                Optional.of(parent(2, NOW.minus(3650, ChronoUnit.DAYS), NOW.minus(1, ChronoUnit.DAYS))));

        shouldEqual(rejection.orElseThrow() instanceof CaHierarchyError.ParentCertificateExpired, true);
    }

    public void it_rejects_a_parent_certificate_that_is_not_yet_valid() {
        var rejection = CaHierarchyService.intermediateCaRejection(
                INTERMEDIATE, profile(1), ROOT, NOW,
                Optional.of(parent(2, NOW.plus(1, ChronoUnit.DAYS), NOW.plus(3650, ChronoUnit.DAYS))));

        shouldEqual(rejection.orElseThrow() instanceof CaHierarchyError.ParentCertificateExpired, true);
    }

    public void it_rejects_a_path_length_above_the_parent_constraint() {
        var rejection = CaHierarchyService.intermediateCaRejection(
                INTERMEDIATE, profile(1), ROOT, NOW,
                Optional.of(parent(0, NOW.minus(1, ChronoUnit.DAYS), NOW.plus(3650, ChronoUnit.DAYS))));

        shouldEqual(rejection.orElseThrow() instanceof CaHierarchyError.PathLengthExceeded, true);
        var violation = (CaHierarchyError.PathLengthExceeded) rejection.orElseThrow();
        shouldEqual(violation.requestedPathLength(), 1);
        shouldEqual(violation.maximumPathLength(), 0);
    }

    private static CertificateProfile profile(int pathLength) {
        return new CertificateProfile(
                new SubjectTemplate(INTERMEDIATE.subject()),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(1825),
                List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign),
                List.of(),
                new BasicConstraints(true, pathLength));
    }

    private static CaIssuerCertificateFacts parent(int pathLength, Instant notBefore, Instant notAfter) {
        return parent(new BasicConstraints(true, pathLength), notBefore, notAfter);
    }

    private static CaIssuerCertificateFacts parent(
            BasicConstraints constraints, Instant notBefore, Instant notAfter) {
        return new CaIssuerCertificateFacts(constraints, notBefore, notAfter);
    }
}
