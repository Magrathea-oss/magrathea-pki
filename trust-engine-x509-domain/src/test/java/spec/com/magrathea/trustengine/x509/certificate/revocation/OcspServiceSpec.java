package spec.com.magrathea.trustengine.x509.certificate.revocation;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatus;
import com.magrathea.trustengine.x509.certificate.revocation.OcspService;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import java.math.BigInteger;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public class OcspServiceSpec extends OcspServiceSpecSupport {

    private static final CaId ROOT = caId("00000000-0000-0000-0000-000000000001");
    private static final CaId INTERMEDIATE = caId("00000000-0000-0000-0000-000000000002");

    public void it_returns_good_for_valid_non_revoked_certificate() {
        CertificateId id = certificateId(ROOT, 4);
        CertificateStatus stored = new CertificateStatus(
                id, CertificateStatus.CertificateStatusValue.GOOD, Optional.empty(), Optional.empty());

        CertificateStatus decision = new OcspService().determineStatus(id, Optional.of(stored));

        shouldEqual(decision.status(), CertificateStatus.CertificateStatusValue.GOOD);
        shouldEqual(decision.certificateId(), id);
        shouldEqual(decision.revocationReason(), Optional.empty());
        shouldEqual(decision.revocationTime(), Optional.empty());
    }

    public void it_preserves_revocation_reason_and_time_for_revoked_certificate() {
        CertificateId id = certificateId(ROOT, 5);
        Instant revokedAt = Instant.parse("2026-10-21T12:00:00Z");
        CertificateStatus stored = new CertificateStatus(
                id,
                CertificateStatus.CertificateStatusValue.REVOKED,
                Optional.of(RevocationReason.KEY_COMPROMISE),
                Optional.of(revokedAt));

        CertificateStatus decision = new OcspService().determineStatus(id, Optional.of(stored));

        shouldEqual(decision.status(), CertificateStatus.CertificateStatusValue.REVOKED);
        shouldEqual(decision.certificateId(), id);
        shouldEqual(decision.revocationReason(), Optional.of(RevocationReason.KEY_COMPROMISE));
        shouldEqual(decision.revocationTime(), Optional.of(revokedAt));
    }

    public void it_keeps_same_serial_statuses_scoped_to_their_issuers() {
        CertificateId rootCertificate = certificateId(ROOT, 101);
        CertificateStatus intermediateStatus = new CertificateStatus(
                certificateId(INTERMEDIATE, 101), CertificateStatus.CertificateStatusValue.GOOD,
                Optional.empty(), Optional.empty());

        shouldThrow(IllegalArgumentException.class).during(() ->
                new OcspService().determineStatus(rootCertificate, Optional.of(intermediateStatus)));
    }

    public void it_returns_unknown_for_unknown_certificate() {
        CertificateId id = certificateId(ROOT, 999);

        CertificateStatus decision = new OcspService().determineStatus(id, Optional.empty());

        shouldEqual(decision.status(), CertificateStatus.CertificateStatusValue.UNKNOWN);
        shouldEqual(decision.certificateId(), id);
        shouldEqual(decision.revocationReason(), Optional.empty());
        shouldEqual(decision.revocationTime(), Optional.empty());
    }

    private static CaId caId(String value) {
        return new CaId(UUID.fromString(value));
    }

    private static CertificateId certificateId(CaId issuer, long serial) {
        return CertificateId.of(issuer, BigInteger.valueOf(serial));
    }
}
