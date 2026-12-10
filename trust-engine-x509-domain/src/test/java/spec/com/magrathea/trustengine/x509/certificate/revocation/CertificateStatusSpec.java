package spec.com.magrathea.trustengine.x509.certificate.revocation;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatus;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import java.math.BigInteger;
import java.time.Instant;
import java.util.Optional;

public class CertificateStatusSpec extends CertificateStatusSpecSupport {

    public void it_carries_revocation_time_for_revoked_status() {
        CertificateId certificateId = CertificateId.of(
                CaId.fromString("00000000-0000-0000-0000-000000000001"), BigInteger.valueOf(42));
        Optional<RevocationReason> revocationReason = Optional.of(RevocationReason.KEY_COMPROMISE);
        Optional<Instant> revocationTime = Optional.of(Instant.parse("2026-10-21T12:00:00Z"));
        beConstructedWith(
                certificateId,
                CertificateStatus.CertificateStatusValue.REVOKED,
                revocationReason,
                revocationTime);

        certificateId().shouldReturn(certificateId);
        status().shouldReturn(CertificateStatus.CertificateStatusValue.REVOKED);
        revocationReason().shouldReturn(revocationReason);
        revocationTime().shouldReturn(revocationTime);
    }

    public void it_requires_a_revocation_time_for_revoked_status() {
        CertificateId certificateId = CertificateId.of(
                CaId.fromString("00000000-0000-0000-0000-000000000001"), BigInteger.valueOf(42));
        Optional<RevocationReason> revocationReason = Optional.of(RevocationReason.KEY_COMPROMISE);
        Optional<Instant> revocationTime = Optional.empty();
        beConstructedWith(
                certificateId,
                CertificateStatus.CertificateStatusValue.REVOKED,
                revocationReason,
                revocationTime);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_a_revocation_time_for_non_revoked_status() {
        CertificateId certificateId = CertificateId.of(
                CaId.fromString("00000000-0000-0000-0000-000000000001"), BigInteger.valueOf(42));
        Optional<RevocationReason> revocationReason = Optional.empty();
        Optional<Instant> revocationTime = Optional.of(Instant.parse("2026-10-21T12:00:00Z"));
        beConstructedWith(
                certificateId,
                CertificateStatus.CertificateStatusValue.GOOD,
                revocationReason,
                revocationTime);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_a_revocation_reason_for_non_revoked_status() {
        CertificateId certificateId = CertificateId.of(
                CaId.fromString("00000000-0000-0000-0000-000000000001"), BigInteger.valueOf(42));
        Optional<RevocationReason> reason = Optional.of(RevocationReason.KEY_COMPROMISE);
        Optional<Instant> revocationTime = Optional.empty();

        for (CertificateStatus.CertificateStatusValue status : new CertificateStatus.CertificateStatusValue[]{
                CertificateStatus.CertificateStatusValue.GOOD,
                CertificateStatus.CertificateStatusValue.UNKNOWN}) {
            shouldThrow(IllegalArgumentException.class).during(
                    () -> new CertificateStatus(certificateId, status, reason, revocationTime));
        }
    }
}
