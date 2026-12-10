package spec.com.magrathea.trustengine.x509.certificate.revocation;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationRecord;
import java.math.BigInteger;
import java.time.Instant;

public class RevocationRecordSpec extends RevocationRecordSpecSupport {

    public void it_distinguishes_same_serial_revocations_from_different_issuers() {
        BigInteger serial = BigInteger.valueOf(101);
        Instant revocationDate = Instant.parse("2026-10-21T12:00:00Z");
        RevocationReason reason = RevocationReason.KEY_COMPROMISE;
        CertificateId intermediateCertificate = new CertificateId(
                CaId.fromString("00000000-0000-0000-0000-000000000001"), serial);
        CertificateId rootCertificate = new CertificateId(
                CaId.fromString("00000000-0000-0000-0000-000000000002"), serial);

        RevocationRecord intermediateRevocation = new RevocationRecord(
                intermediateCertificate, revocationDate, reason);
        RevocationRecord rootRevocation = new RevocationRecord(
                rootCertificate, revocationDate, reason);

        shouldEqual(intermediateRevocation.certificateId(), intermediateCertificate);
        shouldEqual(rootRevocation.certificateId(), rootCertificate);
        shouldNotEqual(intermediateRevocation, rootRevocation);
    }

    public void it_requires_a_revocation_time_and_reason() {
        CertificateId certificateId = CertificateId.of(
                CaId.fromString("00000000-0000-0000-0000-000000000001"), BigInteger.ONE);
        Instant revokedAt = Instant.parse("2026-10-21T12:00:00Z");

        shouldThrow(NullPointerException.class).during(
                () -> new RevocationRecord(certificateId, null, RevocationReason.KEY_COMPROMISE));
        shouldThrow(NullPointerException.class).during(
                () -> new RevocationRecord(certificateId, revokedAt, null));
    }
}
