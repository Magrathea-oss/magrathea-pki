package spec.com.magrathea.trustengine.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaCertificateRenewalRequest;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.TbsCertificateStruct;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;

import java.math.BigInteger;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

public class CaCertificateRenewalRequestSpec extends CaCertificateRenewalRequestSpecSupport {

    public void it_creates_a_renewal_request() {
        CaIdentity identity = new CaIdentity(
                "CN=Magrathea Root CA 2026,O=Magrathea PKI", CaType.ROOT);
        BasicConstraints caConstraint = new BasicConstraints(true, 0);
        Instant now = Instant.now();
        IssuedCertificate currentCert = new IssuedCertificate(
                new CertificateProfileId("x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000"),
                new SigningKeyReference("root-ca-key-001"),
                "CN=Magrathea Root CA 2026,O=Magrathea PKI",
                "CN=Magrathea Root CA 2026,O=Magrathea PKI",
                new TbsCertificateStruct("CN=Magrathea Root CA 2026,O=Magrathea PKI",
                        BigInteger.ONE,
                        "CN=Magrathea Root CA 2026,O=Magrathea PKI",
                        now.minus(1, ChronoUnit.DAYS),
                        now.plus(3650, ChronoUnit.DAYS),
                        new byte[]{0x04, 0x00}, List.of()),
                new byte[]{0x30, 0x45},
                caConstraint,
                now.minus(1, ChronoUnit.DAYS),
                now.plus(3650, ChronoUnit.DAYS));
        Instant newNotBefore = Instant.parse("2026-07-28T00:00:00Z");
        Instant newNotAfter = Instant.parse("2036-07-28T00:00:00Z");

        CaCertificateRenewalRequest request = new CaCertificateRenewalRequest(
                identity, currentCert, newNotBefore, newNotAfter);

        shouldEqual(request.identity(), identity);
        shouldEqual(request.currentCertificate(), currentCert);
        shouldEqual(request.newNotBefore(), newNotBefore);
        shouldEqual(request.newNotAfter(), newNotAfter);
    }

    public void it_rejects_null_identity() {
        BasicConstraints caConstraint = new BasicConstraints(true, 0);
        Instant currentInstant = Instant.now();
        IssuedCertificate cert = new IssuedCertificate(
                new CertificateProfileId("x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000"),
                new SigningKeyReference("ca-key-001"),
                "CN=Test,O=Test", "CN=Test,O=Test",
                new TbsCertificateStruct("CN=Test,O=Test", BigInteger.ONE, "CN=Test,O=Test",
                        currentInstant.minus(1, ChronoUnit.DAYS),
                        currentInstant.plus(3650, ChronoUnit.DAYS),
                        new byte[]{0x04, 0x00}, List.of()),
                new byte[]{0x30, 0x45},
                caConstraint,
                currentInstant.minus(1, ChronoUnit.DAYS),
                currentInstant.plus(3650, ChronoUnit.DAYS));
        Instant now = Instant.parse("2026-07-28T00:00:00Z");
        Instant later = Instant.parse("2036-07-28T00:00:00Z");

        beConstructedWith((CaIdentity) null, cert, now, later);
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_null_current_certificate() {
        CaIdentity identity = new CaIdentity(
                "CN=Test,O=Test", CaType.ROOT);
        Instant now = Instant.parse("2026-07-28T00:00:00Z");
        Instant later = Instant.parse("2036-07-28T00:00:00Z");

        beConstructedWith(identity, (IssuedCertificate) null, now, later);
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_null_new_not_before() {
        CaIdentity identity = new CaIdentity(
                "CN=Test,O=Test", CaType.ROOT);
        BasicConstraints caConstraint = new BasicConstraints(true, 0);
        Instant now = Instant.now();
        IssuedCertificate cert = new IssuedCertificate(
                new CertificateProfileId("x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000"),
                new SigningKeyReference("ca-key-001"),
                "CN=Test,O=Test", "CN=Test,O=Test",
                new TbsCertificateStruct("CN=Test,O=Test", BigInteger.ONE, "CN=Test,O=Test",
                        now.minus(1, ChronoUnit.DAYS),
                        now.plus(3650, ChronoUnit.DAYS),
                        new byte[]{0x04, 0x00}, List.of()),
                new byte[]{0x30, 0x45},
                caConstraint,
                now.minus(1, ChronoUnit.DAYS),
                now.plus(3650, ChronoUnit.DAYS));
        Instant later = Instant.parse("2036-07-28T00:00:00Z");

        beConstructedWith(identity, cert, (Instant) null, later);
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_null_new_not_after() {
        CaIdentity identity = new CaIdentity(
                "CN=Test,O=Test", CaType.ROOT);
        BasicConstraints caConstraint = new BasicConstraints(true, 0);
        Instant currentInstant = Instant.now();
        IssuedCertificate cert = new IssuedCertificate(
                new CertificateProfileId("x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000"),
                new SigningKeyReference("ca-key-001"),
                "CN=Test,O=Test", "CN=Test,O=Test",
                new TbsCertificateStruct("CN=Test,O=Test", BigInteger.ONE, "CN=Test,O=Test",
                        currentInstant.minus(1, ChronoUnit.DAYS),
                        currentInstant.plus(3650, ChronoUnit.DAYS),
                        new byte[]{0x04, 0x00}, List.of()),
                new byte[]{0x30, 0x45},
                caConstraint,
                currentInstant.minus(1, ChronoUnit.DAYS),
                currentInstant.plus(3650, ChronoUnit.DAYS));
        Instant now = Instant.parse("2026-07-28T00:00:00Z");

        beConstructedWith(identity, cert, now, (Instant) null);
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }
}
