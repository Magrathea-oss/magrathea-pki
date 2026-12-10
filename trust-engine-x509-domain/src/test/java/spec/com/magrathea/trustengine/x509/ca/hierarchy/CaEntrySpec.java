package spec.com.magrathea.trustengine.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaEntry;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.TbsCertificateStruct;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;

import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

public class CaEntrySpec extends CaEntrySpecSupport {

    public void it_creates_a_ca_entry_with_identity_and_certificate() {
        CaIdentity identity = new CaIdentity(
                "CN=Magrathea Root CA 2026,O=Magrathea PKI", CaType.ROOT);
        BasicConstraints caConstraint = new BasicConstraints(true, 0);
        Instant now = Instant.now();
        IssuedCertificate certificate = new IssuedCertificate(
                new CertificateProfileId("x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000"),
                new SigningKeyReference("root-ca-key-001"),
                "CN=Magrathea Root CA 2026,O=Magrathea PKI",
                "CN=Magrathea Root CA 2026,O=Magrathea PKI",
                new TbsCertificateStruct("CN=Magrathea Root CA 2026,O=Magrathea PKI",
                        BigInteger.ONE,
                        "CN=Magrathea Root CA 2026,O=Magrathea PKI",
                        now.minus(1, java.time.temporal.ChronoUnit.DAYS),
                        now.plus(3650, java.time.temporal.ChronoUnit.DAYS),
                        new byte[]{0x04, 0x00}, List.of()),
                new byte[]{0x30, 0x45},
                caConstraint,
                now.minus(1, java.time.temporal.ChronoUnit.DAYS),
                now.plus(3650, java.time.temporal.ChronoUnit.DAYS));
        List<CaEntry> children = List.of();

        CaEntry entry = new CaEntry(identity, certificate, children);

        shouldEqual(entry.identity(), identity);
        shouldEqual(entry.certificate(), certificate);
        shouldEqual(entry.children(), children);
    }

    public void it_snapshots_children_at_construction() {
        List<CaEntry> children = new ArrayList<>();
        CaEntry entry = entry(children);

        children.add(entry(new ArrayList<>()));

        shouldEqual(entry.children().size(), 0);
    }

    public void it_exposes_children_as_an_immutable_list() {
        CaEntry entry = entry(new ArrayList<>());

        shouldThrow(UnsupportedOperationException.class).during(() -> entry.children().add(entry));
    }

    public void it_rejects_null_identity() {
        BasicConstraints caConstraint = new BasicConstraints(true, 0);
        Instant now = Instant.now();
        IssuedCertificate certificate = new IssuedCertificate(
                new CertificateProfileId("x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000"),
                new SigningKeyReference("ca-key-001"),
                "CN=Test,O=Test", "CN=Test,O=Test",
                new TbsCertificateStruct("CN=Test,O=Test", BigInteger.ONE, "CN=Test,O=Test",
                        now.minus(1, java.time.temporal.ChronoUnit.DAYS),
                        now.plus(3650, java.time.temporal.ChronoUnit.DAYS),
                        new byte[]{0x04, 0x00}, List.of()),
                new byte[]{0x30, 0x45},
                caConstraint,
                now.minus(1, java.time.temporal.ChronoUnit.DAYS),
                now.plus(3650, java.time.temporal.ChronoUnit.DAYS));
        List<CaEntry> noChildren = List.of();

        beConstructedWith((CaIdentity) null, certificate, noChildren);
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_null_certificate() {
        CaIdentity identity = new CaIdentity(
                "CN=Test,O=Test", CaType.ROOT);
        List<CaEntry> noChildren = List.of();

        beConstructedWith(identity, (IssuedCertificate) null, noChildren);
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_null_children_list() {
        CaIdentity identity = new CaIdentity(
                "CN=Test,O=Test", CaType.ROOT);
        BasicConstraints caConstraint = new BasicConstraints(true, 0);
        Instant now = Instant.now();
        IssuedCertificate certificate = new IssuedCertificate(
                new CertificateProfileId("x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000"),
                new SigningKeyReference("ca-key-001"),
                "CN=Test,O=Test", "CN=Test,O=Test",
                new TbsCertificateStruct("CN=Test,O=Test", BigInteger.ONE, "CN=Test,O=Test",
                        now.minus(1, java.time.temporal.ChronoUnit.DAYS),
                        now.plus(3650, java.time.temporal.ChronoUnit.DAYS),
                        new byte[]{0x04, 0x00}, List.of()),
                new byte[]{0x30, 0x45},
                caConstraint,
                now.minus(1, java.time.temporal.ChronoUnit.DAYS),
                now.plus(3650, java.time.temporal.ChronoUnit.DAYS));
        List<CaEntry> nullChildren = null;

        beConstructedWith(identity, certificate, nullChildren);
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    private static CaEntry entry(List<CaEntry> children) {
        CaIdentity identity = new CaIdentity("CN=Test,O=Test", CaType.ROOT);
        Instant notBefore = Instant.parse("2026-10-23T00:00:00Z");
        Instant notAfter = Instant.parse("2036-10-23T00:00:00Z");
        IssuedCertificate certificate = new IssuedCertificate(
                new CertificateProfileId("x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000"),
                new SigningKeyReference("ca-key-001"),
                identity.subject(), identity.subject(),
                new TbsCertificateStruct(identity.subject(), BigInteger.ONE, identity.subject(),
                        notBefore, notAfter, new byte[]{0x04, 0x00}, List.of()),
                new byte[]{0x30, 0x45}, new BasicConstraints(true, 0), notBefore, notAfter);
        return new CaEntry(identity, certificate, children);
    }
}
